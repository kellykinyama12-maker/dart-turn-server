// RFC 6062 TCP relaying end to end on loopback: Connect and ConnectionBind,
// peers connecting in (ConnectionAttempt), the raw pipe both ways, and the
// rules around it - 446, 447 and its 10 s bar, 441, the per-allocation
// limit, permissions, the bind timeout, and closing.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

const lo = '127.0.0.1';

Future<List<NetIf>> fakeIfs() async =>
    const [NetIf(lo, v4: true, internal: true)];

/// A TCP peer: accepts connections, collects what each sends.
class Peer {
  final ServerSocket srv;
  final conns = <Socket>[];
  final received = <List<int>>[];
  final closed = <Socket>{};
  Peer._(this.srv) {
    srv.listen((s) {
      conns.add(s);
      final i = received.length;
      received.add([]);
      s.listen((d) => received[i].addAll(d),
          onError: (_) => closed.add(s), onDone: () => closed.add(s));
    });
  }
  static Future<Peer> open() async => Peer._(await ServerSocket.bind(lo, 0));
  StunAddress get addr => StunAddress(lo, srv.port);
}

/// Everything a stream receives, and whether it ended.
class Sink {
  final bytes = <int>[];
  var done = false;
  Sink(Stream<List<int>> s) {
    s.listen(bytes.addAll,
        onError: (_) => done = true, onDone: () => done = true);
  }
}

void main() {
  final servers = <TurnServer>[];
  final closers = <FutureOr<void> Function()>[];
  var clientErrors = <Object>[];

  setUp(() {
    clientErrors = [];
    tcpRelayBindTimeout = const Duration(seconds: 30);
    tcpConnectRetryWait = const Duration(seconds: 10);
  });

  tearDown(() async {
    for (final c in closers.reversed) {
      await c();
    }
    closers.clear();
    for (final s in servers) {
      await s.stop();
    }
    servers.clear();
    expect(clientErrors, isEmpty, reason: 'clientError');
  });

  Future<TurnServer> up(
      {bool allowTcpRelay = true,
      int maxTcp = 8,
      String transport = 'tcp',
      AuthOptions auth = const AuthOptions(
          mechanism: 'long-term',
          realm: 'r',
          credentials: {'alice': 'pw', 'bob': 'pw'})}) async {
    final s = TurnServer(ServerOptions(
        auth: auth,
        relay: const RelayOptions(ip: lo),
        allowLoopback: true,
        allowTcpRelay: allowTcpRelay,
        maxTcpConnectionsPerAllocation: maxTcp,
        listInterfaces: fakeIfs));
    servers.add(s);
    s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
    await s.listen([
      ListenConfig(transport: transport, address: lo, port: 0),
      const ListenConfig(transport: 'udp', address: lo, port: 0),
    ]);
    return s;
  }

  int portOf(TurnServer s, String t) =>
      s.addresses.firstWhere((a) => a.transport == t).port;

  Future<TurnSocket> client(TurnServer s,
      {String transport = 'tcp', String user = 'alice'}) async {
    final c = TurnSocket(TurnSocketOptions(
        server: lo,
        port: portOf(s, transport),
        transportType: transport,
        authMech: 'long-term',
        username: user,
        password: 'pw',
        rto: transport == 'udp' ? 200 : null));
    c.on('error', (Object e) => clientErrors.add(e));
    closers.add(c.close);
    await c.connect();
    return c;
  }

  Future<(StunMessage, int?)> call(
      TurnSocket c, String method, void Function() fire) {
    final done = Completer<(StunMessage, int?)>();
    late void Function(StunMessage) ok;
    late void Function(StunMessage, Object?) err;
    void off() {
      c.off('$method:success', ok);
      c.off('$method:error', err);
    }

    ok = (m) {
      off();
      done.complete((m, null));
    };
    err = (m, e) {
      off();
      done.complete((m, (e as StunErrorValue?)?.code));
    };
    c.on('$method:success', ok);
    c.on('$method:error', err);
    fire();
    return done.future.timeout(const Duration(seconds: 5));
  }

  Future<int?> allocateTcp(TurnSocket c) async => (await call(
          c, 'allocate', () => c.allocate(transport: StunTransport.tcp)))
      .$2;

  Future<StunAddress> tcpAllocation(
      TurnSocket c, List<StunAddress> peers) async {
    final (m, code) = await call(
        c, 'allocate', () => c.allocate(transport: StunTransport.tcp));
    expect(code, isNull, reason: 'allocate');
    if (peers.isNotEmpty) {
      expect(
          (await call(c, 'create_permission', () => c.createPermission(peers)))
              .$2,
          isNull);
    }
    return m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
  }

  Future<void> until(bool Function() cond,
      [Duration t = const Duration(seconds: 5)]) async {
    final end = DateTime.now().add(t);
    while (!cond()) {
      if (DateTime.now().isAfter(end)) fail('condition not met in $t');
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
  }

  Future<TcpRelayConnection> connected(TurnSocket c, StunAddress p) async {
    final d = await c.connectPeer(p).timeout(const Duration(seconds: 5));
    closers.add(d.destroy);
    return d;
  }

  group('allocation', () {
    test('a TCP allocation is a listening TCP relayed address', () async {
      final s = await up();
      final c = await client(s);
      final relayed = await tcpAllocation(c, const []);
      expect(relayed.ip, lo);
      // Something is listening there.
      final probe = await Socket.connect(lo, relayed.port);
      probe.destroy();
    });

    test('not offered unless allowTcpRelay (442)', () async {
      final s = await up(allowTcpRelay: false);
      expect(await allocateTcp(await client(s)), 442);
    });

    test('only over TCP/TLS (400 over UDP)', () async {
      final s = await up();
      expect(await allocateTcp(await client(s, transport: 'udp')), 400);
    });

    test('released with the allocation: the port is free again', () async {
      final s = await up();
      final c = await client(s);
      final relayed = await tcpAllocation(c, const []);
      expect((await call(c, 'refresh', () => c.refresh(0))).$2, isNull);
      (await ServerSocket.bind(lo, relayed.port)).close();
    });
  });

  group('Connect (client → peer)', () {
    test('bytes both ways; what the peer sent before the bind arrives',
        () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      final relayed = await tcpAllocation(c, [peer.addr]);
      final d = await connected(c, peer.addr);
      expect(d.peer, peer.addr);
      expect(d.connectionId, isNonZero);
      // The peer's connection comes from the relay address (its port: the
      // relayed one where the platform allows, else ephemeral).
      expect(peer.conns.single.remoteAddress.address, relayed.ip);
      final got = Sink(d.input);
      d.output.add([1, 2, 3]);
      await until(() => peer.received.single.length == 3);
      expect(peer.received.single, [1, 2, 3]);
      peer.conns.single.add(List.filled(100000, 7));
      await until(() => got.bytes.length == 100000);
      expect(got.bytes.every((b) => b == 7), isTrue);
    });

    test('bytes in the same write as the ConnectionBind go to the peer',
        () async {
      final s = await up(auth: const AuthOptions());
      final c = TurnSocket(TurnSocketOptions(
          server: lo, port: portOf(s, 'tcp'), transportType: 'tcp'));
      closers.add(c.close);
      await c.connect();
      final relayed = await tcpAllocation(c, [StunAddress(lo, 0)]);
      final attempt = Completer<int>();
      c.on(
          'connectionAttempt', (StunAddress _, int id) => attempt.complete(id));
      final p = await Socket.connect(lo, relayed.port);
      closers.add(p.destroy);
      final atPeer = Sink(p);
      final id = await attempt.future;
      final stunLike = encodeMessage().buf;
      final raw = await Socket.connect(lo, portOf(s, 'tcp'));
      closers.add(raw.destroy);
      final back = Sink(raw);
      raw.add([
        ...encodeMessage(
            method: StunMethod.connectionBind,
            attributes: [StunAttribute(StunAttr.connectionId, id)]).buf,
        // Looks like a STUN request: still the peer's bytes, not parsed.
        ...stunLike,
      ]);
      await until(() => atPeer.bytes.length == stunLike.length);
      expect(atPeer.bytes, stunLike);
      // The success response came back first, then raw bytes only.
      await until(() => back.bytes.isNotEmpty);
      expect(decodeMessage(Uint8List.fromList(back.bytes))!.cls,
          StunClass.success);
    });
    test('a second Connect to the same peer: 446', () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, [peer.addr]);
      await connected(c, peer.addr);
      // The server's rule, past the client's own in-flight check.
      final (_, code) =
          await call(c, 'connect', () => c.session.connect(peer.addr));
      expect(code, 446);
    });

    test('two at once from the client: the second refused locally (446)',
        () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, [peer.addr]);
      final first = c.connectPeer(peer.addr);
      await expectLater(
          c.connectPeer(peer.addr),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 446)));
      closers.add((await first).destroy);
    });

    test('a peer that refuses: 447, then barred for 10 s without asking',
        () async {
      final s = await up();
      final c = await client(s);
      final gone = await ServerSocket.bind(lo, 0);
      final dead = StunAddress(lo, gone.port);
      await gone.close();
      await tcpAllocation(c, [dead]);
      await expectLater(
          c.connectPeer(dead),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 447)));
      var asked = 0;
      c.session.on('message', (Uint8List _) => asked++);
      await expectLater(
          c.connectPeer(dead),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 447)));
      expect(asked, 0, reason: 'refused locally');
      tcpConnectRetryWait = Duration.zero;
      await expectLater(
          c.connectPeer(dead),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 447)));
      expect(asked, greaterThan(0));
    });

    test('maxTcpConnectionsPerAllocation: 403', () async {
      final s = await up(maxTcp: 1);
      final c = await client(s);
      final p1 = await Peer.open(), p2 = await Peer.open();
      closers.add(p1.srv.close);
      closers.add(p2.srv.close);
      await tcpAllocation(c, [p1.addr, p2.addr]);
      await connected(c, p1.addr);
      await expectLater(
          c.connectPeer(p2.addr),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 403)));
    });

    test('a closed data connection frees its slot', () async {
      final s = await up(maxTcp: 1);
      final c = await client(s);
      final p1 = await Peer.open(), p2 = await Peer.open();
      closers.add(p1.srv.close);
      closers.add(p2.srv.close);
      await tcpAllocation(c, [p1.addr, p2.addr]);
      final d = await connected(c, p1.addr);
      d.destroy();
      await until(() => p1.closed.isNotEmpty);
      // The server notices its side closing, then the slot is free.
      await Future<void>.delayed(const Duration(milliseconds: 200));
      await connected(c, p2.addr);
    });

    test('incoming peers past the limit are closed', () async {
      final s = await up(maxTcp: 1);
      final c = await client(s);
      final relayed = await tcpAllocation(c, [StunAddress(lo, 0)]);
      var attempts = 0;
      c.on('connectionAttempt', (StunAddress _, int __) => attempts++);
      final a = await Socket.connect(lo, relayed.port);
      closers.add(a.destroy);
      await until(() => attempts == 1);
      final b = await Socket.connect(lo, relayed.port);
      final gotB = Sink(b);
      await until(() => gotB.done);
      expect(attempts, 1);
    });

    test('a peer the policy blocks: 403', () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, const []);
      // Read when a client connects: the next client is under it.

      s.setConfiguration({'allowLoopback': false});
      final c2 = await client(s, user: 'bob');
      await tcpAllocation(c2, const []);
      await expectLater(
          c2.connectPeer(peer.addr),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 403)));
    });

    test("not into this server's own listener (403)", () async {
      final s = await up();
      final c = await client(s);
      await tcpAllocation(c, const []);
      final own = StunAddress(lo, portOf(s, 'tcp'));
      await expectLater(
          c.connectPeer(own),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 403)));
    });
  });

  group('incoming (peer → relayed address)', () {
    test('ConnectionAttempt, acceptConnection, bytes both ways', () async {
      final s = await up();
      final c = await client(s);
      final relayed = await tcpAllocation(c, [StunAddress(lo, 0)]);
      final attempt = Completer<(StunAddress, int)>();
      c.on('connectionAttempt',
          (StunAddress p, int id) => attempt.complete((p, id)));
      final p = await Socket.connect(lo, relayed.port);
      closers.add(p.destroy);
      final fromClient = Sink(p);
      p.add([5, 6]); // before the bind: held
      final (peer, id) =
          await attempt.future.timeout(const Duration(seconds: 5));
      expect(peer, StunAddress(lo, p.port));
      final d = await c.acceptConnection(id, peer: peer);
      closers.add(d.destroy);
      final got = Sink(d.input);
      await until(() => got.bytes.length == 2);
      expect(got.bytes, [5, 6]);
      d.output.add([1]);
      await until(() => fromClient.bytes.length == 1);
    });

    test('without a permission: closed, no attempt', () async {
      final s = await up();
      final c = await client(s);
      final relayed = await tcpAllocation(c, const []);
      var attempts = 0;
      c.on('connectionAttempt', (StunAddress _, int __) => attempts++);
      final p = await Socket.connect(lo, relayed.port);
      final got = Sink(p);
      await until(() => got.done);
      expect(attempts, 0);
    });

    test('unbound: closed after the bind timeout', () async {
      tcpRelayBindTimeout = const Duration(milliseconds: 200);
      final s = await up();
      final c = await client(s);
      final relayed = await tcpAllocation(c, [StunAddress(lo, 0)]);
      final attempt = Completer<int>();
      c.on(
          'connectionAttempt', (StunAddress _, int id) => attempt.complete(id));
      final p = await Socket.connect(lo, relayed.port);
      final got = Sink(p);
      final id = await attempt.future;
      await until(() => got.done);
      // And the id is gone: 400.
      await expectLater(
          c.acceptConnection(id),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 400)));
    });
  });

  group('ConnectionBind', () {
    test('an unknown connection id: 400', () async {
      final s = await up();
      final c = await client(s);
      await expectLater(
          c.acceptConnection(12345),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 400)));
    });

    test('other credentials than the control connection: 441', () async {
      final s = await up();
      final c = await client(s);
      final relayed = await tcpAllocation(c, [StunAddress(lo, 0)]);
      final attempt = Completer<int>();
      c.on(
          'connectionAttempt', (StunAddress _, int id) => attempt.complete(id));
      final p = await Socket.connect(lo, relayed.port);
      closers.add(p.destroy);
      final id = await attempt.future;
      final bob = await client(s, user: 'bob');
      await expectLater(
          bob.acceptConnection(id),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 441)));
      // Still claimable by its owner.
      final d = await c.acceptConnection(id);
      closers.add(d.destroy);
    });

    test('a bound id cannot be bound again; no 401 round on the first',
        () async {
      final s = await up();
      var bindErrors = 0;
      s.on('connection', (TurnSocket t) {
        t.session.on('message', (Uint8List b) {
          final m = decodeMessage(b);
          if (m != null &&
              m.method == StunMethod.connectionBind &&
              m.cls == StunClass.error) {
            bindErrors++;
          }
        });
      });
      final c = await client(s);
      final relayed = await tcpAllocation(c, [StunAddress(lo, 0)]);
      final attempt = Completer<int>();
      c.on(
          'connectionAttempt', (StunAddress _, int id) => attempt.complete(id));
      final p = await Socket.connect(lo, relayed.port);
      closers.add(p.destroy);
      final id = await attempt.future;
      final d = await c.acceptConnection(id);
      closers.add(d.destroy);
      // Out with the control connection's realm and nonce: no 401 first.
      expect(bindErrors, 0);
      await expectLater(
          c.acceptConnection(id),
          throwsA(
              isA<StunCodeException>().having((e) => e.stunCode, 'code', 400)));
    });

    test('bytes in the same read as the success are the peer\'s', () async {
      // A server that answers the ConnectionBind and the peer's first bytes
      // in one write.
      final fake = await ServerSocket.bind(lo, 0);
      closers.add(fake.close);
      fake.listen((sock) {
        final f = StreamFramer();
        sock.listen((chunk) => f.add(chunk, (req) {
              final m = decodeMessage(req)!;
              sock.add([
                ...encodeMessage(
                        method: m.method,
                        cls: StunClass.success,
                        transactionId: m.transactionId)
                    .buf,
                1,
                2,
                3,
              ]);
            }));
      });
      final c = TurnSocket(
          TurnSocketOptions(server: lo, port: fake.port, transportType: 'tcp'));
      closers.add(c.close);
      await c.connect();
      final d = await c.acceptConnection(77);
      closers.add(d.destroy);
      final got = Sink(d.input);
      await until(() => got.bytes.length == 3);
      expect(got.bytes, [1, 2, 3]);
    });

    test('client data connections need a stream transport', () async {
      final s = await up();
      final c = await client(s, transport: 'udp');
      await expectLater(c.acceptConnection(1), throwsStateError);
    });
  });

  group('closing (§5.5)', () {
    test('the peer closing ends the client data connection', () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, [peer.addr]);
      final d = await connected(c, peer.addr);
      final got = Sink(d.input);
      peer.conns.single.add([1]);
      await peer.conns.single.close();
      await until(() => got.done);
      expect(got.bytes, [1], reason: 'queued bytes first');
    });

    test('the client closing ends the peer connection', () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, [peer.addr]);
      final d = await connected(c, peer.addr);
      // Enough to still be queued when the client's FIN arrives.
      d.output.add(List.filled(8 << 20, 4));
      await d.close();
      await until(() => peer.closed.isNotEmpty, const Duration(seconds: 15));
      expect(peer.received.single, hasLength(8 << 20));
    });

    test('a gentle close: what is queued for a slow peer still arrives',
        () async {
      final s = await up();
      final c = await client(s);
      // A peer that reads nothing until the client has closed.
      final srv = await ServerSocket.bind(lo, 0);
      closers.add(srv.close);
      final got = <int>[];
      final ended = Completer<void>();
      late StreamSubscription<Uint8List> sub;
      srv.listen((sock) {
        sub = sock.listen(got.addAll, onDone: ended.complete);
        sub.pause();
      });
      final pa = StunAddress(lo, srv.port);
      await tcpAllocation(c, [pa]);
      final d = await connected(c, pa);
      const n = 8 << 20;
      d.output.add(List.filled(n, 1));
      // Not awaited: the flush needs the peer to read.
      unawaited(d.close());
      await Future<void>.delayed(const Duration(milliseconds: 500));
      sub.resume();
      await ended.future.timeout(const Duration(seconds: 20));
      expect(got, hasLength(n));
    });

    test('the allocation going closes its data connections', () async {
      final s = await up();
      final c = await client(s);
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, [peer.addr]);
      final d = await connected(c, peer.addr);
      final got = Sink(d.input);
      expect((await call(c, 'refresh', () => c.refresh(0))).$2, isNull);
      await until(() => peer.closed.isNotEmpty);
      await until(() => got.done);
    });

    test('a data connection is not reaped as idle', () async {
      final s = TurnServer(ServerOptions(
          relay: const RelayOptions(ip: lo),
          allowLoopback: true,
          allowTcpRelay: true,
          unallocatedTimeout: 150,
          listInterfaces: fakeIfs));
      servers.add(s);
      await s
          .listen(const ListenConfig(transport: 'tcp', address: lo, port: 0));
      final c = TurnSocket(TurnSocketOptions(
          server: lo, port: portOf(s, 'tcp'), transportType: 'tcp'));
      closers.add(c.close);
      await c.connect();
      final peer = await Peer.open();
      closers.add(peer.srv.close);
      await tcpAllocation(c, [peer.addr]);
      final d = await connected(c, peer.addr);
      final got = Sink(d.input);
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(got.done, isFalse);
      peer.conns.single.add([3]);
      await until(() => got.bytes.length == 1);
    });
  });

  test('over TLS: the data connection is TLS too', () async {
    final cert = File('test/fixtures/cert.pem').readAsStringSync();
    final key = File('test/fixtures/key.pem').readAsStringSync();
    final s = TurnServer(ServerOptions(
        relay: const RelayOptions(ip: lo),
        allowLoopback: true,
        allowTcpRelay: true,
        tls: TlsOptions(cert: cert, key: key),
        listInterfaces: fakeIfs));
    servers.add(s);
    await s.listen(const ListenConfig(transport: 'tls', address: lo, port: 0));
    final c = TurnSocket(TurnSocketOptions(
        server: lo, port: portOf(s, 'tls'), transportType: 'tls', ca: cert));
    closers.add(c.close);
    await c.connect();
    final peer = await Peer.open();
    closers.add(peer.srv.close);
    await tcpAllocation(c, [peer.addr]);
    final d = await connected(c, peer.addr);
    expect(d.output, isA<SecureSocket>());
    final got = Sink(d.input);
    peer.conns.single.add([8]);
    await until(() => got.bytes.length == 1);
    d.output.add([9]);
    await until(() => peer.received.single.isNotEmpty);
  });
}
