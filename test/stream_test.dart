// TURN over streams: framing and the writer as units; then the TCP, TLS and
// WebSocket listeners end to end on loopback - admission, backpressure,
// handshake deadlines, idle closing - and the client over each transport.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

const lo = '127.0.0.1';
final certPem = File('test/fixtures/cert.pem').readAsStringSync();
final keyPem = File('test/fixtures/key.pem').readAsStringSync();

Future<List<NetIf>> fakeIfs() async =>
    const [NetIf(lo, v4: true, internal: true)];

Uint8List stunReq(int method, [List<StunAttribute> attrs = const []]) =>
    encodeMessage(method: method, attributes: attrs).buf;

Uint8List binding() => stunReq(StunMethod.binding);

/// An IOSink that records what is written; flush hangs while [blocked].
class FakeSink implements IOSink {
  final void Function(Uint8List) onAdd;
  bool blocked = false;
  final _waiting = <Completer<void>>[];
  FakeSink(this.onAdd);

  @override
  void add(List<int> data) => onAdd(Uint8List.fromList(data));

  @override
  Future<void> flush() {
    if (!blocked) return Future.value();
    final c = Completer<void>();
    _waiting.add(c);
    return c.future;
  }

  void unblock() {
    blocked = false;
    for (final c in _waiting) {
      c.complete();
    }
    _waiting.clear();
  }

  @override
  Future<void> close() async {}

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

/// A raw stream STUN client: frames in, frames out.
class RawStream {
  final Socket s;
  final frames = <Uint8List>[];
  final _framer = StreamFramer();
  bool done = false;
  RawStream(this.s) {
    s.listen((c) => _framer.add(c, frames.add),
        onError: (_) => done = true, onDone: () => done = true);
  }
  void send(List<int> b) => s.add(b);
  Future<StunMessage?> next([Duration t = const Duration(seconds: 2)]) async {
    final end = DateTime.now().add(t);
    while (frames.isEmpty) {
      if (DateTime.now().isAfter(end) || done) return null;
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    return decodeMessage(frames.removeAt(0));
  }
}

void main() {
  group('StreamFramer', () {
    test('frames split anywhere; ChannelData padded to 4', () {
      final a = stunReq(StunMethod.binding);
      final cd = padChannelDataForStream(encodeChannelData(0x4000, [1, 2, 3]));
      expect(cd, hasLength(8));
      final all = [...a, ...cd, ...a];
      for (final step in [1, 3, 7, all.length]) {
        final f = StreamFramer();
        final out = <Uint8List>[];
        for (var i = 0; i < all.length; i += step) {
          expect(
              f.add(all.sublist(i, (i + step).clamp(0, all.length)), out.add),
              isTrue);
        }
        expect(out.map((x) => x.length), [a.length, 8, a.length],
            reason: 'step $step');
        expect(f.pending, isEmpty);
      }
    });

    test('a bad first byte: false (strict) or skipped (resync)', () {
      final a = binding();
      final out = <Uint8List>[];
      expect(StreamFramer().add([0xFF, ...a], out.add), isFalse);
      expect(out, isEmpty);
      expect(
          StreamFramer(resync: true).add([0xFF, 0x80, ...a], out.add), isTrue);
      expect(out.single, a);
    });

    test('stop: nothing more', () {
      final f = StreamFramer();
      final out = <Uint8List>[];
      final a = binding();
      f.add([...a, ...a], (x) {
        out.add(x);
        f.stop();
      });
      expect(out, hasLength(1));
      f.add(a, out.add);
      expect(out, hasLength(1));
    });
  });

  group('StreamWriter', () {
    test('pending counts until flushed; batches while flushing', () async {
      final got = <int>[];
      final sink = FakeSink((b) => got.add(b.length))..blocked = true;
      final w = StreamWriter(sink);
      w.add(Uint8List(10));
      w.add(Uint8List(20));
      w.add(Uint8List(30));
      expect(w.pending, 60);
      expect(got, [10]); // the rest waits for the flush
      sink.unblock();
      await Future<void>.delayed(Duration.zero);
      await Future<void>.delayed(Duration.zero);
      expect(got, [10, 20, 30]);
      expect(w.pending, 0);
    });

    test('close writes what is queued first', () async {
      final got = <int>[];
      final sink = FakeSink((b) => got.add(b.length))..blocked = true;
      final w = StreamWriter(sink);
      w.add(Uint8List(1));
      w.add(Uint8List(2));
      final closing = w.close();
      sink.unblock();
      await closing;
      expect(got, [1, 2]);
      w.add(Uint8List(3));
      expect(got, [1, 2]);
    });

    test('a failed flush is reported once and closes it', () async {
      final errs = <Object>[];
      final sink = _ThrowingSink();
      final w = StreamWriter(sink, onError: errs.add);
      w.add(Uint8List(1));
      await Future<void>.delayed(Duration.zero);
      expect(errs, hasLength(1));
      expect(w.closed, isTrue);
    });
  });

  test('isRelayedData', () {
    expect(isRelayedData([0x40, 0, 0, 0]), isTrue);
    expect(isRelayedData([0x4F, 0]), isTrue);
    expect(isRelayedData([0x00, 0x17]), isTrue); // Data indication
    expect(isRelayedData([0x01, 0x01]), isFalse); // Binding success
    expect(isRelayedData([0x00, 0x01]), isFalse); // Binding request
    expect(isRelayedData([0x50]), isFalse);
    expect(isRelayedData([]), isFalse);
  });

  // ---------------------------------------------------------- e2e --

  final servers = <TurnServer>[];
  final closers = <FutureOr<void> Function()>[];
  var clientErrors = <Object>[];
  var serverErrors = <Object>[];

  setUp(() {
    clientErrors = [];
    serverErrors = [];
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
    expect(serverErrors, isEmpty, reason: 'server error');
  });

  ServerOptions so({
    AuthOptions auth = const AuthOptions(),
    TlsOptions? tls,
    int maxConnections = 0,
    int handshakeTimeout = 10000,
    int unallocatedTimeout = 30000,
  }) =>
      ServerOptions(
          auth: auth,
          tls: tls,
          relay: const RelayOptions(ip: lo),
          allowLoopback: true,
          maxConnections: maxConnections,
          handshakeTimeout: handshakeTimeout,
          unallocatedTimeout: unallocatedTimeout,
          listInterfaces: fakeIfs);

  Future<TurnServer> up(List<ListenConfig> listen, [ServerOptions? o]) async {
    final s = TurnServer(o ?? so());
    servers.add(s);
    s.on('error', (Object e) => serverErrors.add(e));
    s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
    await s.listen(listen);
    return s;
  }

  int portOf(TurnServer s, String transport) =>
      s.addresses.firstWhere((a) => a.transport == transport).port;

  ListenConfig lc(String transport, {String? path, ListenConfig? base}) =>
      ListenConfig(
          transport: transport,
          address: lo,
          port: 0,
          cert: base?.cert,
          key: base?.key,
          contextFor: base?.contextFor,
          path: path);

  Future<TurnSocket> client(TurnServer s, String transport,
      {String? user,
      String pw = 'pw',
      Object? ca,
      bool rejectUnauthorized = true,
      String? wsPath}) async {
    final c = TurnSocket(TurnSocketOptions(
        server: lo,
        port: portOf(s, transport),
        transportType: transport,
        authMech: user != null ? 'long-term' : 'none',
        username: user,
        password: pw,
        ca: ca ?? (transport == 'tls' || transport == 'wss' ? certPem : null),
        rejectUnauthorized: rejectUnauthorized,
        wsPath: wsPath));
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

  Future<StunAddress> allocate(TurnSocket c) async {
    final (m, code) = await call(c, 'allocate', () => c.allocate());
    expect(code, isNull, reason: 'allocate');
    return m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
  }

  Future<Peer> peerSocket() async {
    final p = Peer(await RawDatagramSocket.bind(lo, 0));
    closers.add(p.s.close);
    return p;
  }

  Future<(StunAddress, Uint8List, int?)?> nextData(TurnSocket c,
      [Duration t = const Duration(seconds: 2)]) {
    final done = Completer<(StunAddress, Uint8List, int?)?>();
    late void Function(StunAddress, Uint8List, int?) on;
    on = (p, d, ch) {
      c.off('data', on);
      if (!done.isCompleted) done.complete((p, d, ch));
    };
    c.on('data', on);
    return done.future.timeout(t, onTimeout: () {
      c.off('data', on);
      return null;
    });
  }

  Future<void> until(bool Function() cond,
      [Duration t = const Duration(seconds: 3)]) async {
    final end = DateTime.now().add(t);
    while (!cond()) {
      if (DateTime.now().isAfter(end)) fail('condition not met in $t');
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
  }

  /// A full relay round trip through [c]: Send out, ChannelData both ways
  /// (odd lengths, so the stream padding is exercised).
  Future<void> relayRoundTrip(TurnSocket c) async {
    final peer = await peerSocket();
    final relayed = await allocate(c);
    final pa = StunAddress(lo, peer.port);
    expect((await call(c, 'channel_bind', () => c.channelBind(0x4000, pa))).$2,
        isNull);
    var r = peer.recv();
    c.send(pa, [1, 2, 3]);
    expect(await r, [1, 2, 3]);
    r = peer.recv();
    c.sendChannel(0x4000, [4, 5, 6, 7, 8]);
    expect(await r, [4, 5, 6, 7, 8]);
    for (final n in [1, 2, 3, 5]) {
      final got = nextData(c);
      peer.s.send(List.filled(n, n), InternetAddress(lo), relayed.port);
      final (from, data, ch) = (await got)!;
      expect(from, pa);
      expect(data, List.filled(n, n));
      expect(ch, 0x4000);
    }
  }

  group('TCP', () {
    test('long-term auth, then relaying both ways', () async {
      final s = await up(
          [lc('tcp')],
          so(
              auth: const AuthOptions(
                  mechanism: 'long-term',
                  realm: 'r',
                  credentials: {'u': 'pw'})));
      final c = await client(s, 'tcp', user: 'u');
      await relayRoundTrip(c);
      expect(s.getClientCount(), 1);
      expect(s.getClients().keys.single, startsWith('tcp:$lo:'));
    });

    test('listen() with no transport starts UDP and TCP', () async {
      final s = TurnServer(so());
      servers.add(s);
      await s.listen(const ListenConfig(address: lo, port: 0));
      // Port 0 is the system's pick per socket, so the two may differ.
      expect(s.addresses.map((a) => a.transport).toSet(), {'udp', 'tcp'});
    });

    test(
        'responses over TCP carry FINGERPRINT; the client closing frees '
        'its client', () async {
      final s = await up([lc('tcp')]);
      final raw = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      raw.send(binding());
      final m = (await raw.next())!;
      expect(m.cls, StunClass.success);
      expect(m.has(StunAttr.fingerprint), isTrue);
      expect(s.getClientCount(), 1);
      await raw.s.close();
      await until(() => s.getClientCount() == 0);
      expect(s.getStats().activeConnections, 0);
    });

    test('bad framing closes the connection; the server carries on', () async {
      final s = await up([lc('tcp')]);
      final raw = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      raw.send(binding());
      expect(await raw.next(), isNotNull);
      raw.send([0xFF, 0xFF, 0xFF, 0xFF]);
      await until(() => raw.done);
      expect(clientErrors.single.toString(), contains('bad STUN framing'));
      clientErrors.clear();
      final ok = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      ok.send(binding());
      expect(await ok.next(), isNotNull);
    });

    test('nothing is read while accept decides; then it all is', () async {
      final s = await up([lc('tcp')]);
      final pending = <HookCallback>[];
      s.on('accept', (AcceptInfo i, HookCallback cb) {
        expect(i.transport, 'tcp');
        pending.add(cb);
      });
      final raw = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      raw.send(binding());
      raw.send(binding());
      await until(() => pending.isNotEmpty);
      expect(await raw.next(const Duration(milliseconds: 200)), isNull);
      pending.single(true);
      expect(await raw.next(), isNotNull);
      expect(await raw.next(), isNotNull);
    });

    test('refused by accept: closed', () async {
      final s = await up([lc('tcp')]);
      s.on('accept', (AcceptInfo _, HookCallback cb) => cb(false));
      final raw = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      raw.send(binding());
      await until(() => raw.done);
      expect(s.getClientCount(), 0);
    });

    test('maxConnections; draining refuses new ones', () async {
      final s = await up([lc('tcp')], so(maxConnections: 1));
      final a = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      a.send(binding());
      expect(await a.next(), isNotNull);
      final b = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      await until(() => b.done);
      s.setConfiguration({'maxConnections': 0});
      unawaited(s.drain(const Duration(seconds: 5)));
      var asked = 0;
      s.on('accept', (AcceptInfo _, HookCallback cb) {
        asked++;
        cb(true);
      });
      final c = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      await until(() => c.done);
      expect(asked, 0, reason: 'refused before admission');
      a.send(binding());
      expect(await a.next(), isNotNull, reason: 'existing clients served');
    });

    test('quiet with no allocation: closed; with one: kept', () async {
      final s = await up([lc('tcp')], so(unallocatedTimeout: 200));
      final idle = RawStream(await Socket.connect(lo, portOf(s, 'tcp')));
      idle.send(binding());
      expect(await idle.next(), isNotNull);
      final c = await client(s, 'tcp');
      await allocate(c);
      await until(() => idle.done);
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(s.getClientCount(), 1);
      expect(c.destroyed, isFalse);
    });

    test('stop closes stream connections', () async {
      final s = await up([lc('tcp')]);
      final c = await client(s, 'tcp');
      await allocate(c);
      var closed = false;
      c.on('close', () => closed = true);
      await s.stop();
      await until(() => closed);
    });

    test('handleStream: a port shared, the first bytes read by the caller',
        () async {
      final s = TurnServer(so());
      servers.add(s);
      s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
      final own = await ServerSocket.bind(lo, 0);
      closers.add(own.close);
      own.listen((sock) {
        final rest = StreamController<List<int>>();
        var first = true;
        sock.listen((chunk) {
          if (first) {
            first = false;
            // STUN: the top two bits of the first byte are zero.
            if (chunk[0] & 0xC0 != 0) {
              sock.destroy();
              return;
            }
            s.handleStream(StreamConnection(withHead(chunk, rest.stream), sock,
                StunAddress(lo, sock.remotePort), sock.destroy,
                local: StunAddress(lo, own.port)));
            return;
          }
          rest.add(chunk);
        }, onDone: rest.close);
      });
      final raw = RawStream(await Socket.connect(lo, own.port));
      raw.send(binding());
      final m = (await raw.next())!;
      expect(m.cls, StunClass.success);
      expect((m.getAttribute(StunAttr.xorMappedAddress) as StunAddress).port,
          raw.s.port);
    });

    test(
        'backpressure: relayed media dropped past the mark, responses '
        'never', () async {
      final s = TurnServer(so());
      servers.add(s);
      final client = Session();
      final sink = FakeSink((b) {
        final f = StreamFramer();
        f.add(b, client.message);
      });
      final input = StreamController<List<int>>();
      client.on(
          'message', (Uint8List b) => input.add(padChannelDataForStream(b)));
      s.handleStream(
          StreamConnection(input.stream, sink, StunAddress(lo, 40000), () {}));
      final ok = <String>[];
      client.on('success', (StunMessage m) => ok.add(m.methodName!));
      final peer = await peerSocket();
      final pa = StunAddress(lo, peer.port);
      client.allocate();
      await until(() => ok.contains('allocate'));
      client.channelBind(0x4000, pa);
      await until(() => ok.contains('channel_bind'));
      final relayed = s.getClients().values.single.getRelayAddress()!;

      sink.blocked = true;
      // A full send buffer makes send() return 0 (on Windows soon): retried.
      for (var i = 0; i < 600;) {
        if (peer.s.send(Uint8List(1000), InternetAddress(lo), relayed.port) >
            0) {
          i++;
        } else {
          await Future<void>.delayed(const Duration(milliseconds: 1));
        }
        if (i % 50 == 0) await Future<void>.delayed(Duration.zero);
      }
      await until(() => s.getStats().relayDropped > 0);
      // A response still goes into the queue.
      client.binding();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(ok.where((m) => m == 'binding'), isEmpty);
      sink.unblock();
      await until(() => ok.contains('binding'));
      await input.close();
    });
  });

  test('a stream with no source address is refused', () async {
    final s = TurnServer(so());
    servers.add(s);
    final errs = <Object>[];
    s.on('clientError', (Object e, ClientErrorInfo _) => errs.add(e));
    var destroyed = false;
    s.handleStream(StreamConnection(const Stream.empty(), FakeSink((_) {}),
        StunAddress('', 0), () => destroyed = true));
    expect(destroyed, isTrue);
    expect(errs.single.toString(), contains('without a source address'));
  });

  test('the client reassembles a response split across reads', () async {
    final srv = await ServerSocket.bind(lo, 0);
    closers.add(srv.close);
    srv.listen((sock) {
      final f = StreamFramer();
      sock.listen((chunk) => f.add(chunk, (req) async {
            final m = decodeMessage(req)!;
            final res = encodeMessage(
                method: m.method,
                cls: StunClass.success,
                transactionId: m.transactionId,
                attributes: [
                  StunAttribute(StunAttr.xorMappedAddress,
                      StunAddress(lo, sock.remotePort))
                ]).buf;
            sock.add(res.sublist(0, 10));
            await sock.flush();
            await Future<void>.delayed(const Duration(milliseconds: 50));
            sock.add(res.sublist(10));
          }));
    });
    final c = TurnSocket(
        TurnSocketOptions(server: lo, port: srv.port, transportType: 'tcp'));
    closers.add(c.close);
    await c.connect();
    expect((await call(c, 'binding', () => c.binding())).$2, isNull);
  });

  test('socketFromRaw: pausing the stream stops reading the socket', () async {
    final srv = await RawServerSocket.bind(lo, 0);
    closers.add(srv.close);
    final accepted = Completer<RawSocket>();
    srv.listen(accepted.complete);
    final peer = await Socket.connect(lo, srv.port);
    closers.add(peer.destroy);
    final raw = await accepted.future;
    final s = socketFromRaw(raw);
    expect(raw.readEventsEnabled, isFalse, reason: 'until listened to');
    final got = <int>[];
    final sub = s.listen(got.addAll);
    expect(raw.readEventsEnabled, isTrue);
    sub.pause();
    expect(raw.readEventsEnabled, isFalse);
    peer.add([1, 2, 3]);
    await peer.flush();
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(got, isEmpty);
    sub.resume();
    await until(() => got.length == 3);
    s.add([9]);
    await s.flush();
    s.destroy();
  });

  group('TLS', () {
    final tlsCfg = ListenConfig(cert: certPem, key: keyPem);

    test('relaying over TLS; FINGERPRINT as the client uses it', () async {
      final s = await up([lc('tls', base: tlsCfg)]);
      final c = await client(s, 'tls');
      await relayRoundTrip(c);
      final raw = RawStream(await SecureSocket.connect(lo, portOf(s, 'tls'),
          onBadCertificate: (_) => true));
      // The client side leaves it out over TLS (RFC 8489 §7); the server
      // mirrors whichever the client does.
      raw.send(encodeMessage(fingerprint: false).buf);
      expect((await raw.next())!.has(StunAttr.fingerprint), isFalse);
      raw.send(binding());
      expect((await raw.next())!.has(StunAttr.fingerprint), isTrue);
    });

    test('cert and key from ServerOptions.tls; ALPN stun.turn', () async {
      final s = await up(
          [lc('tls')], so(tls: TlsOptions(cert: certPem, key: keyPem)));
      final sock = await SecureSocket.connect(lo, portOf(s, 'tls'),
          onBadCertificate: (_) => true, supportedProtocols: ['stun.turn']);
      closers.add(sock.destroy);
      expect(sock.selectedProtocol, 'stun.turn');
    });

    test('the certificate is checked unless told otherwise', () async {
      final s = await up([lc('tls', base: tlsCfg)]);
      final c = TurnSocket(TurnSocketOptions(
          server: lo, port: portOf(s, 'tls'), transportType: 'tls'));
      closers.add(c.close);
      await expectLater(c.connect(), throwsA(isA<HandshakeException>()));
      await until(() => clientErrors.isNotEmpty);
      clientErrors.clear();
      final ok = await client(s, 'tls', ca: null, rejectUnauthorized: false);
      expect((await call(ok, 'binding', () => ok.binding())).$2, isNull);
    });

    test('contextFor chooses per connection, by local address', () async {
      final seen = <TlsConnectionInfo>[];
      final ctx = SecurityContext(withTrustedRoots: false)
        ..useCertificateChainBytes(certPem.codeUnits)
        ..usePrivateKeyBytes(keyPem.codeUnits);
      final s = await up([
        lc('tls', base: ListenConfig(contextFor: (i) {
          seen.add(i);
          return ctx;
        }))
      ]);
      final c = await client(s, 'tls');
      await call(c, 'binding', () => c.binding());
      expect(seen.single.local, StunAddress(lo, portOf(s, 'tls')));
      expect(seen.single.transport, 'tls');
    });

    test('no certificate: the listener is an error', () async {
      final s = TurnServer(so());
      servers.add(s);
      final errs = <Object>[];
      s.on('error', (Object e) => errs.add(e));
      await s.listen(lc('tls'));
      expect((errs.single as ListenError).transport, 'tls');
      expect(s.isHealthy(), isFalse);
    });

    test('a broken key is an error, not a crash', () async {
      final s = TurnServer(so());
      servers.add(s);
      final errs = <Object>[];
      s.on('error', (Object e) => errs.add(e));
      await s.listen(lc('tls',
          base: ListenConfig(cert: certPem, key: '-----BEGIN nonsense')));
      expect(errs.single, isA<ListenError>());
      // The failed load leaves a BoringSSL error behind; the next, good,
      // listener must not trip over it.
      await s.listen(lc('tls', base: ListenConfig(cert: certPem, key: keyPem)));
      expect(errs, hasLength(1));
      final c = await client(s, 'tls');
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    });

    test('a silent connection: handshake timeout, counted meanwhile', () async {
      final s = await up([lc('tls', base: tlsCfg)],
          so(handshakeTimeout: 200, maxConnections: 1));
      final tlsErrs = <Object>[];
      s.on('tlsClientError', (Object e, TlsConnectionInfo i) => tlsErrs.add(e));
      final silent = RawStream(await Socket.connect(lo, portOf(s, 'tls')));
      await until(() => s.context.pendingHandshakes == 1);
      // The pending one holds the only slot.
      final second = RawStream(await Socket.connect(lo, portOf(s, 'tls')));
      await until(() => second.done);
      await until(() => silent.done);
      expect(tlsErrs.single, isA<TimeoutException>());
      expect(s.context.pendingHandshakes, 0);
      expect(clientErrors.single, isA<TimeoutException>());
      clientErrors.clear();
    });
  });

  group('WebSocket', () {
    test('ws: relaying', () async {
      final s = await up([lc('ws')]);
      final c = await client(s, 'ws');
      await relayRoundTrip(c);
      expect(s.getClients().keys.single, startsWith('ws:$lo:'));
    });

    test('wss: relaying', () async {
      final s =
          await up([lc('wss', base: ListenConfig(cert: certPem, key: keyPem))]);
      final c = await client(s, 'wss');
      await relayRoundTrip(c);
    });

    test('wss without a certificate: never a cleartext fallback', () async {
      final s = TurnServer(so());
      servers.add(s);
      final errs = <Object>[];
      s.on('error', (Object e) => errs.add(e));
      await s.listen(lc('wss'));
      expect((errs.single as ListenError).transport, 'wss');
    });

    test('path: others get 404; a plain request 426', () async {
      final s = await up([lc('ws', path: '/turn')]);
      final http = HttpClient();
      closers.add(() => http.close(force: true));
      final port = portOf(s, 'ws');
      final r1 = await (await http.get(lo, port, '/other')).close();
      expect(r1.statusCode, 404);
      final r2 = await (await http.get(lo, port, '/turn')).close();
      expect(r2.statusCode, 426);
      final c = await client(s, 'ws', wsPath: '/turn');
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
      expect(s.context.pendingHandshakes, 0);
    });

    test('frames during a deferred accept are held, not dropped', () async {
      final s = await up([lc('ws')]);
      s.on('accept', (AcceptInfo i, HookCallback cb) {
        expect(i.transport, 'ws');
        Timer(const Duration(milliseconds: 150), () => cb(true));
      });
      final c = await client(s, 'ws');
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    });

    test('wss: rejectUnauthorized false accepts an unknown certificate',
        () async {
      final s =
          await up([lc('wss', base: ListenConfig(cert: certPem, key: keyPem))]);
      final c = TurnSocket(TurnSocketOptions(
          server: lo,
          port: portOf(s, 'wss'),
          transportType: 'wss',
          rejectUnauthorized: false));
      closers.add(c.close);
      await c.connect();
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    });

    test('at most 32 frames are held while accept decides', () async {
      final s = await up([lc('ws')]);
      void Function(bool)? decide;
      s.on('accept', (AcceptInfo _, HookCallback cb) => decide = cb);
      final ws = await WebSocket.connect('ws://$lo:${portOf(s, 'ws')}/');
      closers.add(() => ws.close());
      var answers = 0;
      ws.listen((_) => answers++);
      for (var i = 0; i < 40; i++) {
        ws.add(binding());
      }
      await until(() => decide != null);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      decide!(true);
      await until(() => answers == 32);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(answers, 32);
    });

    test('refused: closed', () async {
      final s = await up([lc('ws')]);
      s.on('accept', (AcceptInfo _, HookCallback cb) => cb(false));
      final c = await client(s, 'ws');
      var closed = false;
      c.on('close', () => closed = true);
      c.binding();
      await until(() => closed);
      expect(s.getClientCount(), 0);
    });

    test('a silent connection: handshake timeout', () async {
      final s = await up([lc('ws')], so(handshakeTimeout: 150));
      final silent = RawStream(await Socket.connect(lo, portOf(s, 'ws')));
      await until(() => s.context.pendingHandshakes == 1);
      await until(() => silent.done);
      expect(s.context.pendingHandshakes, 0);
      expect(clientErrors.single, isA<TimeoutException>());
      clientErrors.clear();
    });

    test('wss: a silent connection is cut off too (TLS + Upgrade)', () async {
      final s = await up(
          [lc('wss', base: ListenConfig(cert: certPem, key: keyPem))],
          so(handshakeTimeout: 300));
      // Through TLS, then no Upgrade.
      final sock = await SecureSocket.connect(lo, portOf(s, 'wss'),
          onBadCertificate: (_) => true);
      final silent = RawStream(sock);
      await until(() => s.context.pendingHandshakes == 1);
      await until(() => silent.done);
      expect(s.context.pendingHandshakes, 0);
      clientErrors.clear();
    });

    test('handleWebSocket: a WebSocket server of the caller', () async {
      final s = TurnServer(so());
      servers.add(s);
      final http = await HttpServer.bind(lo, 0);
      closers.add(() => http.close(force: true));
      http.listen((req) async {
        final ws = await WebSocketTransformer.upgrade(req);
        s.handleWebSocket(ws, StunAddress(lo, req.connectionInfo!.remotePort));
      });
      final ws = await WebSocket.connect('ws://$lo:${http.port}/');
      closers.add(() => ws.close());
      final got = Completer<StunMessage>();
      ws.listen((m) => got.complete(decodeMessage(m as Uint8List)!));
      ws.add(binding());
      expect((await got.future).cls, StunClass.success);
      expect(s.getClientCount(), 1);
    });
  });
}

/// A UDP peer: one subscription, datagrams queued.
class Peer {
  final RawDatagramSocket s;
  final _q = <Uint8List>[];
  Peer(this.s) {
    s.listen((e) {
      Datagram? d;
      while ((d = s.receive()) != null) {
        _q.add(d!.data);
      }
    });
  }
  int get port => s.port;
  Future<Uint8List?> recv([Duration t = const Duration(seconds: 2)]) async {
    final end = DateTime.now().add(t);
    while (_q.isEmpty) {
      if (DateTime.now().isAfter(end)) return null;
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    return _q.removeAt(0);
  }
}

class _ThrowingSink implements IOSink {
  @override
  void add(List<int> data) {}
  @override
  Future<void> flush() => Future.error(const SocketException('reset'));
  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}
