// The server over real UDP sockets on loopback: listeners, stateless
// Binding and 401, admission, hooks, built-in limits, relaying (to peers, to
// relays of this process, to relay.local), idle reaping, drain/stop,
// external socket mode and live configuration.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

const lo = '127.0.0.1';
const peerPublic = '8.8.4.4';
// An address of "this machine" (in the fake interface list) - not loopback,
// so only the own-address rule can refuse it.
const ownPublic = '8.8.8.8';

Future<List<NetIf>> fakeIfs() async => const [
      NetIf(lo, v4: true, internal: true),
      NetIf(ownPublic, v4: true),
    ];

ServerOptions so({
  AuthOptions auth = const AuthOptions(),
  RelayOptions relay = const RelayOptions(ip: lo),
  String? software,
  RealmCallback? realmCallback,
  RelayCallback? relayCallback,
  bool secureStun = false,
  bool allowLoopback = true,
  int maxConnections = 0,
  int userQuota = 0,
  int totalQuota = 0,
  int ipQuota = 0,
  int maxDataSize = 0,
  int maxPermissionsPerAllocation = 1024,
  int maxChannelsPerAllocation = 1024,
  int idleTimeout = 300000,
  int unallocatedTimeout = 30000,
  int hookTimeout = 5000,
  RawDatagramSocket? socket,
  InterfaceLister listInterfaces = fakeIfs,
}) =>
    ServerOptions(
      auth: auth,
      relay: relay,
      software: software,
      realmCallback: realmCallback,
      relayCallback: relayCallback,
      secureStun: secureStun,
      allowLoopback: allowLoopback,
      maxConnections: maxConnections,
      userQuota: userQuota,
      totalQuota: totalQuota,
      ipQuota: ipQuota,
      maxDataSize: maxDataSize,
      maxPermissionsPerAllocation: maxPermissionsPerAllocation,
      maxChannelsPerAllocation: maxChannelsPerAllocation,
      idleTimeout: idleTimeout,
      unallocatedTimeout: unallocatedTimeout,
      hookTimeout: hookTimeout,
      socket: socket,
      listInterfaces: listInterfaces,
    );

const ltAuth = AuthOptions(
    mechanism: 'long-term',
    realm: 'test',
    credentials: {'alice': 'pw', 'bob': 'pw'});

/// A bare UDP socket: a peer, or a raw STUN client.
class Udp {
  final RawDatagramSocket s;
  final _queue = <Datagram>[];
  Completer<void>? _wake;
  Udp._(this.s) {
    s.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = s.receive()) != null) {
        _queue.add(d!);
      }
      _wake?.complete();
      _wake = null;
    });
  }
  static Future<Udp> open([String host = lo]) async =>
      Udp._(await RawDatagramSocket.bind(host, 0));

  int get port => s.port;
  StunAddress get addr => StunAddress(lo, s.port);

  void sendTo(List<int> b, int port, [String host = lo]) =>
      s.send(b, InternetAddress(host), port);

  /// The next datagram; null if none comes within [t].
  Future<Datagram?> recv([Duration t = const Duration(seconds: 2)]) async {
    final end = DateTime.now().add(t);
    while (_queue.isEmpty) {
      final left = end.difference(DateTime.now());
      if (left <= Duration.zero) return null;
      _wake = Completer<void>();
      await _wake!.future.timeout(left, onTimeout: () {});
    }
    return _queue.removeAt(0);
  }

  Future<StunMessage?> recvStun(
      [Duration t = const Duration(seconds: 2)]) async {
    final d = await recv(t);
    return d == null ? null : decodeMessage(d.data);
  }

  void close() => s.close();
}

Uint8List request(int method,
        [List<StunAttribute> attrs = const [], Uint8List? tid]) =>
    encodeMessage(
            method: method,
            cls: StunClass.request,
            transactionId: tid,
            attributes: attrs)
        .buf;

int? errorCode(StunMessage m) =>
    (m.getAttribute(StunAttr.errorCode) as StunErrorValue?)?.code;

const short = Duration(milliseconds: 300);

void main() {
  final servers = <TurnServer>[];
  final closers = <void Function()>[];
  var serverErrors = <Object>[];
  var clientErrors = <Object>[];

  setUp(() {
    serverErrors = [];
    clientErrors = [];
  });

  tearDown(() async {
    for (final c in closers.reversed) {
      c();
    }
    closers.clear();
    for (final s in servers) {
      await s.stop();
    }
    servers.clear();
    // A swallowed exception anywhere in a client is a failure.
    expect(clientErrors, isEmpty, reason: 'clientError');
    expect(serverErrors, isEmpty, reason: 'server error');
  });

  Future<TurnServer> up([ServerOptions? o]) async {
    final s = TurnServer(o ?? so());
    servers.add(s);
    s.on('error', (Object e) => serverErrors.add(e));
    s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
    await s.listen(const ListenConfig(transport: 'udp', address: lo, port: 0));
    return s;
  }

  int portOf(TurnServer s) => s.addresses.first.port;

  Future<Udp> udp() async {
    final u = await Udp.open();
    closers.add(u.close);
    return u;
  }

  Future<TurnSocket> client(TurnServer s,
      {String? user, String pw = 'pw', int? port}) async {
    final c = TurnSocket(TurnSocketOptions(
        server: lo,
        port: port ?? portOf(s),
        authMech: user != null ? 'long-term' : 'none',
        username: user,
        password: pw));
    c.on('error', (Object e) => clientErrors.add(e));
    closers.add(c.close);
    await c.connect();
    return c;
  }

  /// Run a client request; its final response and error code (null on
  /// success).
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

  Future<StunAddress> allocate(TurnSocket c,
      {Object? evenPort, Uint8List? token, int? family}) async {
    final (m, code) = await call(
        c,
        'allocate',
        () => c.allocate(
            evenPort: evenPort,
            reservationToken: token,
            requestedAddressFamily: family));
    expect(code, isNull, reason: 'allocate failed');
    return m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
  }

  Future<int?> allocateCode(TurnSocket c,
      {Object? evenPort, Uint8List? token, int? family}) async {
    final (_, code) = await call(
        c,
        'allocate',
        () => c.allocate(
            evenPort: evenPort,
            reservationToken: token,
            requestedAddressFamily: family));
    return code;
  }

  Future<int?> permit(TurnSocket c, List<Object> peers) async =>
      (await call(c, 'create_permission', () => c.createPermission(peers))).$2;

  Future<int?> bindChannel(TurnSocket c, int n, Object peer) async =>
      (await call(c, 'channel_bind', () => c.channelBind(n, peer))).$2;

  Future<int?> refresh(TurnSocket c, int lifetime) async =>
      (await call(c, 'refresh', () => c.refresh(lifetime))).$2;

  /// The next 'data' event of [c]; null if none within [t].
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

  group('construction', () {
    test("long-term without a realm (or realmCallback) fails at once", () {
      expect(
          () => TurnServer(
              const ServerOptions(auth: AuthOptions(mechanism: 'long-term'))),
          throwsArgumentError);
      TurnServer(ServerOptions(
          auth: const AuthOptions(mechanism: 'long-term'),
          realmCallback: (_, cb) => cb('r')));
    });

    test('a typo in a peer range fails at once', () {
      expect(
          () => TurnServer(const ServerOptions(allowedPeers: ['10.0.0.0/33'])),
          throwsFormatException);
      expect(() => TurnServer(const ServerOptions(deniedPeers: ['nope'])),
          throwsFormatException);
    });
  });

  group('listeners', () {
    test("'listening' reports the bound port; isHealthy follows", () async {
      final s = TurnServer(so());
      servers.add(s);
      final seen = <ListeningInfo>[];
      s.on('listening', (ListeningInfo i) => seen.add(i));
      expect(s.isHealthy(), isFalse);
      await s
          .listen(const ListenConfig(transport: 'udp', address: lo, port: 0));
      expect(seen.single.transport, 'udp');
      expect(seen.single.address, lo);
      expect(seen.single.port, greaterThan(0));
      expect(s.isHealthy(), isTrue);
      await s.stop();
      expect(s.isHealthy(), isFalse);
    });

    test('a port in use is an annotated error, not a silent second listener',
        () async {
      final busy = await udp();
      final s = TurnServer(so());
      servers.add(s);
      final errs = <Object>[];
      s.on('error', (Object e) => errs.add(e));
      await s
          .listen(ListenConfig(transport: 'udp', address: lo, port: busy.port));
      final e = errs.single as ListenError;
      expect((e.transport, e.address, e.port), ('udp', lo, busy.port));
      expect(s.isHealthy(), isFalse);
    });

    test('with no error listener the failure is thrown', () async {
      final busy = await udp();
      final s = TurnServer(so());
      servers.add(s);
      await expectLater(
          s.listen(
              ListenConfig(transport: 'udp', address: lo, port: busy.port)),
          throwsA(isA<ListenError>()));
    });

    test('an unknown transport is an error', () async {
      final s = TurnServer(so());
      servers.add(s);
      final errs = <Object>[];
      s.on('error', (Object e) => errs.add(e));
      await s.listen(const ListenConfig(transport: 'sctp', port: 0));
      expect(errs.single, isA<ArgumentError>());
    });

    test('each listen() starts only what it adds', () async {
      final s = await up();
      await s
          .listen(const ListenConfig(transport: 'udp', address: lo, port: 0));
      expect(s.addresses, hasLength(2));
    });

    group('the unspecified address, split per interface', () {
      Future<int> freePort() async {
        final t = await RawDatagramSocket.bind(lo, 0);
        final p = t.port;
        t.close();
        return p;
      }

      Future<List<ListeningInfo>> listenOn(
          String address, int port, List<NetIf> ifs,
          {bool? perAddress}) async {
        final s = TurnServer(so(listInterfaces: () async => ifs));
        servers.add(s);
        await s.listen(ListenConfig(
            transport: 'udp',
            address: address,
            port: port,
            perAddress: perAddress));
        return s.addresses;
      }

      test('0.0.0.0: one socket per IPv4 address', () async {
        final p = await freePort();
        final a = await listenOn('0.0.0.0', p, const [
          NetIf(lo, v4: true, internal: true),
          NetIf('127.0.0.2', v4: true, internal: true),
          NetIf('::1', v4: false, internal: true),
        ]);
        expect(a.map((x) => '${x.address}:${x.port}').toSet(),
            {'$lo:$p', '127.0.0.2:$p'});
      });

      test('a single address: bound as given', () async {
        final p = await freePort();
        final a = await listenOn('0.0.0.0', p, const [NetIf(lo, v4: true)]);
        expect(a.single.address, '0.0.0.0');
      });

      test('::: both families, link-local IPv6 left out', () async {
        final p = await freePort();
        final a = await listenOn('::', p, const [
          NetIf(lo, v4: true, internal: true),
          NetIf('fe80::1', v4: false),
          NetIf('::1', v4: false, internal: true),
        ]);
        expect(a.map((x) => x.address).toSet(), {lo, '::1'});
      });

      test('not split: port 0, or perAddress false', () async {
        const ifs = [NetIf(lo, v4: true, internal: true)];
        final a = await listenOn('0.0.0.0', 0, ifs);
        expect(a.single.address, '0.0.0.0');
        final p = await freePort();
        // Two addresses, so a split would show.
        final b = await listenOn('0.0.0.0', p,
            [...ifs, const NetIf('127.0.0.2', v4: true, internal: true)],
            perAddress: false);
        expect(b.single.address, '0.0.0.0');
      });
    });
  });

  group('stateless Binding', () {
    test('answered with XOR-MAPPED-ADDRESS (+SOFTWARE), no client kept',
        () async {
      final s = await up(so(software: 'dart-turn'));
      final u = await udp();
      final conns = <TurnSocket>[];
      s.on('connection', (TurnSocket c) => conns.add(c));
      u.sendTo(request(StunMethod.binding), portOf(s));
      final m = (await u.recvStun())!;
      expect(m.cls, StunClass.success);
      expect(m.getAttribute(StunAttr.xorMappedAddress), u.addr);
      expect(m.getAttribute(StunAttr.software), 'dart-turn');
      expect(m.has(StunAttr.fingerprint), isTrue);
      expect(conns, isEmpty);
      expect(s.getClientCount(), 0);
    });

    test('a comprehension-required attribute takes the usual path', () async {
      final s = await up();
      final u = await udp();
      u.sendTo(
          request(StunMethod.binding,
              [const StunAttribute(StunAttr.username, 'x:y')]),
          portOf(s));
      expect((await u.recvStun())!.cls, StunClass.success);
      expect(s.getClientCount(), 1);
    });

    test('secureStun: never stateless', () async {
      final s = await up(so(secureStun: true));
      final u = await udp();
      u.sendTo(request(StunMethod.binding), portOf(s));
      await u.recv(short);
      expect(s.getClientCount(), 1);
    });

    test('a bad FINGERPRINT is dropped', () async {
      final s = await up();
      final u = await udp();
      final b = request(StunMethod.binding);
      b[b.length - 1] ^= 1;
      u.sendTo(b, portOf(s));
      expect(await u.recv(short), isNull);
      expect(s.getClientCount(), 0);
    });

    test("'accept' and beforeBindingResponse still decide", () async {
      final s = await up();
      final u = await udp();
      var accept = false, respond = true;
      s.on('accept', (AcceptInfo i, HookCallback cb) {
        expect((i.source, i.transport), (u.addr, 'udp'));
        cb(accept);
      });
      s.on('beforeBindingResponse', (BindingInfo i, HookCallback cb) {
        expect((i.source, i.transport), (u.addr, 'udp'));
        cb(respond);
      });
      u.sendTo(request(StunMethod.binding), portOf(s));
      expect(await u.recv(short), isNull);
      accept = true;
      respond = false;
      u.sendTo(request(StunMethod.binding), portOf(s));
      expect(await u.recv(short), isNull);
      respond = true;
      u.sendTo(request(StunMethod.binding), portOf(s));
      expect(await u.recv(), isNotNull);
    });
  });

  group('stateless 401', () {
    test('the first unauthenticated request: challenged, no client', () async {
      final s = await up(so(auth: ltAuth, software: 'sw'));
      final u = await udp();
      u.sendTo(
          request(StunMethod.allocate,
              [const StunAttribute(StunAttr.requestedTransport, 17)]),
          portOf(s));
      final m = (await u.recvStun())!;
      expect(m.method, StunMethod.allocate);
      expect(errorCode(m), 401);
      expect(m.getAttribute(StunAttr.realm), 'test');
      expect(m.getAttribute(StunAttr.nonce), startsWith(serverNonceCookie));
      expect(m.getAttribute(StunAttr.passwordAlgorithms),
          [PasswordAlgorithm(PasswordAlgorithmId.md5)]);
      expect(m.getAttribute(StunAttr.software), 'sw');
      expect(s.getClientCount(), 0);
    });

    test('its nonce is accepted by the client made for the retry', () async {
      final s = await up(so(auth: ltAuth));
      final conns = <TurnSocket>[];
      s.on('connection', (TurnSocket c) => conns.add(c));
      final c = await client(s, user: 'alice');
      final relayed = await allocate(c);
      expect(relayed.ip, lo);
      expect(conns, hasLength(1));
    });

    test('an unknown comprehension-required attribute: left to the Session',
        () async {
      final s = await up(so(auth: ltAuth));
      final u = await udp();
      u.sendTo(
          request(StunMethod.allocate, [
            const StunAttribute(StunAttr.requestedTransport, 17),
            StunAttribute(0x7FF0, null, Uint8List(4)),
          ]),
          portOf(s));
      // The Session authenticates first (RFC 8489 §6.3.1), then sends 420.
      expect(errorCode((await u.recvStun())!), 401);
      expect(s.getClientCount(), 1);
    });

    test('a Binding is not challenged', () async {
      final s = await up(so(auth: ltAuth, secureStun: false));
      final u = await udp();
      u.sendTo(request(StunMethod.binding), portOf(s));
      expect((await u.recvStun())!.cls, StunClass.success);
    });
  });

  group('admission', () {
    test('only a STUN request opens a client', () async {
      final s = await up();
      final u = await udp();
      u.sendTo(
          encodeMessage(
              method: StunMethod.send,
              cls: StunClass.indication,
              attributes: [
                StunAttribute(StunAttr.xorPeerAddress, StunAddress(lo, 9)),
                StunAttribute(StunAttr.data, Uint8List(4)),
              ]).buf,
          portOf(s));
      u.sendTo(encodeChannelData(0x4000, [1, 2, 3]), portOf(s));
      u.sendTo(Uint8List(40), portOf(s)); // a zero cookie
      u.sendTo([1, 2, 3], portOf(s));
      // A response is not a request.
      u.sendTo(
          encodeMessage(method: StunMethod.binding, cls: StunClass.success).buf,
          portOf(s));
      expect(await u.recv(short), isNull);
      expect(s.getClientCount(), 0);
    });

    test('maxConnections', () async {
      final s = await up(so(maxConnections: 1));
      final a = await udp(), b = await udp();
      a.sendTo(request(StunMethod.refresh), portOf(s));
      expect(errorCode((await a.recvStun())!), 437);
      b.sendTo(request(StunMethod.refresh), portOf(s));
      expect(await b.recv(short), isNull);
      expect(s.getClientCount(), 1);
      // Stateless answers need no slot.
      b.sendTo(request(StunMethod.binding), portOf(s));
      expect(await b.recv(), isNotNull);
    });

    test('datagrams during a pending accept are dropped, not queued', () async {
      final s = await up();
      final u = await udp();
      final pending = <HookCallback>[];
      s.on('accept', (AcceptInfo _, HookCallback cb) => pending.add(cb));
      var conns = 0;
      s.on('connection', (TurnSocket _) => conns++);
      final t1 = generateTransactionId();
      u.sendTo(request(StunMethod.refresh, const [], t1), portOf(s));
      await until(() => pending.isNotEmpty);
      u.sendTo(request(StunMethod.refresh), portOf(s));
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(pending, hasLength(1));
      pending.single(true);
      final m = (await u.recvStun())!;
      expect(m.transactionId, t1);
      expect(await u.recv(short), isNull);
      expect(conns, 1);
    });

    test('an accept hook that never answers refuses after hookTimeout',
        () async {
      final s = await up(so(hookTimeout: 100));
      final u = await udp();
      var asked = 0;
      s.on('accept', (AcceptInfo _, HookCallback cb) => asked++);
      u.sendTo(request(StunMethod.refresh), portOf(s));
      expect(await u.recv(short), isNull);
      expect(s.getClientCount(), 0);
      expect(s.context.pendingAccepts, isEmpty);
      u.sendTo(request(StunMethod.refresh), portOf(s));
      await until(() => asked == 2);
    });

    group('realmCallback', () {
      Future<StunMessage?> challenge(TurnServer s, Udp u) async {
        u.sendTo(
            request(StunMethod.allocate,
                [const StunAttribute(StunAttr.requestedTransport, 17)]),
            portOf(s));
        return u.recvStun(short);
      }

      test('answered later, with the realm for this client', () async {
        final s = await up(so(
            auth: ltAuth,
            realmCallback: (info, cb) {
              expect(info.transport, 'udp');
              expect(info.ip, lo);
              Timer(const Duration(milliseconds: 20), () => cb('tenant-a'));
            }));
        final m = (await challenge(s, await udp()))!;
        expect(errorCode(m), 401);
        expect(m.getAttribute(StunAttr.realm), 'tenant-a');
      });

      test("the tenant's own credentials", () async {
        final s = await up(so(
            auth: ltAuth,
            realmCallback: (info, cb) => cb(const RealmResult(
                realm: 'tenant-b', credentials: {'carol': 'pw3'}))));
        expect((await challenge(s, await udp()))!.getAttribute(StunAttr.realm),
            'tenant-b');
        final c = await client(s, user: 'carol', pw: 'pw3');
        await allocate(c);
        final a = await client(s, user: 'alice');
        expect(await allocateCode(a), 401);
      });

      test('throwing refuses the client and is an error', () async {
        final s = await up(
            so(auth: ltAuth, realmCallback: (_, __) => throw StateError('db')));
        expect(await challenge(s, await udp()), isNull);
        expect(serverErrors.single, isA<StateError>());
        serverErrors.clear();
      });

      test('a late answer after throwing is not taken', () async {
        final s = await up(so(
            auth: ltAuth,
            hookTimeout: 1000,
            realmCallback: (_, cb) {
              Timer.run(() => cb('late'));
              throw StateError('db');
            }));
        expect(await challenge(s, await udp()), isNull);
        serverErrors.clear();
      });

      test('never answering refuses after hookTimeout', () async {
        final s = await up(
            so(auth: ltAuth, hookTimeout: 100, realmCallback: (_, __) {}));
        expect(await challenge(s, await udp()), isNull);
      });

      test('an answer after hookTimeout is ignored', () async {
        final s = await up(so(
            auth: ltAuth,
            hookTimeout: 50,
            realmCallback: (_, cb) =>
                Timer(const Duration(milliseconds: 150), () => cb('late'))));
        expect(await challenge(s, await udp()), isNull);
      });

      test('long-term with no realm at all refuses', () async {
        final s = await up(so(
            auth: const AuthOptions(mechanism: 'long-term'),
            realmCallback: (_, cb) => cb(null)));
        expect(await challenge(s, await udp()), isNull);
        expect(s.getClientCount(), 0);
      });

      test(
          'a tenant without long-term auth is served (upstream: never '
          'answered)', () async {
        final s = await up(so(
            auth: ltAuth,
            realmCallback: (_, cb) =>
                cb(const RealmResult(mechanism: 'none'))));
        final c = await client(s);
        expect((await allocate(c)).ip, lo);
      });

      test('... and still counts against maxConnections', () async {
        final s = await up(so(
            auth: ltAuth,
            maxConnections: 1,
            realmCallback: (_, cb) =>
                cb(const RealmResult(mechanism: 'none'))));
        await allocate(await client(s));
        expect(await challenge(s, await udp()), isNull);
        expect(s.getClientCount(), 1);
      });

      test(
          'a long-term tenant on a server without auth: challenged '
          'statelessly', () async {
        final s = await up(so(
            realmCallback: (_, cb) => cb(
                const RealmResult(realm: 'tenant-c', mechanism: 'long-term'))));
        final m = (await challenge(s, await udp()))!;
        expect(errorCode(m), 401);
        expect(m.getAttribute(StunAttr.realm), 'tenant-c');
        expect(s.getClientCount(), 0);
      });
    });
  });

  group('allocations', () {
    test('relayed address from the range, counted, released', () async {
      final s = await up(
          so(relay: const RelayOptions(ip: lo, portRange: (40000, 40999))));
      final events = <String>[];
      s.on('allocate', (TurnSocket _, Allocation a) => events.add('allocate'));
      s.on('allocate:expired',
          (TurnSocket _, Allocation a) => events.add('expired'));
      final c = await client(s);
      final relayed = await allocate(c);
      expect(relayed.ip, lo);
      expect(relayed.port, inInclusiveRange(40000, 40999));
      expect(s.getStats().activeAllocations, 1);
      expect(s.getStats().totalAllocations, 1);
      expect(s.context.ipAllocations, {lo: 1});
      expect(s.context.userAllocations, {'_anon': 1});
      expect(await refresh(c, 0), isNull);
      expect(events, ['allocate', 'expired']);
      expect(s.getStats().activeAllocations, 0);
      // Zero counts are deleted, not kept.
      expect(s.context.ipAllocations, isEmpty);
      expect(s.context.userAllocations, isEmpty);
      // The port is free again.
      (await RawDatagramSocket.bind(lo, relayed.port, reuseAddress: false))
          .close();
    });

    test('no free port in the range: 508, and no expiry for it', () async {
      final busy = await udp();
      final s = await up(
          so(relay: RelayOptions(ip: lo, portRange: (busy.port, busy.port))));
      var expired = 0;
      s.on('allocate:expired', (TurnSocket _, Allocation __) => expired++);
      final c = await client(s);
      expect(await allocateCode(c), 508);
      expect(expired, 0);
      expect(s.getStats().activeAllocations, 0);
    });

    test('an IPv6 relay asked of an IPv4 relay address: 440', () async {
      final s = await up();
      final c = await client(s);
      expect(await allocateCode(c, family: StunFamily.ipv6), 440);
    });

    test('externalIp is announced; setConfiguration reaches existing clients',
        () async {
      final s = await up(
          so(relay: const RelayOptions(ip: lo, externalIp: '203.0.113.7')));
      final c = await client(s);
      expect((await allocate(c)).ip, '203.0.113.7');
      expect(isOwnRelayIp('203.0.113.7'), isTrue);
      await refresh(c, 0);
      expect(isOwnRelayIp('203.0.113.7'), isFalse);
      s.setConfiguration({
        'relay': {'externalIp': '203.0.113.9'}
      });
      expect((await allocate(c)).ip, '203.0.113.9');
    });

    test('the announced external address is this machine: no peer', () async {
      // The relays themselves are announced elsewhere, so the own-relay
      // exemption doesn't apply to it.
      final s = await up(so(
          relay: const RelayOptions(ip: lo, externalIp: '1.1.1.1'),
          relayCallback: (_, cb) =>
              cb(const RelayOverride(externalIp: '198.51.100.1'))));
      final c = await client(s);
      await allocate(c);
      expect(await permit(c, [StunAddress('1.1.1.1', 9)]), 403);
      expect(await permit(c, [StunAddress(peerPublic, 9)]), isNull);
    });

    test('the allocation dropped while the port binds: never announced',
        () async {
      void Function(RelayOverride?)? pending;
      final s = await up(so(relayCallback: (_, cb) => pending = cb));
      final c = await client(s);
      c.allocate();
      await until(() => pending != null);
      expect(await refresh(c, 0), isNull);
      pending!(null);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(s.getStats().activeAllocations, 0);
      expect(s.getClients().values.single.getRelayAddress(), isNull);
    });

    test('an unspecified relay address announces an interface address',
        () async {
      final s = await up(so(relay: const RelayOptions(ip: '0.0.0.0')));
      final c = await client(s);
      // The listener is loopback, so it is not taken: the first
      // non-internal IPv4 interface is.
      expect((await allocate(c)).ip, ownPublic);
    });

    test('relayCallback picks the relay per allocation', () async {
      final free = await RawDatagramSocket.bind(lo, 0);
      final p = free.port;
      free.close();
      RelayRequest? asked;
      final s = await up(so(relayCallback: (info, cb) {
        asked = info;
        cb(RelayOverride(externalIp: '198.51.100.1', portRange: (p, p)));
      }));
      final c = await client(s);
      final relayed = await allocate(c);
      expect(relayed, StunAddress('198.51.100.1', p));
      expect(asked!.source!.ip, lo);
      expect(asked!.requestedFamily, isNull);
    });

    test('the client gone while the port binds: port closed, never announced',
        () async {
      void Function(RelayOverride?)? pending;
      final s = await up(so(relayCallback: (_, cb) => pending = cb));
      var announced = 0;
      s.on('allocate', (TurnSocket _, Allocation __) => announced++);
      final c = await client(s);
      c.allocate();
      await until(() => pending != null);
      s.getClients().values.single.close();
      pending!(null);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(announced, 0);
      expect(s.getStats().activeAllocations, 0);
    });

    test('EVEN-PORT with R: an even port, and port+1 by RESERVATION-TOKEN',
        () async {
      final s = await up(
          so(relay: const RelayOptions(ip: lo, portRange: (41000, 41999))));
      final a = await client(s);
      final (m, code) = await call(a, 'allocate',
          () => a.allocate(evenPort: const EvenPort(reserve: true)));
      expect(code, isNull);
      final relayed = m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
      expect(relayed.port.isEven, isTrue);
      final token = m.getAttribute(StunAttr.reservationToken) as Uint8List;
      expect(token, hasLength(8));
      expect(s.context.relayReservations, hasLength(1));
      // Claimed from another 5-tuple.
      final b = await client(s);
      expect((await allocate(b, token: token)).port, relayed.port + 1);
      expect(s.context.relayReservations, isEmpty);
      // Once only.
      final c = await client(s);
      expect(await allocateCode(c, token: token), 508);
    });

    test('EVEN-PORT with R: port+1 stays inside the range', () async {
      // Range [p, p+2], p busy: p+2 would need p+3, outside - so 508.
      RawDatagramSocket? busy;
      for (var p = 44000; busy == null && p < 44100; p += 2) {
        try {
          busy = await RawDatagramSocket.bind(lo, p, reuseAddress: false);
        } catch (_) {}
      }
      closers.add(busy!.close);
      final p = busy.port;
      final s =
          await up(so(relay: RelayOptions(ip: lo, portRange: (p, p + 2))));
      final c = await client(s);
      expect(
          await allocateCode(c, evenPort: const EvenPort(reserve: true)), 508);
    });

    test('EVEN-PORT with R: port N released when N+1 is taken', () async {
      // Range [p, p+1]: p free, p+1 busy.
      int? p;
      for (var q = 44200; p == null && q < 44400; q += 2) {
        try {
          final b =
              await RawDatagramSocket.bind(lo, q + 1, reuseAddress: false);
          closers.add(b.close);
          (await RawDatagramSocket.bind(lo, q, reuseAddress: false)).close();
          p = q;
        } catch (_) {}
      }
      final s =
          await up(so(relay: RelayOptions(ip: lo, portRange: (p!, p + 1))));
      final c = await client(s);
      expect(
          await allocateCode(c, evenPort: const EvenPort(reserve: true)), 508);
      (await RawDatagramSocket.bind(lo, p, reuseAddress: false)).close();
    });

    test('EVEN-PORT without R: even, nothing reserved', () async {
      final s = await up(
          so(relay: const RelayOptions(ip: lo, portRange: (42001, 42999))));
      final c = await client(s);
      final (m, _) = await call(
          c, 'allocate', () => c.allocate(evenPort: const EvenPort()));
      final relayed = m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
      expect(relayed.port.isEven, isTrue);
      expect(m.has(StunAttr.reservationToken), isFalse);
      expect(s.context.relayReservations, isEmpty);
    });
  });

  group('relaying', () {
    test('Send → peer from the relayed address; peer → Data indication',
        () async {
      final s = await up();
      final c = await client(s);
      final peer = await udp();
      final relayed = await allocate(c);
      expect(await permit(c, [peer.addr]), isNull);
      c.send(peer.addr, [1, 2, 3]);
      final d = (await peer.recv())!;
      expect(d.data, [1, 2, 3]);
      expect(d.port, relayed.port);
      final got = nextData(c);
      peer.sendTo([4, 5], relayed.port);
      final (from, data, ch) = (await got)!;
      expect(from, peer.addr);
      expect(data, [4, 5]);
      expect(ch, isNull);
    });

    test('ChannelData both ways', () async {
      final s = await up();
      final c = await client(s);
      final peer = await udp();
      final relayed = await allocate(c);
      expect(await bindChannel(c, 0x4001, peer.addr), isNull);
      c.sendChannel(0x4001, [9]);
      expect((await peer.recv())!.data, [9]);
      final got = nextData(c);
      peer.sendTo([8], relayed.port);
      expect((await got)!.$3, 0x4001);
    });

    test('no permission: dropped both ways', () async {
      final s = await up();
      final c = await client(s);
      final peer = await udp();
      final relayed = await allocate(c);
      c.send(peer.addr, [1]);
      expect(await peer.recv(short), isNull);
      final got = nextData(c, short);
      peer.sendTo([2], relayed.port);
      expect(await got, isNull);
    });

    test('relay to relay of this process: in memory, even for loopback',
        () async {
      // allowLoopback off: 127.0.0.1 is blocked by policy, except that it is
      // the address our own relays are announced on.
      final s = await up(so(allowLoopback: false));
      final a = await client(s), b = await client(s);
      final ra = await allocate(a), rb = await allocate(b);
      expect(await permit(a, [rb]), isNull);
      expect(await permit(b, [ra]), isNull);
      final got = nextData(b);
      a.send(rb, [7, 7]);
      final (from, data, _) = (await got)!;
      expect(from, ra);
      expect(data, [7, 7]);
      expect(s.getStats().packetsRelayed, 2); // out of A, into B
    });

    test("not into this server's own listener", () async {
      final s = await up();
      final c = await client(s);
      await allocate(c);
      final listener = StunAddress(lo, portOf(s));
      expect(await permit(c, [listener]), isNull);
      // A Binding through the relay to our own listener would be answered
      // back into the relay - it must never leave.
      final got = nextData(c, short);
      c.send(listener, request(StunMethod.binding));
      expect(await got, isNull);
    });

    test("an address of this machine is refused (403, 'peer:blocked')",
        () async {
      final s = await up();
      final blocked = <PeerBlocked>[];
      s.on('peer:blocked', (PeerBlocked b) => blocked.add(b));
      final c = await client(s);
      await allocate(c);
      expect(await permit(c, [StunAddress(ownPublic, 9)]), 403);
      expect(blocked.single.peer.ip, ownPublic);
      expect(await permit(c, [StunAddress(peerPublic, 9)]), isNull);
      expect(await permit(c, [StunAddress('10.1.2.3', 9)]), 403);
      expect(blocked, hasLength(2));
    });

    test('...unless the administrator allowed it by name', () async {
      final s = await up();
      s.setConfiguration({
        'allowedPeers': ['$ownPublic/32']
      });
      final c = await client(s);
      await allocate(c);
      expect(await permit(c, [StunAddress(ownPublic, 9)]), isNull);
    });

    test('onRelayed, and the statistics', () async {
      final s = await up();
      final seen = <String>[];
      s.on('onRelayed',
          (TurnSocket _, RelayInfo i) => seen.add('${i.direction} ${i.size}'));
      final c = await client(s);
      final peer = await udp();
      final relayed = await allocate(c);
      await permit(c, [peer.addr]);
      c.send(peer.addr, [1, 2, 3]);
      await peer.recv();
      final got = nextData(c);
      peer.sendTo([1, 2], relayed.port);
      await got;
      expect(seen, ['outbound 3', 'inbound 2']);
      expect(s.getStats().packetsRelayed, 2);
      expect(s.getStats().bytesRelayed, 5);
      final bw = s.getClients().values.single.session.getBandwidth();
      expect(
          (bw.bytesIn, bw.packetsIn, bw.bytesOut, bw.packetsOut), (2, 1, 3, 1));
    });

    test('beforeRelay and beforeData decide, synchronously', () async {
      final s = await up();
      var out = false, inb = false;
      s.on('beforeRelay', (RelayInfo i, HookCallback cb) => cb(out));
      s.on('beforeData', (RelayInfo i, HookCallback cb) {
        expect(i.direction, 'inbound');
        cb(inb);
      });
      final c = await client(s);
      final peer = await udp();
      final relayed = await allocate(c);
      await permit(c, [peer.addr]);
      c.send(peer.addr, [1]);
      expect(await peer.recv(short), isNull);
      out = true;
      c.send(peer.addr, [2]);
      expect((await peer.recv())!.data, [2]);
      var got = nextData(c, short);
      peer.sendTo([3], relayed.port);
      expect(await got, isNull);
      inb = true;
      got = nextData(c);
      peer.sendTo([4], relayed.port);
      expect((await got)!.$2, [4]);
    });

    test('maxDataSize, read live', () async {
      final s = await up();
      final c = await client(s);
      final peer = await udp();
      await allocate(c);
      await permit(c, [peer.addr]);
      s.setConfiguration({'maxDataSize': 4});
      c.send(peer.addr, [1, 2, 3, 4, 5]);
      expect(await peer.recv(short), isNull);
      c.send(peer.addr, [1, 2, 3, 4]);
      expect((await peer.recv())!.data, hasLength(4));
    });

    test('relay.local: in memory, and its replies come back as the peer',
        () async {
      final s = await up();
      final got = <(Uint8List, StunAddress)>[];
      bool Function(Uint8List)? reply;
      LocalDeliver? local(String ip, int port) {
        if (ip != peerPublic || port != 9) return null;
        return (data, from, back) {
          got.add((data, from));
          reply = back;
        };
      }

      s.setConfiguration({
        'relay': {'local': local}
      });
      final c = await client(s);
      final relayed = await allocate(c);
      final peer = StunAddress(peerPublic, 9);
      await permit(c, [peer]);
      c.send(peer, [1, 2]);
      await until(() => got.isNotEmpty);
      expect(got.single.$1, [1, 2]);
      expect(got.single.$2, relayed);
      final back = nextData(c);
      expect(reply!(Uint8List.fromList([5])), isTrue);
      expect((await back)!.$1, peer);
      await refresh(c, 0);
      expect(reply!(Uint8List.fromList([6])), isFalse);
    });
  });

  group('limits', () {
    test('userQuota (486), per username', () async {
      final s = await up(so(auth: ltAuth, userQuota: 1));
      await allocate(await client(s, user: 'alice'));
      expect(await allocateCode(await client(s, user: 'alice')), 486);
      await allocate(await client(s, user: 'bob'));
    });

    test('ipQuota (486), freed when the allocation goes', () async {
      final s = await up(so(ipQuota: 1));
      final a = await client(s);
      await allocate(a);
      final b = await client(s);
      expect(await allocateCode(b), 486);
      await refresh(a, 0);
      await allocate(b);
    });

    test('totalQuota (486), set live', () async {
      final s = await up();
      s.setConfiguration({'totalQuota': 1});
      await allocate(await client(s));
      expect(await allocateCode(await client(s)), 486);
    });

    test(
        'maxPermissionsPerAllocation counts one request whole, and live '
        'entries only', () async {
      final s = await up(so(maxPermissionsPerAllocation: 2));
      final c = await client(s);
      await allocate(c);
      expect(
          await permit(c, [
            StunAddress('8.8.4.1', 1),
            StunAddress('8.8.4.2', 1),
            StunAddress('8.8.4.3', 1)
          ]),
          508);
      expect(await permit(c, [StunAddress('8.8.4.1', 1)]), isNull);
      expect(await permit(c, [StunAddress('8.8.4.2', 1)]), isNull);
      expect(await permit(c, [StunAddress('8.8.4.3', 1)]), 508);
      // A refresh of one already there is not an addition.
      expect(await permit(c, [StunAddress('8.8.4.1', 2)]), isNull);
    });

    test('maxChannelsPerAllocation; rebinding is not a new one', () async {
      final s = await up(so(maxChannelsPerAllocation: 1));
      final c = await client(s);
      await allocate(c);
      final p1 = StunAddress('8.8.4.1', 1), p2 = StunAddress('8.8.4.2', 1);
      expect(await bindChannel(c, 0x4000, p1), isNull);
      expect(await bindChannel(c, 0x4001, p2), 508);
      expect(await bindChannel(c, 0x4000, p1), isNull);
    });
  });

  group('hooks and events', () {
    test('quota and beforeAllocate listeners decide', () async {
      final s = await up(so(auth: ltAuth));
      s.on('quota', (String? u, HookCallback cb) => cb(u != 'bob', 486));
      s.on('beforeAllocate', (AllocateInfo i, HookCallback cb) {
        i.lifetime = 1234;
        cb(true);
      });
      final a = await client(s, user: 'alice');
      final (m, code) = await call(a, 'allocate', () => a.allocate());
      expect(code, isNull);
      expect(m.getAttribute(StunAttr.lifetime), 1234);
      expect(await allocateCode(await client(s, user: 'bob')), 486);
    });

    test("auth:failure is counted and reported with its client", () async {
      final s = await up(so(auth: ltAuth));
      final failures = <AuthFailure>[];
      s.on('auth:failure', (TurnSocket _, AuthFailure f) => failures.add(f));
      expect(await allocateCode(await client(s, user: 'alice', pw: 'no')), 401);
      expect(failures, isNotEmpty);
      expect(s.getStats().authFailures, failures.length);
    });

    test("'authenticate' supplies passwords; none means unknown user",
        () async {
      final s = await up(
          so(auth: const AuthOptions(mechanism: 'long-term', realm: 'test')));
      expect(await allocateCode(await client(s, user: 'dave')), 401);
      s.on('authenticate',
          (String u, String? realm, void Function([Object?, Object?]) cb) {
        expect(realm, 'test');
        Timer.run(() => cb(null, u == 'dave' ? 'pw' : null));
      });
      await allocate(await client(s, user: 'dave'));
    });

    test('addUser / removeUser reach clients already connected', () async {
      final s = await up(
          so(auth: const AuthOptions(mechanism: 'long-term', realm: 'test')));
      final c = await client(s, user: 'erin');
      expect(await allocateCode(c), 401);
      s.addUser('erin', 'pw');
      await allocate(c);
      await refresh(c, 0);
      s.removeUser('erin');
      expect(await allocateCode(c), 401);
    });

    test('authorize, beforeRefresh, beforePermission, beforeChannelBind',
        () async {
      final s = await up();
      final asked = <String>[];
      s.on('authorize', (AuthorizeInfo i, HookCallback cb) {
        asked.add('authorize ${i.methodName}');
        cb(true);
      });
      s.on('beforePermission', (PermissionInfo i, HookCallback cb) {
        asked.add('permission');
        cb(false, 403, 'not that one');
      });
      s.on('beforeChannelBind', (ChannelBindInfo i, HookCallback cb) {
        asked.add('channel ${i.channel}');
        cb(true);
      });
      s.on('beforeRefresh', (RefreshInfo i, HookCallback cb) {
        asked.add('refresh');
        cb(false, 403);
      });
      final c = await client(s);
      await allocate(c);
      expect(await permit(c, [StunAddress(peerPublic, 1)]), 403);
      expect(await bindChannel(c, 0x4000, StunAddress(peerPublic, 1)), isNull);
      expect(await refresh(c, 600), 403);
      expect(asked, [
        'authorize allocate',
        'authorize create_permission',
        'permission',
        'authorize channel_bind',
        'channel 16384',
        'authorize refresh',
        'refresh',
      ]);
    });
  });

  group('lifecycle', () {
    test('a client with no allocation is dropped after unallocatedTimeout',
        () async {
      final s = await up(so(unallocatedTimeout: 150, idleTimeout: 400));
      final c = await client(s);
      expect(await refresh(c, 600), 437);
      expect(s.getClientCount(), 1);
      await until(() => s.getClientCount() == 0);
      expect(s.getStats().activeConnections, 0);
    });

    test('with one it stays while the allocation lives, then idleTimeout',
        () async {
      final s = await up(so(unallocatedTimeout: 150, idleTimeout: 400));
      final c = await client(s);
      await allocate(c);
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(s.getClientCount(), 1);
      await refresh(c, 0);
      await until(() => s.getClientCount() == 0);
    });

    test('after the allocation, idleTimeout - not unallocatedTimeout',
        () async {
      final s = await up(so(unallocatedTimeout: 100, idleTimeout: 1000));
      final c = await client(s);
      await allocate(c);
      await Future<void>.delayed(const Duration(milliseconds: 150));
      await refresh(c, 0);
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(s.getClientCount(), 1);
      await until(() => s.getClientCount() == 0);
    });

    test('traffic keeps a client', () async {
      final s = await up(so(unallocatedTimeout: 200, idleTimeout: 200));
      final c = await client(s);
      for (var i = 0; i < 4; i++) {
        expect(await refresh(c, 600), 437);
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(s.getClientCount(), 1);
    });

    test('drain: no new clients; stops once the last is gone', () async {
      final s = await up();
      final c = await client(s);
      await allocate(c);
      var closed = false;
      s.on('close', () => closed = true);
      final sw = Stopwatch()..start();
      final drained = s.drain(const Duration(seconds: 5));
      expect(s.isDraining(), isTrue);
      final u = await udp();
      u.sendTo(request(StunMethod.binding), portOf(s));
      expect(await u.recv(short), isNull);
      // Existing clients are still served.
      expect(await refresh(c, 600), isNull);
      s.getClients().values.single.close();
      await drained;
      // Not at the deadline: at the next check after the last one left.
      expect(sw.elapsed, lessThan(const Duration(seconds: 3)));
      expect(closed, isTrue);
      expect(s.isHealthy(), isFalse);
    });

    test('stop during a bind: the late socket is not adopted', () async {
      final s = TurnServer(so());
      servers.add(s);
      final f =
          s.listen(const ListenConfig(transport: 'udp', address: lo, port: 0));
      await s.stop();
      await f;
      expect(s.addresses, isEmpty);
      expect(s.isHealthy(), isFalse);
    });

    test('drain: stops at the deadline regardless', () async {
      final s = await up();
      await allocate(await client(s));
      await s.drain(const Duration(milliseconds: 200));
      expect(s.getClientCount(), 0);
      expect(s.getStats().activeAllocations, 0);
    });

    test('stop releases relay ports and reservations', () async {
      final s = await up(
          so(relay: const RelayOptions(ip: lo, portRange: (43000, 43999))));
      final c = await client(s);
      final (m, _) = await call(c, 'allocate',
          () => c.allocate(evenPort: const EvenPort(reserve: true)));
      final relayed = m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
      await s.stop();
      for (final p in [relayed.port, relayed.port + 1]) {
        (await RawDatagramSocket.bind(lo, p, reuseAddress: false)).close();
      }
      expect(s.getClientCount(), 0);
    });
  });

  group('external socket', () {
    test('handlePacket serves, hasClient answers', () async {
      final ext = await RawDatagramSocket.bind(lo, 0);
      closers.add(ext.close);
      final s = TurnServer(so(socket: ext));
      servers.add(s);
      s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
      ext.listen((e) {
        if (e != RawSocketEvent.read) return;
        Datagram? d;
        while ((d = ext.receive()) != null) {
          s.handlePacket(d!.data, d.address.address, d.port);
        }
      });
      final c = await client(s, port: ext.port);
      final (m, _) = await call(c, 'binding', () => c.binding());
      final mapped = m.getAttribute(StunAttr.xorMappedAddress) as StunAddress;
      // A stateless Binding keeps no client.
      expect(s.hasClient(lo, mapped.port), isFalse);
      await allocate(c);
      expect(s.hasClient(lo, mapped.port), isTrue);
      expect(s.hasClient(lo, mapped.port + 1), isFalse);
      expect(s.hasClient('::1', mapped.port), isFalse); // no IPv6 socket
      await s.stop();
      expect(s.hasClient(lo, mapped.port), isFalse);
    });
  });

  group('configuration', () {
    test('a round trip of getConfiguration is accepted unchanged', () async {
      final s = TurnServer(so(software: 'x'));
      final before = s.getConfiguration();
      s.setConfiguration(before);
      expect(s.getConfiguration(), before);
      expect(before.containsKey('credentials'), isFalse);
      expect((before['auth'] as Map).containsKey('secret'), isFalse);
    });

    test('live settings apply', () {
      final s = TurnServer(so());
      s.setConfiguration({
        'maxConnections': 5,
        'allowPrivatePeers': true,
        'relay': {
          'portRange': [50000, 50010],
          'ip': '127.0.0.2'
        },
        'deniedPeers': ['1.2.3.0/24'],
      });
      final c = s.getConfiguration();
      expect(c['maxConnections'], 5);
      expect(c['allowPrivatePeers'], isTrue);
      expect((c['relay'] as Map)['portRange'], [50000, 50010]);
      expect((c['relay'] as Map)['ip'], '127.0.0.2');
      expect(c['deniedPeers'], ['1.2.3.0/24']);
    });

    test('fixed settings: same value fine, another throws', () {
      final s = TurnServer(so(auth: ltAuth, software: 'a'));
      s.setConfiguration({
        'software': 'a',
        'auth': {'mechanism': 'long-term', 'realm': 'test'}
      });
      for (final bad in <Map<String, Object?>>[
        {'software': 'b'},
        {'secureStun': true},
        {'checkOriginConsistency': true},
        {
          'auth': {'realm': 'other'}
        },
        {
          'auth': {'secret': 's'}
        },
        {
          'auth': {'credentials': <String, String>{}}
        },
        {'listen': const []},
        {'realmCallback': null},
      ]) {
        expect(() => s.setConfiguration(bad),
            throwsA(isA<InvalidModificationError>()),
            reason: '$bad');
      }
    });

    test('malformed values throw; all or nothing', () {
      final s = TurnServer(so());
      for (final bad in <Map<String, Object?>>[
        {'maxConnections': -1},
        {'maxConnections': 'many'},
        {'allowLoopback': 1},
        {'nope': 1},
        {
          'relay': {'externalIp': 'not-an-ip'}
        },
        {
          'relay': {'ip': null}
        },
        {
          'relay': {
            'portRange': [10, 5]
          }
        },
        {
          'relay': {
            'portRange': [0, 5]
          }
        },
        {
          'relay': {
            'portRange': [1, 65536]
          }
        },
        {
          'relay': {'local': 5}
        },
        {
          'relay': {'nope': 1}
        },
        {
          'auth': {'nope': 1}
        },
      ]) {
        expect(() => s.setConfiguration(bad), throwsArgumentError,
            reason: '$bad');
      }
      expect(
          () => s.setConfiguration({
                'maxConnections': 9,
                'allowedPeers': ['x']
              }),
          throwsFormatException);
      expect(
          () => s.setConfiguration({
                'userQuota': 3,
                'relay': {'socketBufferSize': -1}
              }),
          throwsRangeError);
      expect(s.getConfiguration()['maxConnections'], 0);
      expect(s.getConfiguration()['userQuota'], 0);
    });

    test('getStats is a copy', () {
      final s = TurnServer(so());
      s.getStats().activeConnections = 99;
      expect(s.getStats().activeConnections, 0);
    });
  });

  group('client socket', () {
    test('binding reports our mapped address', () async {
      final s = await up();
      final c = await client(s);
      final (m, code) = await call(c, 'binding', () => c.binding());
      expect(code, isNull);
      final mapped = m.getAttribute(StunAttr.xorMappedAddress) as StunAddress;
      expect(mapped.port, c.localAddress!.port);
    });

    test("close emits 'close' once; the transport is released", () async {
      final s = await up();
      final c = await client(s);
      var closes = 0;
      c.on('close', () => closes++);
      final port = c.localAddress!.port;
      c.close();
      c.close();
      expect(closes, 1);
      expect(c.destroyed, isTrue);
      (await RawDatagramSocket.bind(InternetAddress.anyIPv4, port,
              reuseAddress: false))
          .close();
    });
  });
}
