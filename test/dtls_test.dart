// TURN over DTLS (RFC 7350) end to end on loopback: the dtls listener and
// DTLS on a shared external socket (RFC 7983), the client pinning the
// server's certificate, admission and handshake deadlines, and the client
// helpers over dtls.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

const lo = '127.0.0.1';
final ecCert = File('test/fixtures/ec_cert.pem').readAsStringSync();
final ecKey = File('test/fixtures/ec_key.pem').readAsStringSync();
final rsaCert = File('test/fixtures/cert.pem').readAsStringSync();
final rsaKey = File('test/fixtures/key.pem').readAsStringSync();

String fingerprintOf(String pem) {
  final b64 = pem
      .split('\n')
      .where((l) => l.isNotEmpty && !l.startsWith('-----'))
      .join()
      .trim();
  return crypto.sha256
      .convert(base64.decode(b64))
      .bytes
      .map((b) => b.toRadixString(16).padLeft(2, '0').toUpperCase())
      .join(':');
}

Future<List<NetIf>> fakeIfs() async =>
    const [NetIf(lo, v4: true, internal: true)];

void main() {
  final pin = fingerprintOf(ecCert);
  final servers = <TurnServer>[];
  final closers = <FutureOr<void> Function()>[];
  var clientErrors = <Object>[];

  setUp(() => clientErrors = []);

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

  ServerOptions so(
          {int handshakeTimeout = 10000,
          int maxConnections = 0,
          int unallocatedTimeout = 30000,
          int idleTimeout = 300000,
          RawDatagramSocket? socket,
          DtlsOptions? dtls,
          AuthOptions auth = const AuthOptions()}) =>
      ServerOptions(
          auth: auth,
          relay: const RelayOptions(ip: lo),
          allowLoopback: true,
          handshakeTimeout: handshakeTimeout,
          maxConnections: maxConnections,
          unallocatedTimeout: unallocatedTimeout,
          idleTimeout: idleTimeout,
          socket: socket,
          dtls: dtls,
          tls: TlsOptions(cert: ecCert, key: ecKey),
          listInterfaces: fakeIfs);

  Future<TurnServer> up([ServerOptions? o]) async {
    final s = TurnServer(o ?? so());
    servers.add(s);
    s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
    await s.listen(const ListenConfig(transport: 'dtls', address: lo, port: 0));
    return s;
  }

  int portOf(TurnServer s) => s.addresses.single.port;

  Future<TurnSocket> client(int port,
      {String? fingerprint,
      bool rejectUnauthorized = true,
      String? user}) async {
    final c = TurnSocket(TurnSocketOptions(
        server: lo,
        port: port,
        transportType: 'dtls',
        rto: 300,
        authMech: user != null ? 'long-term' : 'none',
        username: user,
        password: 'pw',
        serverFingerprint: fingerprint ?? pin,
        rejectUnauthorized: rejectUnauthorized));
    c.on('error', (Object e) => clientErrors.add(e));
    closers.add(c.close);
    await c.connect().timeout(const Duration(seconds: 20));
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
    return done.future.timeout(const Duration(seconds: 10));
  }

  Future<void> until(bool Function() cond,
      [Duration t = const Duration(seconds: 5)]) async {
    final end = DateTime.now().add(t);
    while (!cond()) {
      if (DateTime.now().isAfter(end)) fail('condition not met in $t');
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
  }

  test('relaying over DTLS: Send out, ChannelData both ways', () async {
    final s = await up(so(
        auth: const AuthOptions(
            mechanism: 'long-term', realm: 'r', credentials: {'u': 'pw'})));
    final c = await client(portOf(s), user: 'u');
    final peer = await RawDatagramSocket.bind(lo, 0);
    closers.add(peer.close);
    final fromRelay = <List<int>>[];
    peer.listen((_) {
      final d = peer.receive();
      if (d != null) fromRelay.add(d.data);
    });
    final (m, code) = await call(c, 'allocate', () => c.allocate());
    expect(code, isNull);
    final relayed = m.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
    // No FINGERPRINT over DTLS (RFC 8489 §7).
    expect(m.has(StunAttr.fingerprint), isFalse);
    final pa = StunAddress(lo, peer.port);
    expect((await call(c, 'channel_bind', () => c.channelBind(0x4000, pa))).$2,
        isNull);
    c.send(pa, [1, 2, 3]);
    c.sendChannel(0x4000, [4, 5]);
    await until(() => fromRelay.length == 2);
    expect(fromRelay, [
      [1, 2, 3],
      [4, 5]
    ]);
    final got = Completer<(StunAddress, Uint8List, int?)>();
    c.on('data',
        (StunAddress p, Uint8List d, int? ch) => got.complete((p, d, ch)));
    peer.send([9, 9, 9], InternetAddress(lo), relayed.port);
    final (from, data, ch) =
        await got.future.timeout(const Duration(seconds: 5));
    expect(from, pa);
    expect(data, [9, 9, 9]);
    expect(ch, 0x4000);
    expect(s.getClients().keys.single, startsWith('udp:$lo:'));
  }, timeout: const Timeout(Duration(seconds: 60)));

  group('the certificate', () {
    test('a wrong pin: refused after the handshake', () async {
      final s = await up();
      final c = TurnSocket(TurnSocketOptions(
          server: lo,
          port: portOf(s),
          transportType: 'dtls',
          serverFingerprint: 'AB' * 32));
      closers.add(c.close);
      await expectLater(
          c.connect(),
          throwsA(isA<HandshakeException>()
              .having((e) => e.message, 'm', contains('does not match'))));
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('no pin: refused unless rejectUnauthorized is false', () async {
      final s = await up();
      final c = TurnSocket(TurnSocketOptions(
          server: lo, port: portOf(s), transportType: 'dtls'));
      closers.add(c.close);
      await expectLater(c.connect(), throwsA(isA<HandshakeException>()));
      final ok = TurnSocket(TurnSocketOptions(
          server: lo,
          port: portOf(s),
          transportType: 'dtls',
          rejectUnauthorized: false));
      closers.add(ok.close);
      await ok.connect();
      expect((await call(ok, 'binding', () => ok.binding())).$2, isNull);
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('pins with or without colons, any case', () async {
      final s = await up();
      final c = await client(portOf(s),
          fingerprint: pin.replaceAll(':', '').toLowerCase());
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('a pin of the wrong length: refused, not a crash', () async {
      final s = await up();
      final c = TurnSocket(TurnSocketOptions(
          server: lo,
          port: portOf(s),
          transportType: 'dtls',
          // The real pin's first bytes: only the length can tell.
          serverFingerprint: pin.substring(0, 5)));
      closers.add(c.close);
      await expectLater(c.connect(), throwsA(isA<HandshakeException>()));
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('the listener needs a P-256 certificate', () async {
      for (final (cert, key) in [(null, null), (rsaCert, rsaKey)]) {
        final s = TurnServer(ServerOptions(listInterfaces: fakeIfs));
        servers.add(s);
        final errs = <Object>[];
        s.on('error', (Object e) => errs.add(e));
        await s.listen(ListenConfig(
            transport: 'dtls', address: lo, port: 0, cert: cert, key: key));
        expect((errs.single as ListenError).transport, 'dtls');
        expect(s.isHealthy(), isFalse);
      }
    });
  });

  group('admission', () {
    test('accept decides on the first datagram; refused: no session', () async {
      final s = await up();
      final seen = <AcceptInfo>[];
      s.on('accept', (AcceptInfo i, HookCallback cb) {
        seen.add(i);
        cb(false);
      });
      final c = TurnSocket(TurnSocketOptions(
          server: lo,
          port: portOf(s),
          transportType: 'dtls',
          serverFingerprint: pin));
      closers.add(c.close);
      unawaited(c.connect().then((_) {}, onError: (_) {}));
      await until(() => seen.isNotEmpty);
      expect(seen.first.transport, 'dtls');
      expect(s.context.pendingHandshakes, 0);
      expect(s.hasClient(lo, seen.first.source.port), isFalse);
    }, timeout: const Timeout(Duration(seconds: 30)));

    test('only a handshake record starts a session', () async {
      final s = await up();
      final raw = await RawDatagramSocket.bind(lo, 0);
      closers.add(raw.close);
      var asked = 0;
      s.on('accept', (AcceptInfo _, HookCallback cb) {
        asked++;
        cb(true);
      });
      // application_data (23), and a handshake record of epoch 1.
      raw.send([23, 254, 253, 0, 0, ...List.filled(20, 0)], InternetAddress(lo),
          portOf(s));
      raw.send([22, 254, 253, 0, 1, ...List.filled(20, 0)], InternetAddress(lo),
          portOf(s));
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(asked, 0);
      expect(s.context.pendingHandshakes, 0);
    });

    test(
        'a handshake that never finishes: closed at handshakeTimeout, '
        'counted against maxConnections meanwhile', () async {
      final s = await up(so(handshakeTimeout: 300, maxConnections: 1));
      final raw = await RawDatagramSocket.bind(lo, 0);
      closers.add(raw.close);
      // A ClientHello-shaped record that goes nowhere.
      raw.send([22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0],
          InternetAddress(lo), portOf(s));
      await until(() => s.context.pendingHandshakes == 1);
      // In its handshake it is already this server's (a demuxer asks).
      expect(s.hasClient(lo, raw.port), isFalse, reason: 'own socket only');
      // The slot is held: a real client is not admitted meanwhile.
      var asked = 0;
      s.on('accept', (AcceptInfo _, HookCallback cb) {
        asked++;
        cb(true);
      });
      final raw2 = await RawDatagramSocket.bind(lo, 0);
      closers.add(raw2.close);
      raw2.send([22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0],
          InternetAddress(lo), portOf(s));
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(asked, 0);
      await until(() => s.context.pendingHandshakes == 0);
      expect(clientErrors.whereType<TimeoutException>(), isNotEmpty);
      clientErrors.clear();
    });

    test('duplicates while accept decides are dropped; one session', () async {
      final s = await up();
      final cbs = <HookCallback>[];
      s.on('accept', (AcceptInfo _, HookCallback cb) => cbs.add(cb));
      final raw = await RawDatagramSocket.bind(lo, 0);
      closers.add(raw.close);
      final hello = [22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0];
      raw.send(hello, InternetAddress(lo), portOf(s));
      await until(() => cbs.isNotEmpty);
      raw.send(hello, InternetAddress(lo), portOf(s));
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(cbs, hasLength(1));
      cbs.single(true);
      await until(() => s.context.pendingHandshakes == 1);
    });

    test('an allocation keeps a quiet client past unallocatedTimeout',
        () async {
      // idleTimeout short too: an allocation, not quiet, is what keeps it.
      final s = await up(so(unallocatedTimeout: 300, idleTimeout: 300));
      final c = await client(portOf(s));
      expect((await call(c, 'allocate', () => c.allocate())).$2, isNull);
      await Future<void>.delayed(const Duration(milliseconds: 800));
      expect(s.getClientCount(), 1);
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('quiet with no allocation: closed', () async {
      final s = await up(so(unallocatedTimeout: 300));
      final c = await client(portOf(s));
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
      expect(s.getClientCount(), 1);
      await until(() => s.getClientCount() == 0);
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('stop closes DTLS clients and their sessions', () async {
      final s = await up();
      final c = await client(portOf(s));
      await call(c, 'binding', () => c.binding());
      await s.stop();
      expect(s.getClientCount(), 0);
      expect(s.context.pendingHandshakes, 0);
    }, timeout: const Timeout(Duration(seconds: 40)));
  });

  test('shared socket: DTLS demuxed from STUN (RFC 7983); hasClient', () async {
    final ext = await RawDatagramSocket.bind(lo, 0);
    closers.add(ext.close);
    final s = TurnServer(so(socket: ext, dtls: const DtlsOptions()));
    servers.add(s);
    s.on('clientError', (Object e, ClientErrorInfo _) => clientErrors.add(e));
    ext.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = ext.receive()) != null) {
        s.handlePacket(d!.data, d.address.address, d.port);
      }
    });
    // Plain STUN on the same port still works.
    expect(await getPublicIP('$lo:${ext.port}'), isNotNull);
    // A DTLS association in its handshake is already the server's.
    final raw = await RawDatagramSocket.bind(lo, 0);
    closers.add(raw.close);
    raw.send([22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0],
        InternetAddress(lo), ext.port);
    await until(() => s.context.pendingHandshakes == 1);
    expect(s.hasClient(lo, raw.port), isTrue);
    final c = await client(ext.port);
    final (m, _) = await call(c, 'binding', () => c.binding());
    final mapped = m.getAttribute(StunAttr.xorMappedAddress) as StunAddress;
    expect(s.hasClient(lo, mapped.port), isTrue);
    expect(s.hasClient(lo, mapped.port + 1), isFalse);
  }, timeout: const Timeout(Duration(seconds: 40)));

  test('shared-socket DTLS without a certificate fails at construction',
      () async {
    final ext = await RawDatagramSocket.bind(lo, 0);
    closers.add(ext.close);
    expect(
        () => TurnServer(ServerOptions(
            socket: ext, dtls: const DtlsOptions(), listInterfaces: fakeIfs)),
        throwsArgumentError);
  });

  group('client helpers over dtls', () {
    test('getPublicIP', () async {
      final s = await up();
      final ip = await getPublicIP('stuns:$lo:${portOf(s)}?transport=udp',
          serverFingerprint: pin, timeout: const Duration(seconds: 20));
      expect(ip!.ip, lo);
    }, timeout: const Timeout(Duration(seconds: 40)));

    test('connectUri', () async {
      final s = await up();
      final c = await connectUri('turn:$lo:${portOf(s)}?transport=dtls',
          serverFingerprint: pin);
      closers.add(c.close);
      expect(c.transportType, 'dtls');
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    }, timeout: const Timeout(Duration(seconds: 40)));
  });
}
