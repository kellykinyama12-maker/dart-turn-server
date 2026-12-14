// The client conveniences of index.js: URI resolution with DNS SRV (fake
// resolvers), connectUri() and getPublicIP() against a real TurnServer on
// loopback, timeouts against silent sockets, and detectNAT() against a fake
// RFC 5780 responder (127.0.0.1 and 127.0.0.2).

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:fake_async/fake_async.dart';
import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

const lo = '127.0.0.1';
const lo2 = '127.0.0.2';
final certPem = File('test/fixtures/cert.pem').readAsStringSync();
final keyPem = File('test/fixtures/key.pem').readAsStringSync();

Future<List<NetIf>> fakeIfs() async =>
    const [NetIf(lo, v4: true, internal: true)];

const ltAuth = AuthOptions(
    mechanism: 'long-term', realm: 'test', credentials: {'alice': 'pw'});

/// Fake DNS: SRV answers and host addresses by name; records every query.
class FakeDns {
  final Map<String, List<SrvRecord>> srv;
  final Map<String, String> hosts;
  final srvQueries = <String>[];
  final hostQueries = <String>[];
  FakeDns({this.srv = const {}, this.hosts = const {}});

  Future<List<SrvRecord>> lookupSrv(String name) async {
    srvQueries.add(name);
    final r = srv[name];
    if (r == null) throw const SocketException('ENODATA');
    return r;
  }

  Future<String?> lookupHost(String host) async {
    hostQueries.add(host);
    final ip = hosts[host];
    if (ip == null) throw const SocketException('ENOTFOUND');
    return ip;
  }
}

Future<Never> _neverCalled(String name) => fail('lookup of $name not expected');

/// A STUN server faked on raw sockets: the primary address, the same IP on
/// another port, and another IP (RFC 5780's OTHER-ADDRESS) - answering
/// CHANGE-REQUEST from the one asked for, or not at all.
class Responder {
  final RawDatagramSocket primary, altPort, altIp;
  final changes = <ChangeRequest?>[];

  bool silent = false;
  bool withOther = true;
  bool answerChangeBoth = true;
  bool answerChangePort = true;
  int? errorOnChange;
  int? errorCode;
  int dropFirst = 0;
  bool xorMapped = true;
  bool plainMapped = false;

  /// What MAPPED-ADDRESS says, if not the true source.
  StunAddress? fakeMapped;

  /// Extra copies of each answer (late duplicates).
  int duplicates = 0;

  Responder._(this.primary, this.altPort, this.altIp) {
    primary.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = primary.receive()) != null) {
        _on(d!);
      }
    });
  }

  static Future<Responder> open() async => Responder._(
      await RawDatagramSocket.bind(lo, 0),
      await RawDatagramSocket.bind(lo, 0),
      await RawDatagramSocket.bind(lo2, 0));

  int get port => primary.port;
  String get uri => 'stun:$lo:$port';
  StunAddress get otherAddress => StunAddress(lo2, altIp.port);

  void _on(Datagram d) {
    final msg = decodeMessage(d.data);
    if (msg == null || msg.cls != StunClass.request) return;
    final change = msg.getAttribute(StunAttr.changeRequest) as ChangeRequest?;
    changes.add(change);
    if (silent) return;
    if (dropFirst > 0) {
      dropFirst--;
      return;
    }
    final asked = change != null && (change.changeIp || change.changePort);
    final from = !asked
        ? primary
        : change.changeIp
            ? (answerChangeBoth ? altIp : null)
            : (answerChangePort ? altPort : null);
    if (from == null) return;
    final code = asked ? errorOnChange : errorCode;
    final source = StunAddress(ipText(d.address), d.port);
    final attrs = code != null
        ? [StunAttribute(StunAttr.errorCode, StunErrorValue(code))]
        : [
            if (xorMapped) StunAttribute(StunAttr.xorMappedAddress, source),
            if (plainMapped)
              StunAttribute(StunAttr.mappedAddress, fakeMapped ?? source),
            if (withOther) StunAttribute(StunAttr.otherAddress, otherAddress),
            StunAttribute(StunAttr.responseOrigin,
                StunAddress(ipText(from.address), from.port)),
          ];
    final buf = encodeMessage(
            method: msg.method,
            cls: code != null ? StunClass.error : StunClass.success,
            transactionId: msg.transactionId,
            attributes: attrs)
        .buf;
    for (var i = 0; i <= duplicates; i++) {
      from.send(buf, d.address, d.port);
    }
  }

  void close() {
    primary.close();
    altPort.close();
    altIp.close();
  }
}

/// Listens and counts the STUN messages that arrive over TCP; never answers.
class SilentTcp {
  final ServerSocket server;
  var messages = 0;
  final _conns = <Socket>[];
  SilentTcp._(this.server) {
    server.listen((s) {
      _conns.add(s);
      final framer = StreamFramer();
      s.listen((chunk) => framer.add(chunk, (_) => messages++),
          onError: (_) {});
    });
  }
  static Future<SilentTcp> open() async =>
      SilentTcp._(await ServerSocket.bind(lo, 0));
  int get port => server.port;
  void close() {
    for (final c in _conns) {
      c.destroy();
    }
    server.close();
  }
}

void main() {
  final closers = <FutureOr<void> Function()>[];
  var errors = <Object>[];

  setUp(() => errors = []);

  tearDown(() async {
    for (final c in closers.reversed) {
      await c();
    }
    closers.clear();
    // A swallowed error anywhere - server, its clients, our sockets - fails.
    expect(errors, isEmpty, reason: 'swallowed errors');
  });

  Future<TurnServer> server(List<ListenConfig> listen,
      {AuthOptions auth = const AuthOptions()}) async {
    final s = TurnServer(ServerOptions(
        auth: auth,
        relay: const RelayOptions(ip: lo),
        allowLoopback: true,
        listInterfaces: fakeIfs));
    s.on('error', (Object e) => errors.add(e));
    s.on('clientError', (Object e, ClientErrorInfo _) => errors.add(e));
    closers.add(s.stop);
    for (final l in listen) {
      await s.listen(l);
    }
    return s;
  }

  ListenConfig lc(String transport) => ListenConfig(
      transport: transport,
      address: lo,
      port: 0,
      cert: transport == 'tls' || transport == 'wss' ? certPem : null,
      key: transport == 'tls' || transport == 'wss' ? keyPem : null);

  int portOf(TurnServer s, String transport) =>
      s.addresses.firstWhere((a) => a.transport == transport).port;

  Future<Responder> responder() async {
    final r = await Responder.open();
    closers.add(r.close);
    return r;
  }

  TurnSocket keep(TurnSocket c) {
    c.on('error', (Object e) => errors.add(e));
    closers.add(c.close);
    return c;
  }

  /// One request on [c]; its response and error code (null on success).
  Future<(StunMessage, int?)> call(
      TurnSocket c, String method, void Function() fire) {
    final done = Completer<(StunMessage, int?)>();
    c.once('$method:success', (StunMessage m) {
      if (!done.isCompleted) done.complete((m, null));
    });
    c.once('$method:error', (StunMessage m, Object? e) {
      if (!done.isCompleted) done.complete((m, (e as StunErrorValue?)?.code));
    });
    fire();
    return done.future.timeout(const Duration(seconds: 5));
  }

  // ------------------------------------------------------ resolveUri --

  group('resolveUri', () {
    test('a string that is not a STUN/TURN URI is an error', () async {
      await expectLater(
          resolveUri('http://example.org'),
          throwsA(isA<FormatException>().having(
              (e) => e.message, 'message', 'Invalid URI: http://example.org')));
      await expectLater(resolveUri('example.org'), throwsFormatException);
    });

    test('IP literals are used as they are: no SRV, no lookup', () async {
      final dns = FakeDns(srv: {
        '_turn._udp.10.0.0.1': [const SrvRecord('x', 1)]
      });
      for (final (uri, host, port) in [
        ('turn:10.0.0.1', '10.0.0.1', 3478),
        ('turns:10.0.0.1:443', '10.0.0.1', 443),
        ('stun:[2001:db8::1]', '2001:db8::1', 3478),
        ('turn:[::1]:3479?transport=tcp', '::1', 3479),
      ]) {
        final r = await resolveUri(uri,
            srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost);
        expect((r.host, r.port), (host, port), reason: uri);
      }
      expect(dns.srvQueries, isEmpty);
      expect(dns.hostQueries, isEmpty);
    });

    test('SRV service names (RFC 7064, 7065, 7350)', () async {
      for (final (uri, name) in [
        ('stun:example.org', '_stun._udp.example.org'),
        ('stun:example.org?transport=tcp', '_stun._tcp.example.org'),
        ('stuns:example.org', '_stuns._tcp.example.org'),
        ('stuns:example.org?transport=udp', '_stuns._udp.example.org'),
        ('turn:example.org', '_turn._udp.example.org'),
        ('turn:example.org?transport=udp', '_turn._udp.example.org'),
        ('turn:example.org?transport=tcp', '_turn._tcp.example.org'),
        ('turns:example.org', '_turns._tcp.example.org'),
        ('turns:example.org?transport=tcp', '_turns._tcp.example.org'),
        // DTLS is over UDP (the JS asked _turns._tcp).
        ('turns:example.org?transport=udp', '_turns._udp.example.org'),
        ('turn:example.org?transport=dtls', '_turn._udp.example.org'),
        ('TURN:Example.ORG', '_turn._udp.example.org'),
      ]) {
        final dns = FakeDns();
        await resolveUri(uri, srvLookup: dns.lookupSrv, hostLookup: null);
        expect(dns.srvQueries, [name], reason: uri);
        expect(srvNameFor(parseUri(uri)!), name, reason: uri);
      }
    });

    test('ws/wss have no SRV service: address lookup only', () async {
      for (final uri in ['ws:example.org', 'wss:example.org:8443/turn']) {
        final dns = FakeDns(hosts: {'example.org': '192.0.2.7'});
        final r = await resolveUri(uri,
            srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost);
        expect(dns.srvQueries, isEmpty, reason: uri);
        expect(r.host, '192.0.2.7');
        expect(srvNameFor(parseUri(uri)!), isNull);
      }
    });

    test('no SRV answer: default ports, the host looked up', () async {
      for (final (uri, port, transport, secure) in [
        ('stun:example.org', 3478, 'udp', false),
        ('stuns:example.org', 5349, 'tls', true),
        ('turn:example.org', 3478, 'udp', false),
        ('turn:example.org?transport=tcp', 3478, 'tcp', false),
        ('turns:example.org', 5349, 'tls', true),
        ('turns:example.org?transport=tcp', 5349, 'tls', true),
      ]) {
        final dns = FakeDns(hosts: {'example.org': '192.0.2.1'});
        final r = await resolveUri(uri,
            srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost);
        expect((
          r.host,
          r.port,
          r.transport,
          r.secure
        ), (
          '192.0.2.1',
          port,
          transport,
          secure
        ), reason: uri);
        expect(dns.hostQueries, ['example.org']);
      }
    });

    test(
        'the best SRV record: lowest priority, then highest weight, '
        'then the first', () async {
      final dns = FakeDns(srv: {
        '_turn._udp.example.org': const [
          SrvRecord('a.example.org', 1001, priority: 20, weight: 100),
          SrvRecord('b.example.org', 1002, priority: 10, weight: 1),
          SrvRecord('c.example.org', 1003, priority: 10, weight: 5),
          SrvRecord('d.example.org', 1004, priority: 10, weight: 5),
          SrvRecord('e.example.org', 1005, priority: 11, weight: 50),
        ]
      }, hosts: {
        'c.example.org': '192.0.2.3'
      });
      final r = await resolveUri('turn:example.org',
          srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost);
      expect((r.host, r.port), ('192.0.2.3', 1003));
      expect(dns.hostQueries, ['c.example.org']);
    });

    test(
        'a lower priority wins over a higher weight; equal priority, '
        'higher weight wins whatever the order', () async {
      Future<int> best(List<SrvRecord> rs) async =>
          (await resolveUri('turn:example.org',
                  srvLookup: (_) async => rs, hostLookup: null))
              .port;
      expect(
          await best(const [
            SrvRecord('x', 1, priority: 1, weight: 0),
            SrvRecord('y', 2, priority: 0, weight: 0),
          ]),
          2);
      expect(
          await best(const [
            SrvRecord('x', 1, priority: 0, weight: 0),
            SrvRecord('y', 2, priority: 1, weight: 99),
          ]),
          1);
      expect(
          await best(const [
            SrvRecord('x', 1, priority: 3, weight: 1),
            SrvRecord('y', 2, priority: 3, weight: 2),
          ]),
          2);
      expect(
          await best(const [
            SrvRecord('x', 1, priority: 3, weight: 2),
            SrvRecord('y', 2, priority: 3, weight: 1),
          ]),
          1);
    });

    test(
        'the SRV target is kept when it does not resolve; its trailing dot '
        'goes', () async {
      final r = await resolveUri('stun:example.org',
          srvLookup: (_) async => const [SrvRecord('stun.example.org.', 19302)],
          hostLookup: (_) async => throw const SocketException('nope'));
      expect((r.host, r.port), ('stun.example.org', 19302));
    });

    test('an SRV target "." (no service) falls back to the URI', () async {
      final r = await resolveUri('stun:example.org',
          srvLookup: (_) async => const [SrvRecord('.', 9)], hostLookup: null);
      expect((r.host, r.port), ('example.org', 3478));
    });

    test('SRV failure or an empty answer falls back to the URI', () async {
      for (final SrvLookup srv in [
        (_) async => const <SrvRecord>[],
        (_) async => throw const SocketException('SERVFAIL'),
      ]) {
        final r = await resolveUri('turns:example.org',
            srvLookup: srv, hostLookup: (_) async => '192.0.2.9');
        expect((r.host, r.port, r.transport), ('192.0.2.9', 5349, 'tls'));
      }
    });

    test('a port in the URI: no SRV query (RFC 5928 §3)', () async {
      for (final uri in [
        'turn:example.org:8000',
        'turn://example.org:8000?transport=tcp',
        'stuns:example.org:5350',
      ]) {
        final dns = FakeDns(srv: {
          '_turn._udp.example.org': const [SrvRecord('srv.example.org', 1)],
        }, hosts: {
          'example.org': '192.0.2.1'
        });
        final r = await resolveUri(uri,
            srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost);
        expect(dns.srvQueries, isEmpty, reason: uri);
        expect(r.host, '192.0.2.1');
        expect(r.port, parseUri(uri)!.port);
      }
    });

    test('a lookup that answers null or empty keeps the name', () async {
      for (final HostLookup look in [(_) async => null, (_) async => '']) {
        final r = await resolveUri('stun:example.org', hostLookup: look);
        expect(r.host, 'example.org');
      }
    });

    test('the system lookup by default', () async {
      final r = await resolveUri('stun:localhost');
      expect(InternetAddress.tryParse(r.host)?.isLoopback, isTrue);
    });
  });

  // ------------------------------------------------------ connectUri --

  group('connectUri', () {
    test('turn: over UDP with long-term credentials, then allocate', () async {
      final s = await server([lc('udp')], auth: ltAuth);
      final c = keep(await connectUri('turn:$lo:${portOf(s, 'udp')}',
          username: 'alice', password: 'pw', software: 'zteams'));
      expect(c.transportType, 'udp');
      expect(c.options.authMech, 'long-term');
      expect(c.options.rto, 500);
      expect(c.options.software, 'zteams');
      final (m, code) = await call(c, 'allocate', () => c.allocate());
      expect(code, isNull);
      expect(m.getAttribute(StunAttr.xorRelayedAddress), isA<StunAddress>());
    });

    test('credentials only when both are given', () async {
      final r = await responder();
      for (final (u, p) in [
        ('alice', null),
        (null, 'pw'),
        ('alice', ''),
        ('', 'pw'),
      ]) {
        final c =
            keep(await connectUri(r.uri, username: u, password: p, rto: 20));
        expect(c.options.authMech, 'none', reason: '$u/$p');
        expect(c.options.rto, 20);
      }
      final c = keep(await connectUri(r.uri, rto: 0));
      expect(c.options.rto, 500);
    });

    test('SRV and the address lookup choose where to connect', () async {
      final s = await server([lc('udp')]);
      final dns = FakeDns(srv: {
        '_turn._udp.turn.example.test': [
          SrvRecord('relay.example.test.', portOf(s, 'udp'))
        ]
      }, hosts: {
        'relay.example.test': lo
      });
      final c = keep(await connectUri('turn:turn.example.test',
          srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost));
      expect(c.options.server, lo);
      expect(c.options.port, portOf(s, 'udp'));
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    });

    test('an IPv4 host is not resolved; nor ws/wss', () async {
      final r = await responder();
      final c = keep(await connectUri(r.uri,
          srvLookup: _neverCalled, hostLookup: _neverCalled));
      expect(c.options.server, lo);
      final s = await server([lc('wss')]);
      final w = keep(await connectUri('wss:localhost:${portOf(s, 'wss')}',
          ca: certPem, srvLookup: _neverCalled, hostLookup: _neverCalled));
      expect(w.options.server, 'localhost');
      expect(w.options.rto, isNull);
      expect((await call(w, 'binding', () => w.binding())).$2, isNull);
    });

    test('tcp: no retransmission timer, binding works', () async {
      final s = await server([lc('tcp')]);
      final c =
          keep(await connectUri('turn:$lo:${portOf(s, 'tcp')}?transport=tcp'));
      expect(c.transportType, 'tcp');
      expect(c.options.rto, isNull);
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    });

    test('tls connects by name (the SRV target) so the certificate checks',
        () async {
      final s = await server([lc('tls')]);
      final dns = FakeDns(srv: {
        '_turns._tcp.example.test': [SrvRecord('localhost', portOf(s, 'tls'))]
      }, hosts: {
        'localhost': lo
      });
      final c = keep(await connectUri('turns:example.test',
          ca: certPem, srvLookup: dns.lookupSrv, hostLookup: dns.lookupHost));
      expect(dns.hostQueries, isEmpty);
      expect((c.options.server, c.options.port, c.options.rto),
          ('localhost', portOf(s, 'tls'), null));
      expect((await call(c, 'binding', () => c.binding())).$2, isNull);
    });

    test('DTLS without a pinned certificate is refused before connecting',
        () async {
      for (final uri in [
        'turns:127.0.0.1:9?transport=udp',
        'turn:127.0.0.1:9?transport=dtls',
      ]) {
        await expectLater(
            connectUri(uri, srvLookup: _neverCalled, hostLookup: _neverCalled),
            throwsA(isA<HandshakeException>().having(
                (e) => e.message, 'message', contains('serverFingerprint'))));
      }
    });

    test('not a URI: host[:port] over UDP', () async {
      for (final (s, host, port) in [
        ('127.0.0.1', lo, 3478),
        ('127.0.0.1:9', lo, 9),
        ('127.0.0.1:x', lo, 3478),
        ('127.0.0.1:0', lo, 3478),
        ('::1', '::1', 3478),
        ('[::1]:9', '::1', 9),
        ('[::1]', '::1', 3478),
      ]) {
        final c = keep(await connectUri(s,
            srvLookup: _neverCalled, hostLookup: _neverCalled));
        expect((
          c.options.server,
          c.options.port,
          c.transportType
        ), (
          host,
          port,
          'udp'
        ), reason: s);
        expect(c.options.rto, 500);
      }
    });

    test('a failed connect fails the future, no unheard error', () async {
      final tcp = await ServerSocket.bind(lo, 0);
      final port = tcp.port;
      await tcp.close();
      await expectLater(connectUri('turn:$lo:$port?transport=tcp'),
          throwsA(isA<SocketException>()));
    });

    test('auto-refresh unless turned off', () async {
      final r = await responder();
      r.silent = true;
      for (final auto in [true, false]) {
        final c = keep(await connectUri(r.uri, autoRefresh: auto));
        var sent = 0;
        c.session.on('message', (Uint8List _) => sent++);
        fakeAsync((fa) {
          c.session.schedulePermissionRefresh(['192.0.2.1']);
          fa.elapse(const Duration(minutes: 5));
        });
        expect(sent > 0, auto, reason: 'autoRefresh: $auto');
        c.close();
      }
    });
  });

  // ------------------------------------------------------ getPublicIP --

  group('getPublicIP', () {
    test('the XOR-MAPPED-ADDRESS from a real server', () async {
      final s = await server([lc('udp')]);
      final a = await getPublicIP('stun:$lo:${portOf(s, 'udp')}');
      expect(a!.ip, lo);
      expect(a.family, StunFamily.ipv4);
      expect(a.port, greaterThan(0));
    });

    test('host:port works too (the JS took it all as the host)', () async {
      final r = await responder();
      final a = await getPublicIP('$lo:${r.port}');
      expect(a!.ip, lo);
    });

    test('over TCP: one request, no retransmission', () async {
      final s = await server([lc('tcp')]);
      expect(
          (await getPublicIP('stun:$lo:${portOf(s, 'tcp')}?transport=tcp'))!.ip,
          lo);
      final silent = await SilentTcp.open();
      closers.add(silent.close);
      await expectLater(
          getPublicIP('stun:$lo:${silent.port}?transport=tcp',
              timeout: const Duration(milliseconds: 1500), rto: 50),
          throwsA(isA<TimeoutException>()));
      expect(silent.messages, 1);
    });

    test('over UDP: retransmitted at rto', () async {
      final r = await responder();
      r.dropFirst = 2;
      final sw = Stopwatch()..start();
      final a = await getPublicIP(r.uri, rto: 30);
      expect(a!.ip, lo);
      expect(r.changes.length, 3);
      expect(sw.elapsedMilliseconds, lessThan(2000));
    });

    test('MAPPED-ADDRESS from an RFC 3489 server; null with neither', () async {
      final r = await responder();
      r
        ..xorMapped = false
        ..plainMapped = true;
      final a = await getPublicIP(r.uri);
      expect(a!.ip, lo);
      r.plainMapped = false;
      expect(await getPublicIP(r.uri), isNull);
    });

    test('XOR-MAPPED-ADDRESS is preferred', () async {
      final r = await responder();
      r
        ..plainMapped = true
        ..fakeMapped = StunAddress('192.0.2.99', 1);
      final real = await getPublicIP(r.uri);
      expect(real!.ip, lo);
    });

    test('an error response', () async {
      final r = await responder();
      r.errorCode = 400;
      await expectLater(
          getPublicIP(r.uri),
          throwsA(isA<StunClientException>()
              .having((e) => e.code, 'code', 400)
              .having((e) => e.message, 'message', 'Binding error: 400')));
    });

    test('a silent server: the overall timeout', () async {
      final r = await responder();
      r.silent = true;
      final sw = Stopwatch()..start();
      await expectLater(
          getPublicIP(r.uri, timeout: const Duration(milliseconds: 200)),
          throwsA(isA<TimeoutException>()
              .having((e) => e.message, 'message', 'STUN timeout')));
      expect(sw.elapsedMilliseconds, lessThan(1000));
    });

    test('a silent server: the transaction timeout (Rc/Rm at rto)', () async {
      final r = await responder();
      r.silent = true;
      final sw = Stopwatch()..start();
      await expectLater(
          getPublicIP(r.uri, rto: 5), throwsA(isA<TimeoutException>()));
      // 79 × rto, well before the 5 s overall timeout.
      expect(sw.elapsedMilliseconds, lessThan(2500));
      expect(r.changes.length, 7);
    });

    test('the timer is cancelled once answered (the JS left it running)',
        () async {
      final r = await responder();
      final timers = <Timer>[];
      await runZoned(
          () => getPublicIP(r.uri, timeout: const Duration(seconds: 7)),
          zoneSpecification:
              ZoneSpecification(createTimer: (self, parent, zone, d, f) {
        final t = parent.createTimer(zone, d, f);
        if (d == const Duration(seconds: 7)) timers.add(t);
        return t;
      }));
      expect(timers, hasLength(1));
      expect(timers.single.isActive, isFalse);
    });

    test('late duplicate answers are harmless', () async {
      final r = await responder();
      r.duplicates = 3;
      expect((await getPublicIP(r.uri))!.ip, lo);
      await Future<void>.delayed(const Duration(milliseconds: 100));
    });

    test('a name that does not resolve fails the future', () async {
      await expectLater(
          getPublicIP('stun:256.256.256.256'), throwsA(isA<SocketException>()));
    });

    test('DTLS without a pinned certificate is refused', () async {
      await expectLater(getPublicIP('stuns:127.0.0.1:9?transport=udp'),
          throwsA(isA<HandshakeException>()));
    });
  });

  // ------------------------------------------------------- detectNAT --

  group('detectNAT', () {
    Future<NatInfo> run(Responder r,
            {Duration timeout = const Duration(seconds: 10),
            Duration? testTimeout = const Duration(milliseconds: 300),
            int rto = 500}) =>
        detectNAT(r.uri, timeout: timeout, testTimeout: testTimeout, rto: rto);

    test('full cone: Test II answered from the other address', () async {
      final r = await responder();
      final n = await run(r);
      expect(n.type, NatType.fullCone);
      expect(n.type.label, 'full-cone');
      expect(n.mappedAddress!.ip, lo);
      expect(n.otherAddress, r.otherAddress);
      expect(r.changes, [
        null,
        const ChangeRequest(changeIp: true, changePort: true),
      ]);
    });

    test('restricted cone: Test II unanswered, Test III answered', () async {
      final r = await responder();
      r.answerChangeBoth = false;
      final n = await run(r);
      expect(n.type, NatType.restrictedCone);
      expect(n.type.label, 'restricted-cone');
      expect(r.changes, [
        null,
        const ChangeRequest(changeIp: true, changePort: true),
        const ChangeRequest(changePort: true),
      ]);
    });

    test('symmetric or port restricted: II and III unanswered', () async {
      final r = await responder();
      r
        ..answerChangeBoth = false
        ..answerChangePort = false;
      final n = await run(r);
      expect(n.type, NatType.symmetricOrPortRestricted);
      expect(n.type.label, 'symmetric-or-port-restricted');
      expect(n.mappedAddress!.ip, lo);
      // Retransmissions at rto 500 within 300 ms: one request per test.
      expect(r.changes.length, 3);
    });

    test('blocked: Test I unanswered', () async {
      final r = await responder();
      r.silent = true;
      final n = await run(r);
      expect(n.type, NatType.blocked);
      expect(n.mappedAddress, isNull);
      expect(n.otherAddress, isNull);
    });

    test('no OTHER-ADDRESS: not an RFC 5780 server', () async {
      final r = await responder();
      r.withOther = false;
      final n = await run(r);
      expect(n.type, NatType.noOtherAddress);
      expect(n.type.label, 'unknown (server lacks OTHER-ADDRESS)');
      expect(n.mappedAddress!.ip, lo);
      expect(r.changes, [null]);
    });

    test('an error answer to CHANGE-REQUEST: unknown, at once', () async {
      final r = await responder();
      r.errorOnChange = 420;
      final sw = Stopwatch()..start();
      final n = await run(r, testTimeout: const Duration(seconds: 5));
      expect(n.type, NatType.unknown);
      expect(n.type.label, 'unknown');
      expect(sw.elapsedMilliseconds, lessThan(2000));
      expect(r.changes.length, 2);
    });

    test('an error answer to Test I: unknown', () async {
      final r = await responder();
      r.errorCode = 500;
      expect((await run(r)).type, NatType.unknown);
    });

    test('the overall timeout, with what Test I learned', () async {
      final r = await responder();
      r.answerChangeBoth = false;
      final n = await run(r,
          timeout: const Duration(milliseconds: 300),
          testTimeout: const Duration(seconds: 5));
      expect(n.type, NatType.timeout);
      expect(n.type.label, 'timeout');
      expect(n.mappedAddress!.ip, lo);
      expect(n.otherAddress, r.otherAddress);
    });

    test('without a test timeout the transaction timeouts drive the tests',
        () async {
      final r = await responder();
      r.answerChangeBoth = false;
      var n = await run(r, testTimeout: null, rto: 5);
      expect(n.type, NatType.restrictedCone);
      r.answerChangePort = false;
      final sw = Stopwatch()..start();
      n = await run(r, testTimeout: null, rto: 5);
      expect(n.type, NatType.symmetricOrPortRestricted);
      expect(sw.elapsedMilliseconds, lessThan(5000));
      r.silent = true;
      n = await run(r, testTimeout: null, rto: 5);
      expect(n.type, NatType.blocked);
    });

    test(
        'the defaults classify before the overall timeout (the JS gave '
        '"timeout": its tests need 39.5 s each)', () async {
      final r = await responder();
      r
        ..answerChangeBoth = false
        ..answerChangePort = false;
      final n = await detectNAT(r.uri);
      expect(n.type, NatType.symmetricOrPortRestricted);
    }, timeout: const Timeout(Duration(seconds: 20)));

    test('late duplicate answers are harmless', () async {
      final r = await responder();
      r.duplicates = 3;
      expect((await run(r)).type, NatType.fullCone);
      await Future<void>.delayed(const Duration(milliseconds: 100));
    });

    test('host:port works', () async {
      final r = await responder();
      final n = await detectNAT('$lo:${r.port}',
          testTimeout: const Duration(milliseconds: 300));
      expect(n.type, NatType.fullCone);
    });

    test('a name that does not resolve fails the future', () async {
      await expectLater(
          detectNAT('stun:256.256.256.256'), throwsA(isA<SocketException>()));
    });
  });
}
