import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:fake_async/fake_async.dart';
import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

final clientAddr = StunAddress('198.51.100.7', 40000);
final peerA = StunAddress('8.8.8.8', 5000);
final peerB = StunAddress('1.1.1.1', 6000);

final _live = <Srv>[];

/// A server session and the messages it sends.
class Srv {
  final Session s;
  final out = <StunMessage>[];
  final rawOut = <Uint8List>[];
  final events = <String>[];
  Srv(SessionOptions o) : s = Session(o) {
    _live.add(this);
    s.on('message', (Uint8List b) {
      rawOut.add(b);
      final m = decodeMessage(b);
      if (m != null) out.add(m);
    });
    s.on('error', (Object e) => events.add('error $e'));
  }

  /// Send a request and return the responses it produced.
  List<StunMessage> send(int method, List<StunAttribute> attrs,
      {List<int>? key,
      String integrity = 'sha1',
      int cls = StunClass.request,
      Uint8List? tid,
      bool fingerprint = true}) {
    final b = encodeMessage(
            method: method,
            cls: cls,
            attributes: attrs,
            key: key,
            integrity: integrity,
            transactionId: tid,
            fingerprint: fingerprint)
        .buf;
    return feed(b);
  }

  List<StunMessage> feed(Uint8List b) {
    final n = out.length;
    s.message(b);
    return out.sublist(n);
  }

  int? code(StunMessage m) =>
      (m.getAttribute(StunAttr.errorCode) as StunErrorValue?)?.code;
}

SessionOptions server({
  String authMech = 'none',
  String? realm = 'example.org',
  Map<String, String>? credentials,
  String? secret,
  bool secureStun = false,
  StunAddress? secondaryAddress,
  bool allowTcpRelay = false,
  String transportType = 'udp',
  bool checkOriginConsistency = false,
  String? software,
  String? password,
  String? thirdPartyAuthUrl,
}) =>
    SessionOptions(
      isServer: true,
      authMech: authMech,
      realm: realm,
      credentials: credentials,
      secret: secret,
      secureStun: secureStun,
      source: clientAddr,
      localAddress: StunAddress('192.0.2.10', 3478),
      secondaryAddress: secondaryAddress,
      relayIp: '192.0.2.10',
      allowTcpRelay: allowTcpRelay,
      transportType: transportType,
      checkOriginConsistency: checkOriginConsistency,
      software: software,
      password: password,
      thirdPartyAuthUrl: thirdPartyAuthUrl,
    );

const udp = StunAttribute(StunAttr.requestedTransport, StunTransport.udp);

/// Long-term credentials for [srv]: a fresh nonce from a challenge.
({List<StunAttribute> attrs, List<int> key}) ltc(Srv srv,
    {String user = 'alice', String pw = 'secret'}) {
  final ch = srv.send(StunMethod.allocate, [udp]).single;
  expect(srv.code(ch), 401);
  final realm = ch.getAttribute(StunAttr.realm) as String;
  final nonce = ch.getAttribute(StunAttr.nonce) as String;
  return (
    attrs: [
      StunAttribute(StunAttr.username, user),
      StunAttribute(StunAttr.realm, realm),
      StunAttribute(StunAttr.nonce, nonce),
    ],
    key: computeLongTermKey(user, realm, pw),
  );
}

Srv allocated({SessionOptions? o}) {
  final srv = Srv(o ?? server());
  final r = srv.send(StunMethod.allocate, [udp]).single;
  expect(r.cls, StunClass.success);
  return srv;
}

void main() {
  tearDown(() {
    final errors = [
      for (final s in _live) ...s.events.where((e) => e.startsWith('error'))
    ];
    _live.clear();
    expect(errors, isEmpty, reason: 'a session swallowed an exception');
  });

  group('nonces', () {
    test('makeNonce has the RFC 8489 cookie with Password algorithms set', () {
      final n = makeNonce([1, 2, 3], '1.2.3.4:5');
      expect(n, startsWith('obMatJos2gAAA'));
      final f = nonceSecurityFeatures(n)!;
      expect(f.passwordAlgorithms, isTrue);
      expect(f.usernameAnonymity, isFalse);
      expect(
          nonceSecurityFeatures('obMatJos2QAAAx')!.usernameAnonymity, isTrue);
      expect(
          nonceSecurityFeatures('obMatJos2QAAAx')!.passwordAlgorithms, isFalse);
      expect(nonceSecurityFeatures('plain-nonce-123'), isNull);
      expect(nonceSecurityFeatures('obMatJos2!AAA'), isNull);
      expect(nonceSecurityFeatures(3), isNull);
    });
  });

  group('Binding', () {
    test('answers with the source and RFC 5780 addresses', () {
      final srv =
          Srv(server(secondaryAddress: StunAddress('192.0.2.11', 3479)));
      final r = srv.send(StunMethod.binding, []).single;
      expect(r.cls, StunClass.success);
      expect(r.getAttribute(StunAttr.xorMappedAddress), clientAddr);
      expect(r.getAttribute(StunAttr.responseOrigin),
          StunAddress('192.0.2.10', 3478));
      expect(r.getAttribute(StunAttr.otherAddress),
          StunAddress('192.0.2.11', 3479));
    });

    test('mirrors the client\'s FINGERPRINT and adds SOFTWARE', () {
      final srv = Srv(server(software: 'dart-turn'));
      var r = srv.send(StunMethod.binding, []).single;
      expect(r.fingerprintOffset, isNotNull);
      expect(r.getAttribute(StunAttr.software), 'dart-turn');
      r = srv.send(StunMethod.binding, [], fingerprint: false).single;
      expect(r.fingerprintOffset, isNull);
    });

    test('without a source: 400', () {
      final srv = Srv(const SessionOptions(isServer: true));
      expect(srv.code(srv.send(StunMethod.binding, []).single), 400);
    });

    test(
        'CHANGE-REQUEST: 420 without a secondary address, else the '
        'Socket layer answers', () {
      var srv = Srv(server());
      final r = srv.send(StunMethod.binding, [
        const StunAttribute(
            StunAttr.changeRequest, ChangeRequest(changePort: true))
      ]).single;
      expect(srv.code(r), 420);
      expect(
          r.getAttribute(StunAttr.unknownAttributes), [StunAttr.changeRequest]);

      srv = Srv(server(secondaryAddress: StunAddress('192.0.2.11', 3479)));
      final asked = <ChangeRequest>[];
      srv.s.on(
          'change_request',
          (StunMessage m, ChangeRequest c, List<StunAttribute> a) =>
              asked.add(c));
      expect(
          srv.send(StunMethod.binding, [
            const StunAttribute(
                StunAttr.changeRequest, ChangeRequest(changeIp: true))
          ]),
          isEmpty);
      expect(asked.single.changeIp, isTrue);
      expect(
          srv
              .send(StunMethod.binding, [
                const StunAttribute(StunAttr.changeRequest, ChangeRequest())
              ])
              .single
              .cls,
          StunClass.success);
    });

    test('beforeBindingResponse can drop it silently', () {
      final srv = Srv(server());
      srv.s.on('beforeBindingResponse', (BindingInfo i, HookCallback cb) {
        expect(i.source, clientAddr);
        expect(i.transport, 'udp');
        cb(false, 403);
      });
      expect(srv.send(StunMethod.binding, []), isEmpty);
    });

    test('secureStun authenticates it and signs the answer', () {
      final srv = Srv(server(
          authMech: 'long-term',
          credentials: {'alice': 'secret'},
          secureStun: true));
      expect(srv.code(srv.send(StunMethod.binding, []).single), 401);
      final c = ltc(srv);
      final r = srv.send(StunMethod.binding, c.attrs, key: c.key).single;
      expect(r.cls, StunClass.success);
      expect(validateIntegrity(srv.rawOut.last, r.integrityOffset!, c.key),
          isTrue);
    });

    test('a Binding indication is a keep-alive', () {
      final srv = Srv(server());
      expect(
          srv.send(StunMethod.binding, [], cls: StunClass.indication), isEmpty);
    });

    test('unknown comprehension-required attributes: 420', () {
      final srv = Srv(server());
      final r = srv.send(StunMethod.binding,
          [StunAttribute(0x7001, null, Uint8List(4))]).single;
      expect(srv.code(r), 420);
      expect(r.getAttribute(StunAttr.unknownAttributes), [0x7001]);
      // Comprehension-optional ones are fine.
      expect(
          srv
              .send(StunMethod.binding,
                  [StunAttribute(0xC777, null, Uint8List(4))])
              .single
              .cls,
          StunClass.success);
    });
  });

  group('long-term authentication', () {
    SessionOptions lt({Map<String, String>? creds, String? secret}) => server(
        authMech: 'long-term',
        credentials: creds ?? {'alice': 'secret'},
        secret: secret);

    test('challenge, then success with the integrity of the request', () {
      final srv = Srv(lt());
      final ch = srv.send(StunMethod.allocate, [udp]).single;
      expect(srv.code(ch), 401);
      expect(ch.getAttribute(StunAttr.realm), 'example.org');
      expect(ch.getAttribute(StunAttr.passwordAlgorithms),
          [PasswordAlgorithm(PasswordAlgorithmId.md5)]);
      expect(ch.integrityOffset, isNull);
      final c = ltc(srv);
      final r =
          srv.send(StunMethod.allocate, [udp, ...c.attrs], key: c.key).single;
      expect(r.cls, StunClass.success);
      expect(validateIntegrity(srv.rawOut.last, r.integrityOffset!, c.key),
          isTrue);
      expect(srv.s.getAllocation()!.username, 'alice');

      // A SHA-256 request is answered with SHA-256.
      final r2 = srv
          .send(StunMethod.refresh, c.attrs, key: c.key, integrity: 'sha256')
          .single;
      expect(r2.cls, StunClass.success);
      expect(r2.integritySha256Offset, isNotNull);
      expect(r2.integrityOffset, isNull);
    });

    test('the RFC 8489 §9.2.4 order of checks', () {
      final srv = Srv(lt());
      final failures = <String>[];
      srv.s.on('auth:failure',
          (AuthFailure f) => failures.add('${f.code} ${f.reason}'));
      final c = ltc(srv);
      // Integrity but no USERNAME: 400.
      expect(
          srv.code(srv
              .send(StunMethod.allocate, [udp, ...c.attrs.skip(1)], key: c.key)
              .single),
          400);
      // Unknown user: 401 (a new challenge).
      final unknown = srv
          .send(
              StunMethod.allocate,
              [
                udp,
                const StunAttribute(StunAttr.username, 'bob'),
                ...c.attrs.skip(1)
              ],
              key: c.key)
          .single;
      expect(srv.code(unknown), 401);
      expect(unknown.has(StunAttr.nonce), isTrue);
      // Wrong password: 401.
      expect(
          srv.code(srv
              .send(StunMethod.allocate, [udp, ...c.attrs],
                  key: computeLongTermKey('alice', 'example.org', 'nope'))
              .single),
          401);
      expect(failures, [
        '400 missing-credentials',
        '401 unknown-user',
        '401 bad-integrity',
      ]);
    });

    test('a forged nonce, or one from another 5-tuple, is stale (438)', () {
      final srv = Srv(lt());
      final c = ltc(srv);
      final forged = [
        c.attrs[0],
        c.attrs[1],
        StunAttribute(
            StunAttr.nonce, '${serverNonceCookie}abc:0123456789abcdef')
      ];
      final r =
          srv.send(StunMethod.allocate, [udp, ...forged], key: c.key).single;
      expect(srv.code(r), 438);
      expect(r.getAttribute(StunAttr.nonce), startsWith(serverNonceCookie));
      expect(r.getAttribute(StunAttr.passwordAlgorithms), isNotNull);
      srv.s.setContext({'source': StunAddress('198.51.100.7', 40001)});
      expect(
          srv.code(srv
              .send(StunMethod.allocate, [udp, ...c.attrs], key: c.key)
              .single),
          438);
    });

    test('nonces expire after nonceExpiry; a half-used one is renewed', () {
      fakeAsync((fa) {
        final srv = Srv(lt());
        final c = ltc(srv);
        final n1 = (c.attrs[2].value as String);
        fa.elapse(const Duration(seconds: 200));
        // Still valid at 200 s, and the next challenge reuses it.
        expect(
            srv
                .send(
                  StunMethod.allocate,
                  [udp],
                )
                .single
                .getAttribute(StunAttr.nonce),
            n1);
        fa.elapse(const Duration(seconds: 200)); // 400 s: past half of 600
        expect(
            srv
                .send(StunMethod.allocate, [udp])
                .single
                .getAttribute(StunAttr.nonce),
            isNot(n1));
        expect(
            srv
                .send(StunMethod.allocate, [udp, ...c.attrs], key: c.key)
                .single
                .cls,
            StunClass.success,
            reason: 'still within 600 s');
        fa.elapse(const Duration(seconds: 300));
        expect(
            srv.code(srv.send(StunMethod.refresh, c.attrs, key: c.key).single),
            438);
      });
    });

    test('PASSWORD-ALGORITHM checks (bid-down protection)', () {
      final srv = Srv(lt());
      final c = ltc(srv);
      final md5 = PasswordAlgorithm(PasswordAlgorithmId.md5);
      final sha = PasswordAlgorithm(PasswordAlgorithmId.sha256);
      int? codeWith(List<StunAttribute> extra) => srv.code(srv
          .send(StunMethod.allocate, [udp, ...c.attrs, ...extra], key: c.key)
          .single);
      expect(codeWith([StunAttribute(StunAttr.passwordAlgorithm, md5)]), 400,
          reason: 'algorithm without the list');
      expect(
          codeWith([
            StunAttribute(StunAttr.passwordAlgorithms, [md5])
          ]),
          400,
          reason: 'list without algorithm');
      expect(
          codeWith([
            StunAttribute(StunAttr.passwordAlgorithms, [sha, md5]),
            StunAttribute(StunAttr.passwordAlgorithm, md5),
          ]),
          400,
          reason: 'not the list sent');
      expect(
          codeWith([
            StunAttribute(StunAttr.passwordAlgorithms, [md5]),
            StunAttribute(StunAttr.passwordAlgorithm, sha),
          ]),
          400);
      expect(
          codeWith([
            StunAttribute(StunAttr.passwordAlgorithms, [md5]),
            StunAttribute(StunAttr.passwordAlgorithm, md5),
          ]),
          isNull);
    });

    test('REST API (ephemeral) credentials', () {
      fakeAsync((fa) {
        final srv = Srv(lt(creds: {}, secret: 'shared'));
        final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        String pw(String u) =>
            base64.encode(crypto.Hmac(crypto.sha1, utf8.encode('shared'))
                .convert(utf8.encode(u))
                .bytes);
        final user = '${now + 3600}:alice';
        final c = ltc(srv, user: user, pw: pw(user));
        expect(
            srv
                .send(StunMethod.allocate, [udp, ...c.attrs], key: c.key)
                .single
                .cls,
            StunClass.success);
        final old = '${now - 1}:bob';
        final srv2 = Srv(lt(creds: {}, secret: 'shared'));
        final c2 = ltc(srv2, user: old, pw: pw(old));
        expect(
            srv2.code(srv2
                .send(StunMethod.allocate, [udp, ...c2.attrs], key: c2.key)
                .single),
            401);
        // A username without a timestamp is fine.
        final srv3 = Srv(lt(creds: {}, secret: 'shared'));
        final c3 = ltc(srv3, user: 'carol', pw: pw('carol'));
        expect(
            srv3
                .send(StunMethod.allocate, [udp, ...c3.attrs], key: c3.key)
                .single
                .cls,
            StunClass.success);
      });
    });

    test('the authenticate hook: sync, async, both callback styles, timeout',
        () {
      fakeAsync((fa) {
        for (final (name, answer)
            in <(String, void Function(String, Function))>[
          ('password', (u, cb) => cb('secret')),
          (
            'key',
            (u, cb) => cb(computeLongTermKey(u, 'example.org', 'secret'))
          ),
          ('node style', (u, cb) => cb(null, 'secret')),
          (
            'async',
            (u, cb) => Timer(const Duration(seconds: 1), () => cb('secret'))
          ),
        ]) {
          final srv = Srv(lt(creds: {}));
          srv.s.on('authenticate',
              (String u, String? realm, Function cb) => answer(u, cb));
          final c = ltc(srv);
          srv.send(StunMethod.allocate, [udp, ...c.attrs], key: c.key);
          fa.elapse(const Duration(seconds: 2));
          expect(srv.out.last.cls, StunClass.success, reason: name);
        }
        for (final (name, answer) in <(String, void Function(Function))>[
          ('null', (cb) => cb(null)),
          ('error', (cb) => cb(StateError('db down'))),
          ('node error', (cb) => cb(StateError('x'), 'secret')),
          ('never', (cb) {}),
        ]) {
          final srv = Srv(lt(creds: {}));
          srv.s.on(
              'authenticate', (String u, String? r, Function cb) => answer(cb));
          final c = ltc(srv);
          srv.send(StunMethod.allocate, [udp, ...c.attrs], key: c.key);
          fa.elapse(const Duration(seconds: 6));
          expect(srv.code(srv.out.last), 401, reason: name);
        }
      });
    });

    test('a realm is required to challenge', () {
      final srv = Srv(server(authMech: 'long-term', realm: null));
      expect(srv.code(srv.send(StunMethod.allocate, [udp]).single), 500);
      expect(srv.events.single, contains('realm'));
      srv.events.clear();
    });

    test('441 for another user on the same allocation', () {
      final srv = Srv(lt(creds: {'alice': 'secret', 'bob': 'pw'}));
      final c = ltc(srv);
      srv.send(StunMethod.allocate, [udp, ...c.attrs], key: c.key);
      final b = ltc(srv, user: 'bob', pw: 'pw');
      expect(srv.code(srv.send(StunMethod.refresh, b.attrs, key: b.key).single),
          441);
    });

    test('unknown attributes: 401 before authentication, 420 after', () {
      final srv = Srv(lt());
      final unknown = StunAttribute(0x7001, null, Uint8List(4));
      expect(
          srv.code(srv.send(StunMethod.allocate, [udp, unknown]).single), 401);
      final c = ltc(srv);
      final r = srv
          .send(StunMethod.allocate, [udp, unknown, ...c.attrs], key: c.key)
          .single;
      expect(srv.code(r), 420);
      expect(validateIntegrity(srv.rawOut.last, r.integrityOffset!, c.key),
          isTrue);
    });

    test('only requests and Send indications are handled', () {
      final srv = Srv(lt());
      for (final cls in [
        StunClass.indication,
        StunClass.success,
        StunClass.error
      ]) {
        expect(srv.send(StunMethod.allocate, [udp], cls: cls), isEmpty);
        expect(
            srv.send(
                StunMethod.refresh, [const StunAttribute(StunAttr.lifetime, 0)],
                cls: cls),
            isEmpty);
      }
    });
  });

  group('short-term and OAuth', () {
    test('short-term', () {
      final srv = Srv(server(authMech: 'short-term', password: 'pw'));
      expect(srv.code(srv.send(StunMethod.allocate, [udp]).single), 400);
      final ok = srv
          .send(StunMethod.allocate,
              [udp, const StunAttribute(StunAttr.username, 'a:b')],
              key: computeShortTermKey('pw'))
          .single;
      expect(ok.cls, StunClass.success);
      expect(
          srv.code(srv
              .send(StunMethod.refresh,
                  [const StunAttribute(StunAttr.username, 'a:b')],
                  key: computeShortTermKey('x'))
              .single),
          401);
      expect(
          srv.code(srv
              .send(StunMethod.refresh,
                  [const StunAttribute(StunAttr.username, 'c:d')],
                  key: computeShortTermKey('pw'))
              .single),
          441);
      final hooked = Srv(server(authMech: 'short-term'));
      hooked.s.on('authenticate', (String u, String? r, Function cb) {
        expect(r, isNull);
        cb(u == 'x' ? 'pw' : null);
      });
      expect(
          hooked
              .send(
                StunMethod.binding,
                [],
              )
              .single
              .cls,
          StunClass.success);
      expect(
          hooked
              .send(StunMethod.allocate,
                  [udp, const StunAttribute(StunAttr.username, 'x')],
                  key: computeShortTermKey('pw'))
              .single
              .cls,
          StunClass.success);
      expect(
          hooked.code(hooked
              .send(StunMethod.refresh,
                  [const StunAttribute(StunAttr.username, 'y')],
                  key: computeShortTermKey('pw'))
              .single),
          401);
      final none = Srv(server(authMech: 'short-term'));
      expect(
          none.code(none
              .send(StunMethod.allocate,
                  [udp, const StunAttribute(StunAttr.username, 'x')],
                  key: computeShortTermKey('pw'))
              .single),
          401);
    });

    test('OAuth (RFC 7635)', () {
      final srv =
          Srv(server(authMech: 'oauth', thirdPartyAuthUrl: 'https://as'));
      var r = srv.send(StunMethod.allocate, [udp]).single;
      expect(srv.code(r), 401);
      expect(r.getAttribute(StunAttr.thirdPartyAuthorization), 'https://as');
      expect(
          srv.code(srv.send(StunMethod.allocate,
              [udp, const StunAttribute(StunAttr.accessToken, 'tok')]).single),
          401,
          reason: 'no hook');
      final key = [1, 2, 3, 4];
      srv.s.on('authenticate_oauth',
          (Object token, String? realm, Function cb) {
        utf8.decode(token as List<int>) == 'tok'
            ? cb(null, key)
            : cb(StateError('bad'));
      });
      r = srv
          .send(StunMethod.allocate,
              [udp, const StunAttribute(StunAttr.accessToken, 'tok')],
              key: key)
          .single;
      expect(r.cls, StunClass.success);
      expect(
          srv.code(srv.send(StunMethod.refresh,
              [const StunAttribute(StunAttr.accessToken, 'tok')]).single),
          401,
          reason: 'no integrity');
      expect(
          srv.code(srv.send(StunMethod.refresh,
              [const StunAttribute(StunAttr.accessToken, 'tok')],
              key: [9]).single),
          401);
      expect(
          srv.code(srv
              .send(StunMethod.refresh,
                  [const StunAttribute(StunAttr.accessToken, 'bad')],
                  key: key)
              .single),
          401);
    });
  });

  group('Allocate', () {
    test('request validation', () {
      final cases = <(String, List<StunAttribute>, int, SessionOptions?)>[
        ('no transport', [], 400, null),
        (
          'SCTP',
          [const StunAttribute(StunAttr.requestedTransport, 132)],
          442,
          null
        ),
        (
          'TCP not allowed',
          [const StunAttribute(StunAttr.requestedTransport, 6)],
          442,
          null
        ),
        (
          'TCP over UDP',
          [const StunAttribute(StunAttr.requestedTransport, 6)],
          400,
          server(allowTcpRelay: true)
        ),
        (
          'TCP with EVEN-PORT',
          [
            const StunAttribute(StunAttr.requestedTransport, 6),
            const StunAttribute(StunAttr.evenPort, EvenPort())
          ],
          400,
          server(allowTcpRelay: true, transportType: 'tcp')
        ),
        (
          'token with EVEN-PORT',
          [
            udp,
            StunAttribute(StunAttr.reservationToken, Uint8List(8)),
            const StunAttribute(StunAttr.evenPort, EvenPort())
          ],
          400,
          null
        ),
        (
          'token with a family',
          [
            udp,
            StunAttribute(StunAttr.reservationToken, Uint8List(8)),
            const StunAttribute(StunAttr.requestedAddressFamily, 1)
          ],
          400,
          null
        ),
        (
          'DONT-FRAGMENT',
          [udp, const StunAttribute(StunAttr.dontFragment, true)],
          420,
          null
        ),
        (
          'both families',
          [
            udp,
            const StunAttribute(StunAttr.requestedAddressFamily, 1),
            const StunAttribute(StunAttr.additionalAddressFamily, 2)
          ],
          400,
          null
        ),
        (
          'bad family',
          [udp, const StunAttribute(StunAttr.requestedAddressFamily, 3)],
          440,
          null
        ),
        (
          'additional IPv4',
          [udp, const StunAttribute(StunAttr.additionalAddressFamily, 1)],
          400,
          null
        ),
        (
          'additional with reserve',
          [
            udp,
            const StunAttribute(StunAttr.evenPort, EvenPort(reserve: true)),
            const StunAttribute(StunAttr.additionalAddressFamily, 2)
          ],
          400,
          null
        ),
      ];
      for (final (name, attrs, code, o) in cases) {
        final srv = Srv(o ?? server());
        final r = srv.send(StunMethod.allocate, attrs).single;
        expect(srv.code(r), code, reason: name);
        expect(srv.s.getAllocation(), isNull, reason: name);
      }
      final srv = Srv(server());
      final r = srv.send(StunMethod.allocate,
          [udp, const StunAttribute(StunAttr.dontFragment, true)]).single;
      expect(
          r.getAttribute(StunAttr.unknownAttributes), [StunAttr.dontFragment]);
      final tcp = Srv(server(allowTcpRelay: true, transportType: 'tcp'));
      expect(
          tcp
              .send(StunMethod.allocate,
                  [const StunAttribute(StunAttr.requestedTransport, 6)])
              .single
              .cls,
          StunClass.success);
      expect(tcp.s.getAllocation()!.transport, StunTransport.tcp);
    });

    test('success: relayed, mapped address and lifetime clamped', () {
      final srv = Srv(server());
      final events = <String>[];
      srv.s.on('allocate', (Allocation a) => events.add('allocate'));
      final r = srv.send(StunMethod.allocate,
          [udp, const StunAttribute(StunAttr.lifetime, 99999)]).single;
      expect(r.getAttribute(StunAttr.lifetime), 3600);
      expect(r.getAttribute(StunAttr.xorMappedAddress), clientAddr);
      final relay = r.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
      expect(relay.ip, '192.0.2.10');
      expect(relay.port, inInclusiveRange(49152, 65535));
      expect(events, ['allocate']);
      expect(srv.s.context.state, 'ready');
      final short = Srv(server());
      expect(
          short
              .send(StunMethod.allocate,
                  [udp, const StunAttribute(StunAttr.lifetime, 10)])
              .single
              .getAttribute(StunAttr.lifetime),
          600);
    });

    test('a second Allocate is 437, a retransmitted one gets the same success',
        () {
      final srv = Srv(server());
      final tid = generateTransactionId();
      srv.send(StunMethod.allocate, [udp], tid: tid);
      final first = srv.rawOut.last;
      srv.send(StunMethod.binding, []);
      srv.send(StunMethod.allocate, [udp], tid: tid);
      expect(srv.rawOut.last, first);
      expect(srv.code(srv.send(StunMethod.allocate, [udp]).single), 437);
    });

    test('the Socket layer confirms or rejects later', () {
      final srv = Srv(server());
      Allocation? pending;
      srv.s.on('allocate', (Allocation a) => pending = a..defer());
      expect(srv.send(StunMethod.allocate, [udp]), isEmpty);
      // The same Allocate meanwhile is not answered twice.
      pending!.confirm(StunAddress('203.0.113.1', 50000),
          reservationToken: Uint8List.fromList([1, 2, 3, 4, 5, 6, 7, 8]));
      final r = srv.out.last;
      expect(r.getAttribute(StunAttr.xorRelayedAddress),
          StunAddress('203.0.113.1', 50000));
      expect(
          r.getAttribute(StunAttr.reservationToken), [1, 2, 3, 4, 5, 6, 7, 8]);
      pending!.confirm(StunAddress('203.0.113.1', 1));
      expect(srv.out, hasLength(1));

      final srv2 = Srv(server());
      final expired = <Allocation>[];
      srv2.s.on(
          'allocate', (Allocation a) => a.reject(const StunCodeException(440)));
      srv2.s.on('allocate:expired', (Allocation a) => expired.add(a));
      expect(srv2.code(srv2.send(StunMethod.allocate, [udp]).single), 440);
      expect(srv2.s.getAllocation(), isNull);
      expect(expired, hasLength(1));
      final srv3 = Srv(server());
      srv3.s.on('allocate', (Allocation a) => a.reject());
      expect(srv3.code(srv3.send(StunMethod.allocate, [udp]).single), 508);
    });

    test('a dual-stack request says why it got no IPv6 relay', () {
      final srv = Srv(server());
      final r = srv.send(StunMethod.allocate, [
        udp,
        const StunAttribute(StunAttr.additionalAddressFamily, 2)
      ]).single;
      expect(r.cls, StunClass.success);
      expect(r.getAttribute(StunAttr.addressErrorCode),
          const AddressErrorCode(2, 440, 'Address Family not Supported'));
    });

    test('quota and beforeAllocate hooks', () {
      fakeAsync((fa) {
        var srv = Srv(server());
        srv.s.on('quota', (String? u, HookCallback cb) => cb(false));
        expect(srv.code(srv.send(StunMethod.allocate, [udp]).single), 486);
        srv = Srv(server());
        srv.s.on(
            'quota', (String? u, HookCallback cb) => cb(false, 508, 'Full'));
        final r = srv.send(StunMethod.allocate, [udp]).single;
        expect(r.getAttribute(StunAttr.errorCode),
            const StunErrorValue(508, 'Full'));
        srv = Srv(server());
        srv.s.on('beforeAllocate', (AllocateInfo i, HookCallback cb) {
          expect(i.transport, StunTransport.udp);
          expect(i.lifetime, 600);
          i.lifetime = 1200;
          cb(true);
        });
        expect(
            srv
                .send(StunMethod.allocate, [udp])
                .single
                .getAttribute(StunAttr.lifetime),
            1200);
        // An async hook; the same Allocate meanwhile is ignored; a hook that
        // never answers fails closed.
        srv = Srv(server());
        srv.s.on(
            'beforeAllocate',
            (AllocateInfo i, HookCallback cb) =>
                Timer(const Duration(seconds: 1), () => cb(true)));
        final tid = generateTransactionId();
        srv.send(StunMethod.allocate, [udp], tid: tid);
        srv.send(StunMethod.allocate, [udp], tid: tid);
        fa.elapse(const Duration(seconds: 1));
        expect(srv.out.single.cls, StunClass.success);
        srv = Srv(server());
        srv.s.on('beforeAllocate', (AllocateInfo i, HookCallback cb) {});
        srv.send(StunMethod.allocate, [udp]);
        fa.elapse(const Duration(seconds: 4));
        expect(srv.out, isEmpty);
        fa.elapse(const Duration(seconds: 2));
        expect(srv.code(srv.out.single), 403);
      });
    });

    test('allocations expire', () {
      fakeAsync((fa) {
        final srv = allocated();
        final expired = <Allocation>[];
        srv.s.on('allocate:expired', (Allocation a) => expired.add(a));
        fa.elapse(const Duration(seconds: 599));
        expect(srv.s.getAllocation(), isNotNull);
        fa.elapse(const Duration(seconds: 2));
        expect(srv.s.getAllocation(), isNull);
        expect(expired, hasLength(1));
        expect(srv.s.context.state, 'new');
      });
    });
  });

  group('Refresh', () {
    test('no allocation 437; default lifetime; 0 deallocates', () {
      fakeAsync((fa) {
        final srv = Srv(server());
        expect(srv.code(srv.send(StunMethod.refresh, []).single), 437);
        srv.send(StunMethod.allocate,
            [udp, const StunAttribute(StunAttr.lifetime, 3000)]);
        fa.elapse(const Duration(seconds: 500));
        final r = srv.send(StunMethod.refresh, []).single;
        expect(r.getAttribute(StunAttr.lifetime), 600,
            reason: 'the default, not 3000');
        fa.elapse(const Duration(seconds: 599));
        expect(srv.s.getAllocation(), isNotNull,
            reason: 'the timer was restarted');
        expect(
            srv.code(srv.send(StunMethod.refresh, [
              const StunAttribute(StunAttr.requestedAddressFamily, 2)
            ]).single),
            443);
        final z = srv.send(StunMethod.refresh,
            [const StunAttribute(StunAttr.lifetime, 0)]).single;
        expect(z.getAttribute(StunAttr.lifetime), 0);
        expect(srv.s.getAllocation(), isNull);
      });
    });

    test('beforeRefresh may change the lifetime or refuse', () {
      final srv = allocated();
      final current = <int>[];
      srv.s.on('beforeRefresh', (RefreshInfo i, HookCallback cb) {
        current.add(i.currentLifetime);
        if (i.lifetime == 900) {
          cb(false, 437);
          return;
        }
        i.lifetime = 2000;
        cb(true);
      });
      expect(
          srv
              .send(StunMethod.refresh, [])
              .single
              .getAttribute(StunAttr.lifetime),
          2000);
      expect(
          srv.code(srv.send(StunMethod.refresh,
              [const StunAttribute(StunAttr.lifetime, 900)]).single),
          437);
      expect(current, [600, 2000]);
    });
  });

  group('permissions, channels and relaying', () {
    test('CreatePermission', () {
      fakeAsync((fa) {
        final srv = Srv(server());
        expect(
            srv.code(srv.send(StunMethod.createPermission,
                [StunAttribute(StunAttr.xorPeerAddress, peerA)]).single),
            437);
        srv.send(StunMethod.allocate, [udp]);
        expect(srv.code(srv.send(StunMethod.createPermission, []).single), 400);
        expect(
            srv.code(srv.send(StunMethod.createPermission, [
              StunAttribute(
                  StunAttr.xorPeerAddress, StunAddress('2001:4860::1', 1))
            ]).single),
            443);
        final blocked = <String>[];
        srv.s.on('peer:blocked',
            (PeerBlocked b) => blocked.add('${b.method} ${b.peer.ip}'));
        expect(
            srv.code(srv.send(StunMethod.createPermission, [
              StunAttribute(StunAttr.xorPeerAddress, peerA),
              StunAttribute(
                  StunAttr.xorPeerAddress, StunAddress('10.0.0.1', 1)),
            ]).single),
            403);
        expect(blocked, ['CreatePermission 10.0.0.1']);
        expect(srv.s.hasPermission('8.8.8.8'), isFalse,
            reason: 'all or nothing');
        expect(
            srv
                .send(StunMethod.createPermission, [
                  StunAttribute(StunAttr.xorPeerAddress, peerA),
                  StunAttribute(StunAttr.xorPeerAddress, peerB),
                ])
                .single
                .cls,
            StunClass.success);
        expect(srv.s.hasPermission('8.8.8.8'), isTrue);
        expect(srv.s.hasPermission('1.1.1.1'), isTrue);
        fa.elapse(const Duration(minutes: 5, seconds: 1));
        expect(srv.s.hasPermission('8.8.8.8'), isFalse);
      });
    });

    test('beforePermission sees each peer and the whole list', () {
      final srv = allocated();
      final seen = <String>[];
      srv.s.on('beforePermission', (PermissionInfo i, HookCallback cb) {
        seen.add(i.peer.ip);
        expect(i.peers, hasLength(2));
        cb(i.peer.ip != '1.1.1.1', 486);
      });
      final r = srv.send(StunMethod.createPermission, [
        StunAttribute(StunAttr.xorPeerAddress, peerA),
        StunAttribute(StunAttr.xorPeerAddress, peerB),
      ]).single;
      expect(srv.code(r), 486);
      expect(seen, ['8.8.8.8', '1.1.1.1']);
      expect(srv.s.hasPermission('8.8.8.8'), isFalse);
    });

    test('ChannelBind rules', () {
      final srv = allocated();
      int? bind(int n, StunAddress p) {
        final r = srv.send(StunMethod.channelBind, [
          StunAttribute(StunAttr.channelNumber, n),
          StunAttribute(StunAttr.xorPeerAddress, p),
        ]).single;
        return srv.code(r);
      }

      expect(srv.code(srv.send(StunMethod.channelBind, []).single), 400);
      expect(bind(0x3FFF, peerA), 400);
      expect(bind(0x5000, peerA), 400);
      expect(bind(0x4000, StunAddress('127.0.0.1', 1)), 403);
      expect(bind(0x4000, StunAddress('::1', 1)), 443);
      expect(bind(0x4000, peerA), isNull);
      expect(srv.s.hasPermission('8.8.8.8'), isTrue,
          reason: 'a channel is a permission');
      expect(bind(0x4000, peerA), isNull, reason: 'refresh');
      expect(bind(0x4000, peerB), 400, reason: 'number taken by another peer');
      expect(bind(0x4001, peerA), 400, reason: 'peer has another number');
      expect(srv.s.getChannelByPeer('8.8.8.8', 5000), 0x4000);
      expect(srv.s.getPeerByChannel(0x4000), peerA);
    });

    test('an expired channel holds its number 5 more minutes', () {
      fakeAsync((fa) {
        final srv = allocated();
        void bind(int n, StunAddress p) => srv.send(StunMethod.channelBind, [
              StunAttribute(StunAttr.channelNumber, n),
              StunAttribute(StunAttr.xorPeerAddress, p),
            ]);
        bind(0x4000, peerA);
        srv.send(
            StunMethod.refresh, [const StunAttribute(StunAttr.lifetime, 3600)]);
        fa.elapse(const Duration(minutes: 11));
        expect(srv.s.getPeerByChannel(0x4000), isNull);
        bind(0x4000, peerB);
        expect(srv.code(srv.out.last), 400);
        fa.elapse(const Duration(minutes: 5));
        bind(0x4000, peerB);
        expect(srv.out.last.cls, StunClass.success);
      });
    });

    test('ChannelData and Send are relayed only with a live permission', () {
      fakeAsync((fa) {
        final srv = allocated();
        final relayed = <String>[];
        srv.s.on(
            'data',
            (StunAddress p, Uint8List d, int? ch) =>
                relayed.add('ch $ch ${p.ip} ${d.length}'));
        srv.s.on(
            'relay',
            (StunAddress p, Uint8List d) =>
                relayed.add('send ${p.ip} ${d.length}'));
        void sendInd(StunAddress p) => srv.send(
            StunMethod.send,
            [
              StunAttribute(StunAttr.xorPeerAddress, p),
              StunAttribute(StunAttr.data, Uint8List(3)),
            ],
            cls: StunClass.indication);
        sendInd(peerA);
        expect(relayed, isEmpty);
        srv.send(StunMethod.channelBind, [
          const StunAttribute(StunAttr.channelNumber, 0x4001),
          StunAttribute(StunAttr.xorPeerAddress, peerA),
        ]);
        srv.s.message(encodeChannelData(0x4001, [1, 2]));
        srv.s.message(encodeChannelData(0x4002, [1, 2]));
        sendInd(peerA);
        expect(relayed, ['ch 16385 8.8.8.8 2', 'send 8.8.8.8 3']);
        // Truncated ChannelData is discarded.
        srv.s.message(Uint8List.fromList([0x40, 0x01, 0, 9, 1]));
        expect(relayed, hasLength(2));
        expect(srv.s.getBandwidth().bytesOut, 5);
        expect(srv.s.getBandwidth().packetsOut, 2);
        // The channel outlives the permission unless refreshed.
        fa.elapse(const Duration(minutes: 6));
        srv.s.message(encodeChannelData(0x4001, [1]));
        expect(relayed, hasLength(2));
      });
    });

    test('beforeRelay can drop packets', () {
      final srv = allocated();
      srv.send(StunMethod.createPermission,
          [StunAttribute(StunAttr.xorPeerAddress, peerA)]);
      final infos = <RelayInfo>[];
      var relayed = 0;
      srv.s.on('relay', (StunAddress p, Uint8List d) => relayed++);
      srv.s.on('beforeRelay', (RelayInfo i, HookCallback cb) {
        infos.add(i);
        cb(i.size < 10);
      });
      for (final n in [3, 30]) {
        srv.send(
            StunMethod.send,
            [
              StunAttribute(StunAttr.xorPeerAddress, peerA),
              StunAttribute(StunAttr.data, Uint8List(n)),
            ],
            cls: StunClass.indication);
      }
      expect(relayed, 1);
      expect(infos.first.direction, 'outbound');
      expect(infos.first.peer, peerA);
    });

    test('own relays are reachable, own service addresses are not', () {
      final srv = Srv(SessionOptions(
        isServer: true,
        source: clientAddr,
        isOwnRelayIp: (ip) => ip == '10.0.0.5',
        isSelfServiceIp: (ip) => ip == '8.8.4.4',
      ));
      srv.send(StunMethod.allocate, [udp]);
      expect(
          srv
              .send(StunMethod.createPermission, [
                StunAttribute(
                    StunAttr.xorPeerAddress, StunAddress('10.0.0.5', 1))
              ])
              .single
              .cls,
          StunClass.success);
      expect(
          srv.code(srv.send(StunMethod.createPermission, [
            StunAttribute(StunAttr.xorPeerAddress, StunAddress('8.8.4.4', 1))
          ]).single),
          403);
      expect(srv.s.isPolicyBlocked('10.0.0.5'), isTrue);
    });

    test('setContext rebuilds the peer policy', () {
      final srv = allocated();
      final changes = <SessionContext>[];
      srv.s.on('contextChanged', (SessionContext c) => changes.add(c));
      expect(srv.s.isBlockedPeer('10.0.0.1'), isTrue);
      srv.s.setContext({'allowPrivatePeers': true});
      expect(srv.s.isBlockedPeer('10.0.0.1'), isFalse);
      expect(changes, isEmpty,
          reason: 'policy changes are not context changes');
      srv.s.setContext({
        'deniedPeers': ['8.8.0.0/16']
      });
      expect(srv.s.isBlockedPeer('8.8.8.8'), isTrue);
      srv.s.setContext(
          {'realm': 'other', 'relayAddress': StunAddress('203.0.113.9', 1)});
      expect(changes, hasLength(1));
      expect(srv.s.getAllocation()!.relayAddress.port, 1);
      srv.s.setContext({'realm': 'other'});
      expect(changes, hasLength(1), reason: 'unchanged');
    });
  });

  group('hooks and misc', () {
    test('authorize', () {
      fakeAsync((fa) {
        final srv = Srv(server());
        srv.s.on('authorize', (AuthorizeInfo i, HookCallback cb) {
          expect(i.source, clientAddr);
          if (i.methodName == 'allocate') {
            cb(false);
          } else if (i.methodName == 'refresh') {
            cb(false, 401, 'Go away');
          }
          // channel_bind: never answers
        });
        expect(srv.code(srv.send(StunMethod.allocate, [udp]).single), 403);
        expect(
            srv
                .send(StunMethod.refresh, [])
                .single
                .getAttribute(StunAttr.errorCode),
            const StunErrorValue(401, 'Go away'));
        srv.send(StunMethod.channelBind, []);
        fa.elapse(const Duration(seconds: 5));
        expect(srv.code(srv.out.last), 403);
      });
    });

    test('a retransmitted request gets the cached response', () {
      final srv = Srv(server());
      final tid = generateTransactionId();
      srv.send(StunMethod.binding, [], tid: tid);
      srv.send(StunMethod.binding, [], tid: tid);
      expect(srv.rawOut[1], srv.rawOut[0]);
    });

    test('a bad FINGERPRINT is dropped; junk does not throw', () {
      final srv = Srv(server());
      final b = encodeMessage().buf;
      b[b.length - 1] ^= 1;
      expect(srv.feed(b), isEmpty);
      expect(srv.feed(Uint8List.fromList([0x80, 1, 2, 3])), isEmpty);
      expect(srv.feed(Uint8List(3)), isEmpty);
      expect(srv.events, isEmpty);
    });

    test('unknown methods: 400', () {
      final srv = Srv(server());
      expect(srv.code(srv.send(0x0123, []).single), 400);
    });

    test('ORIGIN consistency', () {
      final srv = Srv(server(checkOriginConsistency: true));
      expect(
          srv
              .send(StunMethod.binding,
                  [const StunAttribute(StunAttr.origin, 'https://a')])
              .single
              .cls,
          StunClass.success);
      expect(
          srv.code(srv.send(StunMethod.binding,
              [const StunAttribute(StunAttr.origin, 'https://b')]).single),
          403);
    });

    test('redirect, Data indications, ICMP, ConnectionAttempt', () {
      final srv = Srv(server());
      final req =
          decodeMessage(encodeMessage(method: StunMethod.allocate).buf)!;
      final raws = <Uint8List>[];
      srv.s.on('message', (Uint8List b) => raws.add(b));
      srv.s.redirect(req, StunAddress('203.0.113.2', 3478));
      srv.s.sendData(peerA, [1, 2]);
      srv.s.sendIcmpError(peerA, const IcmpValue(type: 3, code: 3));
      srv.s.connectionAttempt(peerA, 7);
      srv.s.sendChannelData(0x4000, [9]);
      final ms = raws.map(decodeMessage).toList();
      expect(srv.code(ms[0]!), 300);
      expect(ms[0]!.getAttribute(StunAttr.alternateServer),
          StunAddress('203.0.113.2', 3478));
      expect(ms[1]!.cls, StunClass.indication);
      expect(ms[1]!.fingerprintOffset, isNull,
          reason: 'no CRC on the hot path');
      expect(ms[1]!.getAttribute(StunAttr.data), [1, 2]);
      expect(ms[2]!.getAttribute(StunAttr.icmp),
          const IcmpValue(type: 3, code: 3));
      expect(ms[2]!.has(StunAttr.data), isFalse);
      expect(ms[3]!.getAttribute(StunAttr.connectionId), 7);
      expect(raws[4], [0x40, 0, 0, 1, 9]);
    });

    test('close drops the allocation', () {
      final srv = allocated();
      final closed = <String>[];
      srv.s.on('close', () => closed.add('close'));
      srv.s.close();
      expect(srv.s.getAllocation(), isNull);
      expect(srv.s.context.state, 'closed');
      expect(closed, ['close']);
    });

    test('users can be added and removed', () {
      final srv = Srv(server(authMech: 'long-term', credentials: {}));
      srv.s.addUser('alice', 'secret');
      var c = ltc(srv);
      expect(
          srv
              .send(StunMethod.allocate, [udp, ...c.attrs], key: c.key)
              .single
              .cls,
          StunClass.success);
      srv.s.removeUser('alice');
      c = ltc(srv);
      expect(srv.code(srv.send(StunMethod.refresh, c.attrs, key: c.key).single),
          401);
    });
  });

  group('RFC 6062 (server side)', () {
    Srv tcp() {
      final srv = Srv(server(allowTcpRelay: true, transportType: 'tcp'));
      srv.send(StunMethod.allocate,
          [const StunAttribute(StunAttr.requestedTransport, 6)]);
      return srv;
    }

    test('Connect', () {
      expect(
          allocated().code(allocated().send(StunMethod.connect,
              [StunAttribute(StunAttr.xorPeerAddress, peerA)]).single),
          400,
          reason: 'not a TCP allocation');
      var srv = tcp();
      expect(
          srv.code(srv.send(StunMethod.channelBind, [
            const StunAttribute(StunAttr.channelNumber, 0x4000),
            StunAttribute(StunAttr.xorPeerAddress, peerA),
          ]).single),
          400);
      expect(srv.code(srv.send(StunMethod.connect, []).single), 400);
      expect(
          srv.code(srv.send(StunMethod.connect, [
            StunAttribute(StunAttr.xorPeerAddress, StunAddress('8.8.8.8', 0))
          ]).single),
          400);
      expect(
          srv.code(srv.send(StunMethod.connect, [
            StunAttribute(StunAttr.xorPeerAddress, StunAddress('10.1.1.1', 80))
          ]).single),
          403);
      expect(
          srv.code(srv.send(StunMethod.connect,
              [StunAttribute(StunAttr.xorPeerAddress, peerA)]).single),
          447,
          reason: 'no Socket layer');
      srv.s.on(
          'connect_peer',
          (StunAddress p, Function cb) =>
              p.port == 5000 ? cb(null, 42) : cb(const StunCodeException(446)));
      expect(
          srv
              .send(StunMethod.connect,
                  [StunAttribute(StunAttr.xorPeerAddress, peerA)])
              .single
              .getAttribute(StunAttr.connectionId),
          42);
      expect(
          srv.code(srv.send(StunMethod.connect,
              [StunAttribute(StunAttr.xorPeerAddress, peerB)]).single),
          446);
      srv = tcp();
      srv.s.on('beforeConnect', (ConnectInfo i, HookCallback cb) => cb(false));
      expect(
          srv.code(srv.send(StunMethod.connect,
              [StunAttribute(StunAttr.xorPeerAddress, peerA)]).single),
          403);
    });

    test('ConnectionBind', () {
      final u = Srv(server(allowTcpRelay: true));
      expect(
          u.code(u.send(StunMethod.connectionBind,
              [const StunAttribute(StunAttr.connectionId, 1)]).single),
          400,
          reason: 'over UDP');
      final srv = Srv(server(allowTcpRelay: true, transportType: 'tcp'));
      expect(srv.code(srv.send(StunMethod.connectionBind, []).single), 400);
      expect(
          srv.code(srv.send(StunMethod.connectionBind,
              [const StunAttribute(StunAttr.connectionId, 1)]).single),
          400,
          reason: 'no listener');
      var piped = false;
      srv.s.on(
          'connection_bind',
          (int id, ConnectionBindInfo i, Function cb) => id == 1
              ? cb(null, () => piped = true)
              : cb(const StunCodeException(441)));
      expect(
          srv
              .send(StunMethod.connectionBind,
                  [const StunAttribute(StunAttr.connectionId, 1)])
              .single
              .cls,
          StunClass.success);
      expect(piped, isTrue);
      expect(
          srv.code(srv.send(StunMethod.connectionBind,
              [const StunAttribute(StunAttr.connectionId, 2)]).single),
          441);
      final ctl = tcp();
      expect(
          ctl.code(ctl.send(StunMethod.connectionBind,
              [const StunAttribute(StunAttr.connectionId, 1)]).single),
          400,
          reason: 'a control connection');
    });

    test('a ConnectionBind may use the control connection\'s nonce', () {
      final key = [7, 7, 7];
      final control = Session(SessionOptions(
          isServer: true,
          nonceKey: key,
          source: clientAddr,
          authMech: 'long-term',
          realm: 'r',
          credentials: {'alice': 'pw'}));
      final data = Srv(SessionOptions(
          isServer: true,
          nonceKey: key,
          source: StunAddress('198.51.100.7', 40001),
          transportType: 'tcp',
          authMech: 'long-term',
          realm: 'r',
          credentials: {'alice': 'pw'},
          connectionNonceScope: (id) => id == 9 ? '198.51.100.7:40000' : null));
      data.s.on('connection_bind',
          (int id, ConnectionBindInfo i, Function cb) => cb(null));
      final controlNonce = makeNonce(key, '198.51.100.7:40000');
      expect(control, isNotNull);
      List<StunAttribute> creds(String nonce) => [
            const StunAttribute(StunAttr.username, 'alice'),
            const StunAttribute(StunAttr.realm, 'r'),
            StunAttribute(StunAttr.nonce, nonce),
          ];
      final lk = computeLongTermKey('alice', 'r', 'pw');
      expect(
          data
              .send(
                  StunMethod.connectionBind,
                  [
                    const StunAttribute(StunAttr.connectionId, 9),
                    ...creds(controlNonce)
                  ],
                  key: lk)
              .single
              .cls,
          StunClass.success);
      expect(
          data.code(data
              .send(
                  StunMethod.connectionBind,
                  [
                    const StunAttribute(StunAttr.connectionId, 8),
                    ...creds(controlNonce)
                  ],
                  key: lk)
              .single),
          438);
    });
  });

  group('client', () {
    /// A client and a server session wired back to back.
    (Session, Srv, List<String>) pair(
        {SessionOptions? srvOpts,
        String user = 'alice',
        String pw = 'secret',
        int? rto}) {
      final srv = Srv(srvOpts ??
          server(authMech: 'long-term', credentials: {'alice': 'secret'}));
      final client = Session(SessionOptions(
          authMech: 'long-term', username: user, password: pw, rto: rto));
      final log = <String>[];
      client.on('message', (Uint8List b) => srv.s.message(b));
      srv.s.on('message', (Uint8List b) => client.message(b));
      client.on(
          'success', (StunMessage m) => log.add('success ${m.methodName}'));
      client.on(
          'error_response',
          (StunMessage m, StunErrorValue? e) =>
              log.add('error ${m.methodName} ${e?.code}'));
      client.on('timeout', () => log.add('timeout'));
      client.on('integrity_violation', () => log.add('integrity_violation'));
      return (client, srv, log);
    }

    test('a full allocation: 401, retry, permission, channel, data', () {
      final (c, srv, log) = pair();
      final perEvent = <String>[];
      c.on('allocate:success', (StunMessage m) => perEvent.add('allocate'));
      c.allocate(lifetime: 1200);
      expect(log, ['success allocate']);
      expect(perEvent, ['allocate']);
      expect(c.context.realm, 'example.org');
      expect(c.context.passwordAlgorithm, PasswordAlgorithmId.md5);
      expect(srv.s.getAllocation()!.lifetime, 1200);
      c.createPermission([peerA, '1.1.1.1']);
      c.channelBind(0x4002, peerA);
      expect(log, [
        'success allocate',
        'success create_permission',
        'success channel_bind'
      ]);
      expect(c.getChannelByPeer('8.8.8.8', 5000), 0x4002);
      expect(c.getPeerByChannel(0x4002), peerA);
      // Data from the server through the channel and a Data indication.
      final got = <String>[];
      c.on('data',
          (StunAddress p, Uint8List d, int? ch) => got.add('${p.ip} $d $ch'));
      srv.s.sendChannelData(0x4002, [1]);
      srv.s.sendChannelData(0x4009, [2]);
      srv.s.sendData(peerB, [3]);
      expect(got, ['8.8.8.8 [1] 16386', '1.1.1.1 [3] null']);
      // And outbound.
      final relayed = <String>[];
      srv.s.on(
          'relay', (StunAddress p, Uint8List d) => relayed.add('${p.ip} $d'));
      c.send(peerA, [4]);
      expect(relayed, ['8.8.8.8 [4]']);
      c.refresh(0);
      expect(srv.s.getAllocation(), isNull);
    });

    test('a Binding goes without credentials', () {
      final (c, srv, log) = pair();
      c.binding();
      expect(log, ['success binding']);
      expect(srv.s.context.lastResponse, isNotNull);
    });

    test('wrong password: one retry, then the error', () {
      final (c, _, log) = pair(pw: 'nope');
      c.allocate();
      expect(log, ['error allocate 401']);
    });

    test('438: retried with the new nonce', () {
      fakeAsync((fa) {
        final (c, srv, log) = pair();
        c.allocate(lifetime: 3600);
        fa.elapse(const Duration(minutes: 11));
        c.refresh(600);
        expect(log, ['success allocate', 'success refresh']);
      });
    });

    test('responses must match the transaction and carry its integrity', () {
      final c = Session(const SessionOptions(
          authMech: 'long-term',
          username: 'u',
          password: 'p',
          realm: 'r',
          nonce: 'n'));
      final log = <String>[];
      c.on('success', (StunMessage m) => log.add('success'));
      c.on('integrity_violation', () => log.add('violation'));
      Uint8List? sent;
      c.on('message', (Uint8List b) => sent = b);
      c.refresh(600);
      final req = decodeMessage(sent!)!;
      // Another transaction: ignored.
      c.message(
          encodeMessage(method: StunMethod.refresh, cls: StunClass.success)
              .buf);
      expect(log, isEmpty);
      // A forged success without integrity: over TCP the transaction ends.
      c.message(encodeMessage(
              method: StunMethod.refresh,
              cls: StunClass.success,
              transactionId: req.transactionId)
          .buf);
      expect(log, ['violation']);
      // A late genuine answer is no longer taken.
      c.message(encodeMessage(
              method: StunMethod.refresh,
              cls: StunClass.success,
              transactionId: req.transactionId,
              key: computeLongTermKey('u', 'r', 'p'))
          .buf);
      expect(log, ['violation']);
    });

    test('over UDP a forged answer is discarded and the real one taken', () {
      fakeAsync((fa) {
        final c = Session(const SessionOptions(
            authMech: 'long-term',
            username: 'u',
            password: 'p',
            realm: 'r',
            nonce: 'n',
            rto: 500));
        final log = <String>[];
        c.on('success', (StunMessage m) => log.add('success'));
        c.on('integrity_violation', () => log.add('violation'));
        c.on('timeout', () => log.add('timeout'));
        final sent = <Uint8List>[];
        c.on('message', (Uint8List b) => sent.add(b));
        c.refresh(600);
        final tid = decodeMessage(sent.single)!.transactionId;
        c.message(encodeMessage(
                method: StunMethod.refresh,
                cls: StunClass.success,
                transactionId: tid)
            .buf);
        expect(log, isEmpty);
        c.message(encodeMessage(
                method: StunMethod.refresh,
                cls: StunClass.success,
                transactionId: tid,
                key: computeLongTermKey('u', 'r', 'p'))
            .buf);
        expect(log, ['success']);
        // And when only forged ones come: integrity_violation, not timeout.
        c.refresh(600);
        final tid2 = decodeMessage(sent.last)!.transactionId;
        c.message(encodeMessage(
                method: StunMethod.refresh,
                cls: StunClass.success,
                transactionId: tid2)
            .buf);
        fa.elapse(const Duration(seconds: 40));
        expect(log, ['success', 'violation']);
      });
    });

    test('RFC 8489 §6.2.1 retransmission schedule over UDP', () {
      fakeAsync((fa) {
        final c = Session(const SessionOptions(rto: 500));
        final times = <int>[];
        final start = clock.now();
        var timedOut = -1;
        c.on(
            'message',
            (Uint8List b) =>
                times.add(clock.now().difference(start).inMilliseconds));
        c.on('timeout',
            () => timedOut = clock.now().difference(start).inMilliseconds);
        c.binding();
        fa.elapse(const Duration(seconds: 60));
        expect(times, [0, 500, 1500, 3500, 7500, 15500, 31500]);
        expect(timedOut, 39500);
      }, initialTime: DateTime(2030));
    });

    test('over TCP: no retransmission, Ti = 39.5 s', () {
      fakeAsync((fa) {
        final c = Session();
        var sent = 0;
        var timeout = false;
        c.on('message', (Uint8List b) => sent++);
        c.on('timeout', () => timeout = true);
        c.binding();
        fa.elapse(const Duration(seconds: 39));
        expect(timeout, isFalse);
        fa.elapse(const Duration(seconds: 1));
        expect(timeout, isTrue);
        expect(sent, 1);
      });
    });

    test('401 retry rules: algorithm choice, bid-down, no repeat', () {
      Session client() => Session(const SessionOptions(
          authMech: 'long-term', username: 'u', password: 'p'));
      Uint8List challenge(Uint8List tid,
              {String nonce = '${serverNonceCookie}x:y',
              List<PasswordAlgorithm>? algos}) =>
          encodeMessage(
            method: StunMethod.allocate,
            cls: StunClass.error,
            transactionId: tid,
            attributes: [
              const StunAttribute(StunAttr.errorCode, 401),
              const StunAttribute(StunAttr.realm, 'r'),
              StunAttribute(StunAttr.nonce, nonce),
              if (algos != null)
                StunAttribute(StunAttr.passwordAlgorithms, algos),
            ],
          ).buf;

      // SHA-256 offered first is chosen, the list echoed, MI-SHA256 used.
      var c = client();
      final sent = <StunMessage>[];
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      c.allocate();
      final algos = [
        PasswordAlgorithm(PasswordAlgorithmId.sha256),
        PasswordAlgorithm(PasswordAlgorithmId.md5),
      ];
      c.message(challenge(sent.last.transactionId, algos: algos));
      final retry = sent.last;
      expect(retry.getAttribute(StunAttr.passwordAlgorithm),
          PasswordAlgorithm(PasswordAlgorithmId.sha256));
      expect(retry.getAttribute(StunAttr.passwordAlgorithms), algos);
      expect(retry.integritySha256Offset, isNotNull);
      expect(retry.integrityOffset, isNull);
      expect(
          validateIntegritySha256(retry.raw, retry.integritySha256Offset!,
              computeLongTermKeySha256('u', 'r', 'p')),
          isTrue);
      // A second 401 is the end (one retry).
      final errors = <int?>[];
      c.on('error_response',
          (StunMessage m, StunErrorValue? e) => errors.add(e?.code));
      c.message(challenge(retry.transactionId, algos: algos));
      expect(errors, [401]);

      // Bid-down: the cookie says a list was sent, there is none.
      c = client();
      sent.clear();
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      c.allocate();
      c.message(challenge(sent.last.transactionId));
      expect(sent, hasLength(1), reason: 'no retry');

      // Nothing supported: no retry.
      c = client();
      sent.clear();
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      c.allocate();
      c.message(
          challenge(sent.last.transactionId, algos: [PasswordAlgorithm(9)]));
      expect(sent, hasLength(1));

      // An RFC 5389 server (no cookie, no list): MD5, no algorithm attributes.
      c = client();
      sent.clear();
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      c.allocate();
      c.message(challenge(sent.last.transactionId, nonce: 'legacy'));
      expect(sent, hasLength(2));
      expect(sent.last.has(StunAttr.passwordAlgorithm), isFalse);
      expect(sent.last.integrityOffset, isNotNull);

      // Username anonymity: USERHASH instead of USERNAME.
      c = client();
      sent.clear();
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      c.allocate();
      c.message(challenge(sent.last.transactionId,
          nonce: 'obMatJos2wAAAx:y',
          algos: [PasswordAlgorithm(PasswordAlgorithmId.md5)]));
      expect(sent.last.has(StunAttr.username), isFalse);
      expect(
          sent.last.getAttribute(StunAttr.userhash), computeUserhash('u', 'r'));
    });

    test('300 Try Alternate, ICMP and ConnectionAttempt events', () {
      final c = Session();
      final events = <String>[];
      c.on(
          'redirect',
          (({StunAddress? server, String? domain}) r) =>
              events.add('redirect ${r.server}'));
      c.on(
          'icmp', (StunAddress p, IcmpValue i) => events.add('icmp ${i.type}'));
      c.on('connection_attempt',
          (StunAddress p, int id) => events.add('attempt $id'));
      final sent = <Uint8List>[];
      c.on('message', (Uint8List b) => sent.add(b));
      c.allocate();
      c.message(encodeMessage(
          method: StunMethod.allocate,
          cls: StunClass.error,
          transactionId: decodeMessage(sent.last)!.transactionId,
          attributes: [
            const StunAttribute(StunAttr.errorCode, 300),
            StunAttribute(
                StunAttr.alternateServer, StunAddress('203.0.113.3', 3478)),
          ]).buf);
      c.message(encodeMessage(
          method: StunMethod.data,
          cls: StunClass.indication,
          attributes: [
            StunAttribute(StunAttr.xorPeerAddress, peerA),
            const StunAttribute(StunAttr.icmp, IcmpValue(type: 3)),
          ]).buf);
      c.message(encodeMessage(
          method: StunMethod.connectionAttempt,
          cls: StunClass.indication,
          attributes: [
            StunAttribute(StunAttr.xorPeerAddress, peerA),
            const StunAttribute(StunAttr.connectionId, 5),
          ]).buf);
      expect(events, ['redirect 203.0.113.3:3478', 'icmp 3', 'attempt 5']);
    });

    test('auto-refresh re-arms allocations, permissions and channels', () {
      fakeAsync((fa) {
        final (c, srv, log) = pair();
        c.enableAutoRefresh();
        c.allocate(lifetime: 600);
        c.createPermission(peerA);
        c.schedulePermissionRefresh([peerA]);
        c.channelBind(0x4000, peerA);
        c.scheduleChannelRefresh(0x4000, peerA);
        log.clear();
        fa.elapse(const Duration(minutes: 9, seconds: 1));
        expect(
            log,
            containsAll([
              'success refresh',
              'success create_permission',
              'success channel_bind'
            ]));
        fa.elapse(const Duration(minutes: 30));
        expect(srv.s.getAllocation(), isNotNull);
        expect(srv.s.hasPermission('8.8.8.8'), isTrue);
        c.close();
        log.clear();
        fa.elapse(const Duration(minutes: 30));
        expect(log, isEmpty);
      });
    });
  });

  group('more edge cases', () {
    SessionOptions lt() =>
        server(authMech: 'long-term', credentials: {'alice': 'secret'});

    test('a nonce without our cookie is stale, even with a valid MAC', () {
      final srv = Srv(lt());
      final c = ltc(srv);
      final n = c.attrs[2].value as String;
      final swapped = 'XXXXXXXXXXXXX${n.substring(serverNonceCookie.length)}';
      expect(
          srv.code(srv
              .send(
                  StunMethod.allocate,
                  [
                    udp,
                    c.attrs[0],
                    c.attrs[1],
                    StunAttribute(StunAttr.nonce, swapped)
                  ],
                  key: c.key)
              .single),
          438);
    });

    test('the control connection nonce counts only for ConnectionBind', () {
      final key = [7, 7, 7];
      final data = Srv(SessionOptions(
          isServer: true,
          nonceKey: key,
          source: StunAddress('198.51.100.7', 40001),
          transportType: 'tcp',
          authMech: 'long-term',
          realm: 'r',
          credentials: {'alice': 'pw'},
          connectionNonceScope: (id) => '198.51.100.7:40000'));
      final r = data
          .send(
              StunMethod.allocate,
              [
                udp,
                const StunAttribute(StunAttr.connectionId, 9),
                const StunAttribute(StunAttr.username, 'alice'),
                const StunAttribute(StunAttr.realm, 'r'),
                StunAttribute(
                    StunAttr.nonce, makeNonce(key, '198.51.100.7:40000')),
              ],
              key: computeLongTermKey('alice', 'r', 'pw'))
          .single;
      expect(data.code(r), 438);
    });

    test('missing REALM or NONCE with integrity: 400', () {
      final srv = Srv(lt());
      final c = ltc(srv);
      expect(
          srv.code(srv
              .send(StunMethod.allocate, [udp, c.attrs[0], c.attrs[1]],
                  key: c.key)
              .single),
          400);
      expect(
          srv.code(srv
              .send(StunMethod.allocate, [udp, c.attrs[0], c.attrs[2]],
                  key: c.key)
              .single),
          400);
    });

    test('a SHA-256-only list is not what was offered', () {
      final srv = Srv(lt());
      final c = ltc(srv);
      expect(
          srv.code(srv
              .send(
                  StunMethod.allocate,
                  [
                    udp,
                    ...c.attrs,
                    StunAttribute(StunAttr.passwordAlgorithms,
                        [PasswordAlgorithm(PasswordAlgorithmId.sha256)]),
                    StunAttribute(StunAttr.passwordAlgorithm,
                        PasswordAlgorithm(PasswordAlgorithmId.md5)),
                  ],
                  key: c.key)
              .single),
          400);
    });

    test('a short Refresh lifetime is raised to the default', () {
      final srv = allocated();
      expect(
          srv
              .send(StunMethod.refresh,
                  [const StunAttribute(StunAttr.lifetime, 10)])
              .single
              .getAttribute(StunAttr.lifetime),
          600);
    });

    test('a retransmitted Refresh(0) gets the cached success, not 437', () {
      final srv = allocated();
      final tid = generateTransactionId();
      srv.send(StunMethod.refresh, [const StunAttribute(StunAttr.lifetime, 0)],
          tid: tid);
      srv.send(StunMethod.refresh, [const StunAttribute(StunAttr.lifetime, 0)],
          tid: tid);
      expect(srv.out.map((m) => m.cls),
          [StunClass.success, StunClass.success, StunClass.success]);
    });

    test(
        'indications with unknown comprehension-required attributes are dropped',
        () {
      final srv = allocated();
      srv.send(StunMethod.createPermission,
          [StunAttribute(StunAttr.xorPeerAddress, peerA)]);
      var relayed = 0;
      srv.s.on('relay', (StunAddress p, Uint8List d) => relayed++);
      srv.send(
          StunMethod.send,
          [
            StunAttribute(StunAttr.xorPeerAddress, peerA),
            StunAttribute(StunAttr.data, Uint8List(1)),
            StunAttribute(0x7001, null, Uint8List(4)),
          ],
          cls: StunClass.indication);
      expect(relayed, 0);
    });

    test(
        'concurrent Allocates with async hooks: one wins, the other 437; '
        'closing meanwhile 437', () {
      fakeAsync((fa) {
        var srv = Srv(server());
        srv.s.on(
            'beforeAllocate',
            (AllocateInfo i, HookCallback cb) =>
                Timer(const Duration(seconds: 1), () => cb(true)));
        srv.send(StunMethod.allocate, [udp]);
        srv.send(StunMethod.allocate, [udp]);
        fa.elapse(const Duration(seconds: 1));
        expect(srv.out.map(srv.code), [null, 437]);
        srv = Srv(server());
        srv.s.on(
            'beforeAllocate',
            (AllocateInfo i, HookCallback cb) =>
                Timer(const Duration(seconds: 1), () => cb(true)));
        srv.send(StunMethod.allocate, [udp]);
        srv.s.close();
        fa.elapse(const Duration(seconds: 1));
        expect(srv.out.map(srv.code), [437]);
      });
    });

    test('no Send indications on a TCP allocation', () {
      final srv = Srv(server(allowTcpRelay: true, transportType: 'tcp'));
      srv.send(StunMethod.allocate,
          [const StunAttribute(StunAttr.requestedTransport, 6)]);
      srv.send(StunMethod.createPermission,
          [StunAttribute(StunAttr.xorPeerAddress, peerA)]);
      var relayed = 0;
      srv.s.on('relay', (StunAddress p, Uint8List d) => relayed++);
      srv.send(
          StunMethod.send,
          [
            StunAttribute(StunAttr.xorPeerAddress, peerA),
            StunAttribute(StunAttr.data, Uint8List(1)),
          ],
          cls: StunClass.indication);
      expect(relayed, 0);
    });

    test('a Connect answered after the allocation is gone is not sent', () {
      final srv = Srv(server(allowTcpRelay: true, transportType: 'tcp'));
      srv.send(StunMethod.allocate,
          [const StunAttribute(StunAttr.requestedTransport, 6)]);
      Function? later;
      srv.s.on('connect_peer', (StunAddress p, Function cb) => later = cb);
      expect(
          srv.send(StunMethod.connect,
              [StunAttribute(StunAttr.xorPeerAddress, peerA)]),
          isEmpty);
      srv.send(StunMethod.refresh, [const StunAttribute(StunAttr.lifetime, 0)]);
      final n = srv.out.length;
      later!(null, 1);
      expect(srv.out, hasLength(n));
    });

    test('a control connection can not become a data connection', () {
      final srv = Srv(server(allowTcpRelay: true, transportType: 'tcp'));
      srv.send(StunMethod.allocate,
          [const StunAttribute(StunAttr.requestedTransport, 6)]);
      srv.s.on('connection_bind',
          (int id, ConnectionBindInfo i, Function cb) => cb(null));
      expect(
          srv.code(srv.send(StunMethod.connectionBind,
              [const StunAttribute(StunAttr.connectionId, 1)]).single),
          400);
    });

    test('client: a 400 without integrity is discarded (bid-down)', () {
      final c = Session(const SessionOptions(
          authMech: 'long-term',
          username: 'u',
          password: 'p',
          realm: 'r',
          nonce: 'n'));
      final log = <String>[];
      c.on('integrity_violation', () => log.add('violation'));
      c.on('error_response',
          (StunMessage m, StunErrorValue? e) => log.add('error'));
      final sent = <Uint8List>[];
      c.on('message', (Uint8List b) => sent.add(b));
      c.refresh(600);
      c.message(encodeMessage(
          method: StunMethod.refresh,
          cls: StunClass.error,
          transactionId: decodeMessage(sent.last)!.transactionId,
          attributes: const [StunAttribute(StunAttr.errorCode, 400)]).buf);
      expect(log, isEmpty);
    });

    Uint8List challenge(Uint8List tid, String realm) => encodeMessage(
          method: StunMethod.allocate,
          cls: StunClass.error,
          transactionId: tid,
          attributes: [
            const StunAttribute(StunAttr.errorCode, 401),
            StunAttribute(StunAttr.realm, realm),
            const StunAttribute(StunAttr.nonce, 'legacy'),
          ],
        ).buf;

    test('client: only one 401 retry, even with a new realm', () {
      final c = Session(const SessionOptions(
          authMech: 'long-term', username: 'u', password: 'p'));
      final sent = <StunMessage>[];
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      final errors = <int?>[];
      c.on('error_response',
          (StunMessage m, StunErrorValue? e) => errors.add(e?.code));
      c.allocate();
      c.message(challenge(sent.last.transactionId, 'r1'));
      c.message(challenge(sent.last.transactionId, 'r2'));
      expect(sent, hasLength(2));
      expect(errors, [401]);
    });

    test('client: a 401 after the password changed is retried', () {
      final c = Session(const SessionOptions(
          authMech: 'long-term',
          username: 'u',
          password: 'p',
          realm: 'r',
          nonce: 'legacy'));
      final sent = <StunMessage>[];
      c.on('message', (Uint8List b) => sent.add(decodeMessage(b)!));
      c.allocate();
      c.setContext({'password': 'p2'});
      c.message(challenge(sent.last.transactionId, 'r'));
      expect(sent, hasLength(2));
      final noChange = Session(const SessionOptions(
          authMech: 'long-term',
          username: 'u',
          password: 'p',
          realm: 'r',
          nonce: 'legacy'));
      final sent2 = <StunMessage>[];
      noChange.on('message', (Uint8List b) => sent2.add(decodeMessage(b)!));
      noChange.allocate();
      noChange.message(challenge(sent2.last.transactionId, 'r'));
      expect(sent2, hasLength(1), reason: 'same credentials: no retry');
    });

    test(
        'client: Binding without credentials, and MI-SHA256 once the server '
        'sent PASSWORD-ALGORITHMS', () {
      final srv = Srv(lt());
      final c = Session(const SessionOptions(
          authMech: 'long-term', username: 'alice', password: 'secret'));
      final sent = <StunMessage>[];
      c.on('message', (Uint8List b) {
        sent.add(decodeMessage(b)!);
        srv.s.message(b);
      });
      srv.s.on('message', (Uint8List b) => c.message(b));
      c.allocate();
      final retry = sent[1];
      expect(retry.integritySha256Offset, isNotNull);
      expect(retry.integrityOffset, isNull);
      expect(retry.getAttribute(StunAttr.passwordAlgorithm),
          PasswordAlgorithm(PasswordAlgorithmId.md5));
      c.binding();
      expect(sent.last.method, StunMethod.binding);
      expect(sent.last.has(StunAttr.username), isFalse);
      expect(
          sent.last.integrityOffset ?? sent.last.integritySha256Offset, isNull);
    });
  });
}
