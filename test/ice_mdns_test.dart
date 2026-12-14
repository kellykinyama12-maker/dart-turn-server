// Tests for lib/src/ice/mdns.dart (port of src/ice_mdns.js) and its UDP
// backend lib/src/ice/mdns_backend.dart.

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:fake_async/fake_async.dart';
import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';
import 'package:turn_server/src/ice/mdns_backend.dart';

const uuidA = '1f2e3d4c-5b6a-4789-8abc-def012345678';
const nameA = '$uuidA.local';
const nameB = '0a1b2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d.local';

class FakeReg implements MdnsRegistration {
  int stops = 0;
  bool throwOnStop = false;

  @override
  void stop() {
    stops++;
    if (throwOnStop) throw StateError('stop failed');
  }
}

class FakeBackend implements MdnsBackend {
  final resolves = <({
    String name,
    Duration timeout,
    bool unicast,
    Completer<List<String>> c
  })>[];
  final claims =
      <({String label, List<String> addresses, bool skipProbe, FakeReg reg})>[];
  int destroys = 0;
  Object? claimError;
  Object? resolveThrows;
  bool destroyThrows = false;
  void Function()? onDestroy;

  @override
  Future<List<String>> resolveHostname(String hostname,
      {required Duration timeout, bool unicast = false}) {
    if (resolveThrows != null) throw resolveThrows!;
    final c = Completer<List<String>>();
    resolves.add((name: hostname, timeout: timeout, unicast: unicast, c: c));
    return c.future;
  }

  @override
  MdnsRegistration claimHost(String label,
      {required List<String> addresses, bool skipProbe = false}) {
    if (claimError != null) throw claimError!;
    final reg = FakeReg();
    claims.add(
        (label: label, addresses: addresses, skipProbe: skipProbe, reg: reg));
    return reg;
  }

  @override
  Future<void> destroy() async {
    destroys++;
    onDestroy?.call();
    if (destroyThrows) throw StateError('destroy failed');
  }
}

class ConstRandom implements Random {
  final int v;
  ConstRandom(this.v);
  @override
  int nextInt(int max) => v;
  @override
  double nextDouble() => 0;
  @override
  bool nextBool() => false;
}

TypeMatcher<MdnsException> mdnsError(String? code) =>
    isA<MdnsException>().having((e) => e.code, 'code', code);

final uuidLocalRe = RegExp(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
    r'\.local$');

Future<void> settle() => Future<void>.delayed(Duration.zero);

void main() {
  // Every handle a test takes; released afterwards so one failure does not
  // leak the shared state into the next test.
  final handles = <MdnsHandle>[];
  Future<MdnsHandle> acq(
      {MdnsBackend? instance,
      MdnsBackendFactory? factory,
      Duration? timeout,
      bool unicast = false}) async {
    final h = await acquireMdns(
        instance: instance,
        factory: factory,
        timeout: timeout,
        unicast: unicast);
    handles.add(h);
    return h;
  }

  tearDown(() async {
    for (final h in handles) {
      await h.release();
    }
    handles.clear();
    expect(mdnsActiveHandles, 0);
  });

  group('randomMdnsUuid', () {
    test('forces version 4 and the RFC 9562 variant', () {
      expect(randomMdnsUuid(ConstRandom(0)),
          '00000000-0000-4000-8000-000000000000');
      expect(randomMdnsUuid(ConstRandom(255)),
          'ffffffff-ffff-4fff-bfff-ffffffffffff');
      expect(randomMdnsUuid(ConstRandom(0x5a)),
          '5a5a5a5a-5a5a-4a5a-9a5a-5a5a5a5a5a5a');
    });

    test('secure names are strict, resolvable and distinct', () {
      final seen = <String>{};
      for (var i = 0; i < 200; i++) {
        final n = '${randomMdnsUuid()}.local';
        expect(n, matches(uuidLocalRe));
        expect(isResolvableMdnsCandidate(n), isTrue);
        seen.add(n);
      }
      expect(seen, hasLength(200));
    });
  });

  group('acquire / release', () {
    test('injected instance is used and never destroyed', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      expect(mdnsActiveHandles, 1);
      h.resolve(nameA).ignore();
      expect(f.resolves, hasLength(1));
      await h.release();
      expect(f.destroys, 0);
      expect(mdnsActiveHandles, 0);
    });

    test('one created backend is shared; destroyed by the last release',
        () async {
      var made = 0;
      final f = FakeBackend();
      Future<MdnsBackend> factory() async {
        made++;
        return f;
      }

      final h1 = await acq(factory: factory);
      final h2 = await acq(factory: factory);
      expect(made, 1);
      expect(mdnsActiveHandles, 2);
      await h1.release();
      expect(f.destroys, 0);
      await h2.release();
      expect(f.destroys, 1);
    });

    test('release is idempotent: a second release drops no other ref',
        () async {
      final f = FakeBackend();
      final h1 = await acq(factory: () async => f);
      final h2 = await acq(factory: () async => f);
      await h1.release();
      await h1.release();
      expect(mdnsActiveHandles, 1);
      expect(f.destroys, 0);
      expect(h1.released, isTrue);
      expect(h2.released, isFalse);
      h2.resolve(nameA).ignore();
      expect(f.resolves, hasLength(1));
    });

    test('a fresh backend after the last release', () async {
      final made = <FakeBackend>[];
      Future<MdnsBackend> factory() async => (made..add(FakeBackend())).last;
      await (await acq(factory: factory)).release();
      final h = await acq(factory: factory);
      expect(made, hasLength(2));
      h.resolve(nameA).ignore();
      expect(made[0].resolves, isEmpty);
      expect(made[1].resolves, hasLength(1));
    });

    test('concurrent acquires share one creation', () async {
      var made = 0;
      final gate = Completer<void>();
      final f = FakeBackend();
      Future<MdnsBackend> factory() async {
        made++;
        await gate.future;
        return f;
      }

      final a = acq(factory: factory);
      final b = acq(factory: factory);
      await settle();
      gate.complete();
      await a;
      await b;
      expect(made, 1);
      expect(mdnsActiveHandles, 2);
    });

    test('a failed creation fails every waiter and is retried next time',
        () async {
      var calls = 0;
      Future<MdnsBackend> failing() async {
        calls++;
        throw StateError('bind failed');
      }

      final a = acq(factory: failing);
      final b = acq(factory: failing);
      await expectLater(a, throwsStateError);
      await expectLater(b, throwsStateError);
      expect(calls, 1);
      expect(mdnsActiveHandles, 0);
      await expectLater(acq(factory: failing), throwsStateError);
      expect(calls, 2);
      final f = FakeBackend();
      await acq(factory: () async => f);
      expect(mdnsActiveHandles, 1);
    });

    test('a factory throwing synchronously is retried too', () async {
      MdnsBackend thrower() => throw StateError('sync');
      await expectLater(
          acq(factory: () => Future.value(thrower())), throwsStateError);
      await expectLater(acquireMdns(factory: () => throw StateError('sync')),
          throwsStateError);
      final f = FakeBackend();
      await acq(factory: () async => f);
      expect(mdnsActiveHandles, 1);
    });

    test('an injected acquire during creation wins; the created is destroyed',
        () async {
      final gate = Completer<void>();
      final created = FakeBackend();
      final injected = FakeBackend();
      final a = acq(factory: () async {
        await gate.future;
        return created;
      });
      await settle();
      final hi = await acq(instance: injected);
      gate.complete();
      final ha = await a;
      await settle();
      expect(created.destroys, 1);
      ha.resolve(nameA).ignore();
      expect(injected.resolves, hasLength(1));
      await hi.release();
      await ha.release();
      expect(injected.destroys, 0);
    });

    test('a backend forgotten before the acquirer resumes is created anew',
        () async {
      final gate = Completer<MdnsBackend>();
      final created = FakeBackend();
      final second = FakeBackend();
      var made = 0;
      final a = acq(factory: () {
        made++;
        return made == 1 ? gate.future : Future.value(second);
      });
      await settle();
      final hi = await acquireMdns(instance: FakeBackend());
      // The creation saw the injected instance and discards its own; the
      // acquirer has not resumed yet.
      created.onDestroy = () => hi.release();
      gate.complete(created);
      final ha = await a;
      expect(made, 2);
      expect(created.destroys, 1);
      ha.resolve(nameA).ignore();
      expect(second.resolves, hasLength(1));
    });

    test('a non-injected acquire joins a live injected instance', () async {
      final injected = FakeBackend();
      var made = 0;
      await acq(instance: injected);
      final h = await acq(factory: () async {
        made++;
        return FakeBackend();
      });
      expect(made, 0);
      h.resolve(nameA).ignore();
      expect(injected.resolves, hasLength(1));
    });

    test('an injected instance does not disturb a live created one', () async {
      final created = FakeBackend();
      final injected = FakeBackend();
      final h1 = await acq(factory: () async => created);
      final h2 = await acq(instance: injected);
      h2.resolve(nameA).ignore();
      // As in the JS: the live backend serves the injected-instance handle.
      expect(created.resolves, hasLength(1));
      expect(injected.resolves, isEmpty);
      await h2.release();
      expect(created.destroys, 0);
      await h1.release();
      expect(created.destroys, 1);
      expect(injected.destroys, 0);
    });

    test('a failing destroy is swallowed', () async {
      final f = FakeBackend()..destroyThrows = true;
      final h = await acq(factory: () async => f);
      await h.release();
      expect(f.destroys, 1);
      expect(mdnsActiveHandles, 0);
    });
  });

  group('resolve', () {
    test('timeout defaults to 3 s, zero means default; unicast passes',
        () async {
      final f = FakeBackend();
      final h1 = await acq(instance: f);
      final h2 = await acq(instance: f, timeout: Duration.zero);
      final h3 = await acq(
          instance: f,
          timeout: const Duration(milliseconds: 250),
          unicast: true);
      h1.resolve(nameA).ignore();
      h2.resolve(nameB).ignore();
      h3.resolve(nameA.toUpperCase()).ignore();
      expect(f.resolves.map((r) => r.timeout), [
        const Duration(seconds: 3),
        const Duration(seconds: 3),
        const Duration(milliseconds: 250)
      ]);
      expect(f.resolves.map((r) => r.unicast), [false, false, true]);
      expect(h1.timeout, defaultMdnsTimeout);
    });

    test('rejects anything but a strict UUID .local name', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      for (final bad in [
        'printer.local',
        '$uuidA.example.local',
        'x.$nameA',
        uuidA,
        '$uuidA.com',
        '1f2e3d4c-5b6a-1789-8abc-def012345678.local',
      ]) {
        await expectLater(h.resolve(bad), throwsA(mdnsError('EMDNSFORMAT')),
            reason: bad);
      }
      expect(f.resolves, isEmpty);
    });

    test('a single address resolves', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final r = h.resolve(nameA);
      expect(f.resolves.single.name, nameA);
      f.resolves.single.c.complete(['192.168.1.20']);
      expect(await r, '192.168.1.20');
    });

    test('more than one address is ambiguous', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final r = h.resolve(nameA);
      f.resolves.single.c.complete(['192.168.1.20', 'fe80::1']);
      await expectLater(r, throwsA(mdnsError('EMDNSAMBIGUOUS')));
    });

    test('no address is an error without a code', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final r = h.resolve(nameA);
      f.resolves.single.c.complete([]);
      await expectLater(
          r,
          throwsA(mdnsError(null)
              .having((e) => e.message, 'message', contains('no addresses'))));
    });

    test('backend errors pass through, thrown or failed', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final err = MdnsException('timed out', 'ETIMEDOUT');
      final r = h.resolve(nameA);
      f.resolves.single.c.completeError(err);
      await expectLater(r, throwsA(same(err)));

      f.resolveThrows = err;
      await expectLater(h.resolve(nameA), throwsA(same(err)));
      // The thrown call left no pending entry behind.
      f.resolveThrows = null;
      h.resolve(nameA).ignore();
      expect(f.resolves, hasLength(2));
    });

    test('concurrent resolves of one name share one query, across handles',
        () async {
      final f = FakeBackend();
      final h1 = await acq(instance: f);
      final h2 = await acq(instance: f);
      final a = h1.resolve(nameA);
      final b = h2.resolve(nameA);
      final c = h1.resolve(nameB);
      expect(f.resolves.map((r) => r.name), [nameA, nameB]);
      f.resolves[0].c.complete(['10.0.0.1']);
      expect(await a, '10.0.0.1');
      expect(await b, '10.0.0.1');
      final d = h1.resolve(nameA);
      expect(f.resolves, hasLength(3));
      f.resolves[1].c.complete(['10.0.0.2']);
      f.resolves[2].c.complete(['10.0.0.3']);
      expect(await c, '10.0.0.2');
      expect(await d, '10.0.0.3');
    });

    test('shared waiters all get the error', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final a = h.resolve(nameA);
      final b = h.resolve(nameA);
      f.resolves.single.c.complete(['10.0.0.1', '10.0.0.2']);
      await expectLater(a, throwsA(mdnsError('EMDNSAMBIGUOUS')));
      await expectLater(b, throwsA(mdnsError('EMDNSAMBIGUOUS')));
    });

    test('a released handle refuses to resolve and register', () async {
      final f = FakeBackend();
      final keep = await acq(instance: f);
      final h = await acq(instance: f);
      await h.release();
      await expectLater(h.resolve(nameA), throwsA(mdnsError('EMDNSRELEASED')));
      await expectLater(
          h.register('10.0.0.1'), throwsA(mdnsError('EMDNSRELEASED')));
      expect(f.resolves, isEmpty);
      expect(f.claims, isEmpty);
      expect(keep.released, isFalse);
    });

    test('a non-last release leaves pending resolves alone', () async {
      final f = FakeBackend();
      final h1 = await acq(instance: f);
      final h2 = await acq(instance: f);
      final r = h1.resolve(nameA);
      await h1.release();
      f.resolves.single.c.complete(['10.0.0.1']);
      expect(await r, '10.0.0.1');
      expect(h2.released, isFalse);
    });

    test('the last release fails pending resolves; a late result is dropped',
        () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final a = h.resolve(nameA);
      final b = h.resolve(nameB);
      final ea = expectLater(a, throwsA(mdnsError('EMDNSRELEASED')));
      final eb = expectLater(b, throwsA(mdnsError('EMDNSRELEASED')));
      await h.release();
      await ea;
      await eb;
      f.resolves[0].c.complete(['10.0.0.1']);
      await settle();
    });

    test('a stale result never reaches the next generation', () async {
      final f1 = FakeBackend();
      final h1 = await acq(factory: () async => f1);
      final old = h1.resolve(nameA);
      final oldErr = expectLater(old, throwsA(mdnsError('EMDNSRELEASED')));
      await h1.release();
      await oldErr;

      final f2 = FakeBackend();
      final h2 = await acq(factory: () async => f2);
      var done = false;
      final fresh = h2.resolve(nameA)..whenComplete(() => done = true);
      f1.resolves.single.c.complete(['10.0.0.1']);
      await settle();
      expect(done, isFalse);
      f2.resolves.single.c.complete(['10.0.0.2']);
      expect(await fresh, '10.0.0.2');
    });
  });

  group('register', () {
    test('claims a UUID name for the address, skipping the probe', () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      final name = await h.register('192.168.1.20');
      expect(name, matches(uuidLocalRe));
      final c = f.claims.single;
      expect('${c.label}.local', name);
      expect(c.addresses, ['192.168.1.20']);
      expect(c.skipProbe, isTrue);
    });

    test('one name per address, refcounted; goodbye at zero', () async {
      final f = FakeBackend();
      final h1 = await acq(instance: f);
      final h2 = await acq(instance: f);
      final a = h1.register('10.0.0.1');
      final b = h2.register('10.0.0.1');
      expect(await a, await b);
      final other = await h1.register('10.0.0.2');
      expect(other, isNot(await a));
      expect(f.claims, hasLength(2));
      final reg = f.claims[0].reg;
      h1.unregister('10.0.0.1');
      expect(reg.stops, 0);
      h2.unregister('10.0.0.1');
      expect(reg.stops, 1);
      h2.unregister('10.0.0.1');
      expect(reg.stops, 1);
      final again = await h1.register('10.0.0.1');
      expect(again, isNot(await a));
      expect(f.claims, hasLength(3));
    });

    test('a handle gives back only its own registrations, not after release',
        () async {
      final f = FakeBackend();
      final h1 = await acq(instance: f);
      final h2 = await acq(instance: f);
      await h1.register('10.0.0.1');
      final reg = f.claims.single.reg;
      // h2 never registered it: no effect (the JS dropped h1's name).
      h2.unregister('10.0.0.1');
      h2.unregister('10.0.0.1');
      expect(reg.stops, 0);
      await h2.register('10.0.0.1');
      await h2.release();
      // Released: its reference stays until the last release.
      h2.unregister('10.0.0.1');
      h1.unregister('10.0.0.1');
      expect(reg.stops, 0);
    });

    test('a failed claim leaves no entry behind', () async {
      final f = FakeBackend()..claimError = ArgumentError('bad ip');
      final h = await acq(instance: f);
      await expectLater(h.register('nope'), throwsArgumentError);
      f.claimError = null;
      await h.register('nope');
      expect(f.claims, hasLength(1));
    });

    test('unregister of an unknown address, or a throwing stop, is harmless',
        () async {
      final f = FakeBackend();
      final h = await acq(instance: f);
      h.unregister('10.9.9.9');
      await h.register('10.0.0.1');
      f.claims.single.reg.throwOnStop = true;
      h.unregister('10.0.0.1');
      expect(f.claims.single.reg.stops, 1);
    });

    test('only the last release stops every registration', () async {
      final f = FakeBackend();
      final h1 = await acq(instance: f);
      final h2 = await acq(instance: f);
      await h1.register('10.0.0.1');
      await h2.register('10.0.0.2');
      await h2.register('10.0.0.2');
      f.claims[0].reg.throwOnStop = true;
      await h1.release();
      expect(f.claims.map((c) => c.reg.stops), [0, 0]);
      await h2.release();
      expect(f.claims.map((c) => c.reg.stops), [1, 1]);
      expect(f.destroys, 0);
      // Registrations were forgotten too: a new generation claims anew.
      final h3 = await acq(instance: f);
      await h3.register('10.0.0.2');
      expect(f.claims, hasLength(3));
    });
  });

  group('DNS codec', () {
    const local = [5, 0x6c, 0x6f, 0x63, 0x61, 0x6c];

    test('encodes a QU query', () {
      final bytes = encodeDnsMessage(const DnsMessage(questions: [
        DnsQuestion('a.local', dnsTypeA, unicastResponse: true),
      ]));
      expect(bytes, [
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, //
        1, 0x61, ...local, 0, 0, 1, 0x80, 1,
      ]);
    });

    test('encodes a cache-flush A answer', () {
      final bytes = encodeDnsMessage(DnsMessage(
          id: 0xbeef,
          flags: dnsFlagResponse | dnsFlagAuthoritative,
          answers: [
            DnsRecord.address('a.local.', InternetAddress('192.168.1.20'))
          ]));
      expect(bytes, [
        0xbe, 0xef, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, //
        1, 0x61, ...local, 0, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4,
        192, 168, 1, 20,
      ]);
    });

    test('encodes every section, a 32-bit TTL and AAAA data', () {
      final v6 = InternetAddress('fe80::1');
      final bytes = encodeDnsMessage(DnsMessage(answers: [
        DnsRecord('x', dnsTypeAaaa, v6.rawAddress, ttl: 0x12345678)
      ], authorities: [
        DnsRecord('y', 16, Uint8List(0), ttl: 0)
      ], additionals: [
        DnsRecord.address('z', v6, ttl: 1, cacheFlush: false)
      ]));
      expect(bytes, [
        0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, //
        1, 0x78, 0, 0, 28, 0, 1, 0x12, 0x34, 0x56, 0x78, 0, 16,
        ...v6.rawAddress,
        1, 0x79, 0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 0x7a, 0, 0, 28, 0, 1, 0, 0, 0, 1, 0, 16, ...v6.rawAddress,
      ]);
    });

    test('decodes compressed names, QU and cache-flush bits', () {
      final m = decodeDnsMessage([
        0x12, 0x34, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 1, //
        1, 0x61, ...local, 0, 0, 1, 0x80, 1, // 12: a.local
        0xc0, 12, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 1,
        1, 0x62, 0xc0, 14, 0, 28, 0, 1, 0, 1, 0, 10, 0, 16, //
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
      ]);
      expect(m.id, 0x1234);
      expect(m.isResponse, isTrue);
      expect(m.opcode, 0);
      expect(m.rcode, 0);
      final q = m.questions.single;
      expect((q.name, q.type, q.dnsClass, q.unicastResponse),
          ('a.local', dnsTypeA, dnsClassIn, true));
      final a = m.answers.single;
      expect((a.name, a.type, a.dnsClass, a.cacheFlush, a.ttl, a.address),
          ('a.local', dnsTypeA, dnsClassIn, true, 120, '10.0.0.1'));
      final b = m.additionals.single;
      expect((b.name, b.cacheFlush, b.ttl, b.address),
          ('b.local', false, 65546, '::1'));
      expect(m.authorities, isEmpty);
    });

    test('flag accessors', () {
      final m = decodeDnsMessage([0, 0, 0x28, 0x03, 0, 0, 0, 0, 0, 0, 0, 0]);
      expect(m.isResponse, isFalse);
      expect(m.opcode, 5);
      expect(m.rcode, 3);
      expect(
          decodeDnsMessage([0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0]).opcode, 0);
    });

    test('round trips', () {
      final m = decodeDnsMessage(encodeDnsMessage(DnsMessage(
          id: 7,
          flags: dnsFlagResponse,
          questions: const [
            DnsQuestion(nameA, dnsTypeAaaa)
          ],
          answers: [
            DnsRecord.address(nameA, InternetAddress('fe80::1'), ttl: 0)
          ])));
      expect(m.questions.single.name, nameA);
      expect(m.questions.single.unicastResponse, isFalse);
      expect(m.answers.single.address, 'fe80::1');
      expect(m.answers.single.ttl, 0);
      expect(m.answers.single.cacheFlush, isTrue);
    });

    test('address is null for other types or bad lengths', () {
      expect(DnsRecord('a', dnsTypeA, Uint8List(16)).address, isNull);
      expect(DnsRecord('a', dnsTypeAaaa, Uint8List(4)).address, isNull);
      expect(DnsRecord('a', 16, Uint8List(4)).address, isNull);
      expect(DnsRecord('a', dnsTypeA, Uint8List(4)).address, '0.0.0.0');
    });

    test('rejects malformed messages', () {
      const header1q = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
      final label63 = [63, ...List.filled(63, 0x61)];
      for (final (why, bytes) in [
        ('short header', [0, 0, 0]),
        ('truncated label', [...header1q, 5, 0x61]),
        ('missing terminator', [...header1q, 1, 0x61]),
        ('truncated pointer', [...header1q, 0xc0]),
        ('self pointer', [...header1q, 0xc0, 12, 0, 1, 0, 1]),
        ('forward pointer', [...header1q, 0xc0, 14, 0, 1, 0, 1, 0]),
        ('pointer loop', [...header1q, 1, 0x61, 0xc0, 12, 0, 1, 0, 1]),
        ('label type 0x40', [...header1q, 0x40, 0, 0, 1, 0, 1]),
        ('label type 0x80', [...header1q, 0x80, 0, 0, 1, 0, 1]),
        (
          'name over 255',
          [
            ...header1q, ...label63, ...label63, ...label63, ...label63, 0, //
            0, 1, 0, 1
          ]
        ),
        (
          'name of 256',
          [
            ...header1q, ...label63, ...label63, ...label63, 62, //
            ...List.filled(62, 0x61), 0, 0, 1, 0, 1
          ]
        ),
        ('truncated question', [...header1q, 0, 0, 1, 0]),
        (
          'rdata overrun',
          [
            0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, //
            0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3
          ]
        ),
      ]) {
        expect(() => decodeDnsMessage(bytes), throwsFormatException,
            reason: why);
      }
    });

    test('the longest legal name decodes', () {
      // 3 x 63 + 61 label bytes, 4 length bytes, the root: 255.
      final name = [
        for (final n in [63, 63, 63, 61]) ...[n, ...List.filled(n, 0x61)],
        0
      ];
      expect(name, hasLength(255));
      final m = decodeDnsMessage(
          [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...name, 0, 1, 0, 1]);
      expect(m.questions.single.name, hasLength(253));
      expect(encodeDnsMessage(m), hasLength(12 + 255 + 4));
    });

    test('rejects unencodable names', () {
      for (final bad in [
        'a..local',
        '.local',
        '${'x' * 64}.local',
        List.filled(4, 'x' * 63).join('.'),
        // 3 x 64 + 63 + the root: one byte too many.
        [...List.filled(3, 'x' * 63), 'x' * 62].join('.'),
      ]) {
        expect(
            () => encodeDnsMessage(
                DnsMessage(questions: [DnsQuestion(bad, dnsTypeA)])),
            throwsArgumentError,
            reason: bad);
      }
      expect(
          encodeDnsMessage(const DnsMessage(questions: [DnsQuestion('', 1)])),
          [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]);
    });
  });

  group('UdpMdnsBackend (fake time)', () {
    late RawDatagramSocket sock;
    late RawDatagramSocket peer;
    final received = <DnsMessage>[];

    setUp(() async {
      received.clear();
      sock = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      peer = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      peer.listen((e) {
        Datagram? d;
        while ((d = peer.receive()) != null) {
          received.add(decodeDnsMessage(d!.data));
        }
      });
    });
    tearDown(() {
      sock.close();
      peer.close();
    });

    UdpMdnsBackend backend() => UdpMdnsBackend(sock,
        mdnsPort: 5353,
        destinations: [(InternetAddress.loopbackIPv4, peer.port)]);

    Datagram response(List<DnsRecord> answers,
            {int port = 5353, int flags = 0x8400}) =>
        Datagram(encodeDnsMessage(DnsMessage(flags: flags, answers: answers)),
            InternetAddress.loopbackIPv4, port);

    test('times out at the timeout, retransmitting at 1 s, 2 s, ... (QU once)',
        () async {
      Object? error;
      fakeAsync((async) {
        final b = backend();
        b
            .resolveHostname(nameA,
                timeout: const Duration(seconds: 4), unicast: true)
            .catchError((Object e) {
          error = e;
          return <String>[];
        });
        async.elapse(const Duration(milliseconds: 3999));
        expect(error, isNull);
        async.elapse(const Duration(milliseconds: 1));
        expect(error, mdnsError('ETIMEDOUT'));
        async.elapse(const Duration(seconds: 10));
      });
      await Future<void>.delayed(const Duration(milliseconds: 300));
      // Queries at 0, 1 and 3 s; none after the timeout.
      expect(received, hasLength(3));
      for (final m in received) {
        expect(m.isResponse, isFalse);
        expect(m.questions.map((q) => (q.name, q.type)),
            [(nameA, dnsTypeA), (nameA, dnsTypeAaaa)]);
      }
      expect(received.map((m) => m.questions[0].unicastResponse),
          [true, false, false]);
    });

    test('an answer completes the query; the cache serves until the TTL', () {
      fakeAsync((async) {
        final b = backend();
        List<String>? got;
        b
            .resolveHostname(nameA, timeout: const Duration(seconds: 3))
            .then((a) => got = a);
        // Wrong source port, an error rcode, another opcode: all ignored.
        b.handleDatagram(response(
            [DnsRecord.address(nameA, InternetAddress('10.0.0.9'))],
            port: 5354));
        b.handleDatagram(response(
            [DnsRecord.address(nameA, InternetAddress('10.0.0.9'))],
            flags: 0x8403));
        b.handleDatagram(response(
            [DnsRecord.address(nameA, InternetAddress('10.0.0.9'))],
            flags: 0x8400 | (1 << 11)));
        // A query (not a response) carrying answers is not an answer.
        b.handleDatagram(response(
            [DnsRecord.address(nameA, InternetAddress('10.0.0.9'))],
            flags: 0));
        b.handleDatagram(Datagram(
            Uint8List.fromList([1, 2, 3]), InternetAddress.loopbackIPv4, 5353));
        async.flushMicrotasks();
        expect(got, isNull);

        b.handleDatagram(response([
          DnsRecord.address(nameA.toUpperCase(), InternetAddress('10.0.0.1'),
              ttl: 10),
          DnsRecord.address(nameB, InternetAddress('10.0.0.2')),
          DnsRecord(nameA, 16, Uint8List(3)),
        ]));
        async.flushMicrotasks();
        expect(got, ['10.0.0.1']);

        got = null;
        async.elapse(const Duration(milliseconds: 9999));
        b
            .resolveHostname('$nameA.', timeout: const Duration(seconds: 1))
            .then((a) => got = a);
        async.flushMicrotasks();
        expect(got, ['10.0.0.1']);

        got = null;
        Object? error;
        async.elapse(const Duration(milliseconds: 1));
        b
            .resolveHostname(nameA, timeout: const Duration(seconds: 1))
            .then<void>((a) => got = a, onError: (Object e) => error = e);
        async.elapse(const Duration(seconds: 1));
        expect(got, isNull);
        expect(error, mdnsError('ETIMEDOUT'));

        // The unsolicited nameB answer was cached too.
        b
            .resolveHostname(nameB, timeout: const Duration(seconds: 1))
            .then((a) => got = a);
        async.flushMicrotasks();
        expect(got, ['10.0.0.2']);
        b.destroy();
        async.elapse(const Duration(seconds: 1));
      });
    });

    test('cache-flush replaces, plain records add, goodbyes remove', () {
      fakeAsync((async) {
        final b = backend();
        List<String>? got;
        void check(List<String>? want) {
          got = null;
          b
              .resolveHostname(nameA, timeout: const Duration(seconds: 1))
              .then<void>((a) => got = a, onError: (Object _) => got = null);
          async.elapse(const Duration(seconds: 1));
          expect(got, want);
        }

        final ip1 = InternetAddress('10.0.0.1');
        final ip2 = InternetAddress('10.0.0.2');
        b.handleDatagram(response([DnsRecord.address(nameA, ip1)]));
        b.handleDatagram(
            response([DnsRecord.address(nameA, ip2, cacheFlush: false)]));
        check(['10.0.0.1', '10.0.0.2']);
        b.handleDatagram(response([DnsRecord.address(nameA, ip2)]));
        check(['10.0.0.2']);
        b.handleDatagram(response([DnsRecord.address(nameA, ip1, ttl: 0)]));
        check(['10.0.0.2']);
        b.handleDatagram(response([DnsRecord.address(nameA, ip2, ttl: 0)]));
        check(null);
        b.destroy();
        async.elapse(const Duration(seconds: 1));
      });
    });

    test('a record repeated in one response counts once', () {
      fakeAsync((async) {
        final b = backend();
        List<String>? got;
        b
            .resolveHostname(nameA, timeout: const Duration(seconds: 1))
            .then((a) => got = a);
        final r = DnsRecord.address(nameA, InternetAddress('10.0.0.1'));
        b.handleDatagram(response([r, r]));
        async.flushMicrotasks();
        expect(got, ['10.0.0.1']);
        b.destroy();
        async.elapse(const Duration(seconds: 1));
      });
    });

    test('concurrent resolves share one query', () {
      fakeAsync((async) {
        final b = backend();
        final a = b.resolveHostname(nameA, timeout: const Duration(seconds: 3));
        final c = b.resolveHostname(nameA, timeout: const Duration(seconds: 3));
        expect(identical(a, c), isTrue);
        b.destroy();
        a.catchError((Object _) => <String>[]);
        async.elapse(const Duration(seconds: 1));
      });
    });

    test('announces twice, a second apart; goodbye on stop', () async {
      fakeAsync((async) {
        final b = backend();
        final reg = b.claimHost(uuidA,
            addresses: ['192.168.1.20', 'fe80::1'], skipProbe: true);
        async.elapse(const Duration(milliseconds: 999));
        async.elapse(const Duration(milliseconds: 1));
        async.elapse(const Duration(seconds: 5));
        reg.stop();
        reg.stop();
        async.elapse(const Duration(seconds: 5));
      });
      await Future<void>.delayed(const Duration(milliseconds: 300));
      expect(received, hasLength(3));
      for (final m in received) {
        expect(m.isResponse, isTrue);
        expect(m.flags, 0x8400);
        expect(m.answers.map((r) => (r.name, r.address, r.cacheFlush)), [
          (nameA, '192.168.1.20', true),
          (nameA, 'fe80::1', true),
        ]);
      }
      expect(received.map((m) => m.answers.map((r) => r.ttl).toSet()), [
        {120},
        {120},
        {0}
      ]);
    });

    test('a stop before the second announcement cancels it', () async {
      fakeAsync((async) {
        final b = backend();
        b.claimHost(uuidA, addresses: ['10.0.0.1'], skipProbe: true).stop();
        async.elapse(const Duration(seconds: 5));
      });
      await Future<void>.delayed(const Duration(milliseconds: 300));
      expect(received.map((m) => m.answers.single.ttl), [120, 0]);
    });
  });

  group('UdpMdnsBackend (loopback)', () {
    // Two backends on 127.0.0.1:P and 127.0.0.2:P stand in for two hosts on
    // one mDNS port; an observer on 127.0.0.3:P sees "multicast" traffic.
    late UdpMdnsBackend a;
    late UdpMdnsBackend b;
    late RawDatagramSocket observer;
    final observed = <DnsMessage>[];
    final ip1 = InternetAddress('127.0.0.1');
    final ip2 = InternetAddress('127.0.0.2');
    final ip3 = InternetAddress('127.0.0.3');

    setUp(() async {
      observed.clear();
      final sa = await RawDatagramSocket.bind(ip1, 0);
      final port = sa.port;
      final sb = await RawDatagramSocket.bind(ip2, port);
      observer = await RawDatagramSocket.bind(ip3, port);
      observer.listen((e) {
        Datagram? d;
        while ((d = observer.receive()) != null) {
          observed.add(decodeDnsMessage(d!.data));
        }
      });
      const fast = Duration(milliseconds: 100);
      a = UdpMdnsBackend(sa,
          mdnsPort: port,
          destinations: [(ip2, port), (ip3, port)],
          queryInterval: fast);
      b = UdpMdnsBackend(sb,
          mdnsPort: port, destinations: [(ip1, port)], queryInterval: fast);
    });
    tearDown(() async {
      await a.destroy();
      await b.destroy();
      observer.close();
    });

    const t = Duration(seconds: 2);

    test('register on one, resolve from the other (multicast answer)',
        () async {
      // Unannounced: B must ask.
      a.claimHost(uuidA, addresses: ['192.168.1.20'], skipProbe: true);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      await b.destroy();
      b = await _rebind(b, ip2, a.mdnsPort, [(ip1, a.mdnsPort)]);
      observed.clear();
      expect(await b.resolveHostname(nameA, timeout: t), ['192.168.1.20']);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(observed.where((m) => m.isResponse), isNotEmpty);
    });

    test('a QU query is answered by unicast only', () async {
      a.claimHost(uuidA, addresses: ['fe80::1'], skipProbe: true);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      await b.destroy();
      b = await _rebind(b, ip2, a.mdnsPort, [(ip1, a.mdnsPort)]);
      observed.clear();
      expect(await b.resolveHostname(nameA, timeout: t, unicast: true),
          ['fe80::1']);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(observed, isEmpty);
    });

    test('the announcement alone fills the other cache', () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      a.socket.close();
      expect(await b.resolveHostname(nameA, timeout: t), ['10.1.1.1']);
    });

    test('a goodbye flushes the other cache', () async {
      final reg = a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      expect(await b.resolveHostname(nameA, timeout: t), ['10.1.1.1']);
      reg.stop();
      await Future<void>.delayed(const Duration(milliseconds: 100));
      await expectLater(
          b.resolveHostname(nameA, timeout: const Duration(milliseconds: 300)),
          throwsA(mdnsError('ETIMEDOUT')));
    });

    test('two addresses come back together; the adapter calls it ambiguous',
        () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1', 'fe80::2'], skipProbe: true);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(
          await b.resolveHostname(nameA, timeout: t), ['10.1.1.1', 'fe80::2']);
      final h = await acq(instance: b);
      await expectLater(h.resolve(nameA), throwsA(mdnsError('EMDNSAMBIGUOUS')));
    });

    test('adapter register is answered; release sends the goodbye', () async {
      final ha = await acq(instance: a);
      final name = await ha.register('192.168.7.7');
      expect(await b.resolveHostname(name, timeout: t), ['192.168.7.7']);
      await ha.release();
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(observed.last.answers.single.ttl, 0);
      await expectLater(
          b.resolveHostname(name, timeout: const Duration(milliseconds: 300)),
          throwsA(mdnsError('ETIMEDOUT')));
    });

    test('an unknown name, or a missing record type, times out', () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      await expectLater(
          b.resolveHostname(nameB, timeout: const Duration(milliseconds: 300)),
          throwsA(mdnsError('ETIMEDOUT')));
    });

    test('legacy unicast: id and question echoed, TTL 10, no cache-flush',
        () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1', 'fe80::3'], skipProbe: true);
      final client = await RawDatagramSocket.bind(ip3, 0);
      final replies = <DnsMessage>[];
      client.listen((e) {
        Datagram? d;
        while ((d = client.receive()) != null) {
          replies.add(decodeDnsMessage(d!.data));
        }
      });
      client.send(
          encodeDnsMessage(DnsMessage(id: 0x4242, questions: [
            DnsQuestion(nameA.toUpperCase(), dnsTypeA),
            const DnsQuestion(nameA, dnsTypeA),
            const DnsQuestion(nameB, dnsTypeA),
          ])),
          ip1,
          a.mdnsPort);
      await Future<void>.delayed(const Duration(milliseconds: 200));
      client.close();
      final r = replies.single;
      expect(r.id, 0x4242);
      expect(r.flags, 0x8400);
      expect(
          r.questions.map((q) => q.name), [nameA.toUpperCase(), nameA, nameB]);
      expect(r.answers.map((x) => (x.address, x.ttl, x.cacheFlush)),
          [('10.1.1.1', 10, false)]);
    });

    test('ANY and AAAA queries; other classes and names are not answered',
        () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1', 'fe80::3'], skipProbe: true);
      final client = await RawDatagramSocket.bind(ip3, 0);
      final replies = <DnsMessage>[];
      client.listen((e) {
        Datagram? d;
        while ((d = client.receive()) != null) {
          replies.add(decodeDnsMessage(d!.data));
        }
      });
      Future<void> ask(List<DnsQuestion> qs) async {
        client.send(
            encodeDnsMessage(DnsMessage(questions: qs)), ip1, a.mdnsPort);
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }

      await ask(const [DnsQuestion(nameA, dnsTypeAny)]);
      await ask(const [DnsQuestion(nameA, dnsTypeAaaa)]);
      await ask(const [DnsQuestion(nameA, dnsTypeAny, dnsClass: dnsClassAny)]);
      await ask(const [DnsQuestion(nameA, dnsTypeA, dnsClass: 3)]);
      await ask(const [DnsQuestion(nameB, dnsTypeAny)]);
      await ask(const [DnsQuestion(nameA, 16)]);
      client.close();
      expect(replies.map((r) => r.answers.map((x) => x.address).toList()), [
        ['10.1.1.1', 'fe80::3'],
        ['fe80::3'],
        ['10.1.1.1', 'fe80::3'],
      ]);
    });

    test('resolving our own name needs no network', () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      a.socket.close();
      expect(await a.resolveHostname(nameA.toUpperCase(), timeout: t),
          ['10.1.1.1']);
    });

    test('claimHost validates', () {
      expect(() => a.claimHost(uuidA, addresses: ['10.1.1.1']),
          throwsUnsupportedError);
      expect(() => a.claimHost(uuidA, addresses: ['nope'], skipProbe: true),
          throwsArgumentError);
      expect(() => a.claimHost(uuidA, addresses: [], skipProbe: true),
          throwsArgumentError);
      a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      expect(
          () => a.claimHost(uuidA.toUpperCase(),
              addresses: ['10.1.1.2'], skipProbe: true),
          throwsStateError);
    });

    test('a stopped name can be claimed again; stop is idempotent', () async {
      final r1 = a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      r1.stop();
      a.claimHost(uuidA, addresses: ['10.1.1.2'], skipProbe: true);
      r1.stop();
      expect(await a.resolveHostname(nameA, timeout: t), ['10.1.1.2']);
    });

    test('destroy fails pending resolves, says goodbye, refuses more',
        () async {
      a.claimHost(uuidA, addresses: ['10.1.1.1'], skipProbe: true);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      observed.clear();
      final p = expectLater(a.resolveHostname(nameB, timeout: t),
          throwsA(mdnsError('EDESTROYED')));
      await a.destroy();
      await p;
      await Future<void>.delayed(const Duration(milliseconds: 100));
      final bye = observed.where((m) => m.isResponse).single;
      expect(bye.answers.single.ttl, 0);
      await expectLater(a.resolveHostname(nameA, timeout: t),
          throwsA(mdnsError('EDESTROYED')));
      expect(() => a.claimHost(uuidB, addresses: ['10.1.1.1'], skipProbe: true),
          throwsStateError);
      await a.destroy();
    });
  });

  group('UdpMdnsBackend (real multicast)', () {
    test('register and resolve over 224.0.0.251:5353', () async {
      UdpMdnsBackend? a, b;
      try {
        a = await UdpMdnsBackend.bind();
        b = await UdpMdnsBackend.bind();
      } on SocketException catch (e) {
        await a?.destroy();
        markTestSkipped('multicast unavailable: $e');
        return;
      }
      try {
        final uuid = randomMdnsUuid();
        a.claimHost(uuid, addresses: ['192.0.2.55'], skipProbe: true);
        expect(
            await b.resolveHostname('$uuid.local',
                timeout: const Duration(seconds: 3)),
            ['192.0.2.55']);
      } finally {
        await a.destroy();
        await b.destroy();
      }
    });
  });
}

const uuidB = '0a1b2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d';

Future<UdpMdnsBackend> _rebind(UdpMdnsBackend old, InternetAddress ip, int port,
    List<(InternetAddress, int)> destinations) async {
  final s = await RawDatagramSocket.bind(ip, port);
  return UdpMdnsBackend(s,
      mdnsPort: port,
      destinations: destinations,
      queryInterval: old.queryInterval);
}
