import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:fake_async/fake_async.dart';
import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';
import 'package:turn_server/src/ice/portmap_backend.dart';

/* ====================== Fake backend ====================== */

class FakeOp implements PortMapOperation {
  final c = Completer<PortMapperMapping>();
  String? cancelled;
  @override
  Future<PortMapperMapping> get result => c.future;
  @override
  void cancel([String? reason]) => cancelled = reason ?? '';
}

class FakeMapper implements PortMapper {
  int starts = 0;
  int closes = 0;
  GatewayInfo info = const GatewayInfo(
      via: 'natpmp', externalIp: '203.0.113.7', addressKind: 'public');
  Object? startError;
  Completer<GatewayInfo>? startGate;
  final startQueue = <Completer<GatewayInfo>>[];
  Object? mapThrows;
  bool autoAnswer = true;
  String? mappingKind = 'public';
  final maps = <PortMapRequest>[];
  final ops = <FakeOp>[];
  final unmaps = <int>[];
  final PortMapperOptions? options;

  FakeMapper([this.options]);

  @override
  Future<GatewayInfo> start() {
    starts++;
    if (startQueue.isNotEmpty) return startQueue.removeAt(0).future;
    if (startGate != null) return startGate!.future;
    if (startError != null) return Future.error(startError!);
    return Future.value(info);
  }

  PortMapperMapping mappingFor(PortMapRequest r, {String? kind}) =>
      PortMapperMapping(
          externalIp: '203.0.113.7',
          externalPort: r.externalPort + 1,
          internalPort: r.internalPort,
          lifetime: 7200,
          via: 'natpmp',
          addressKind: kind ?? mappingKind);

  @override
  PortMapOperation map(PortMapRequest request) {
    maps.add(request);
    if (mapThrows != null) throw mapThrows!;
    final op = FakeOp();
    ops.add(op);
    if (autoAnswer) op.c.complete(mappingFor(request));
    return op;
  }

  @override
  Future<void> unmap(int internalPort, {String protocol = 'udp'}) async {
    unmaps.add(internalPort);
  }

  @override
  Future<void> close() async => closes++;
}

class Outcome<T> {
  T? value;
  Object? error;
  bool done = false;
  Outcome(Future<T> f) {
    f.then((v) {
      value = v;
      done = true;
    }, onError: (Object e) {
      error = e;
      done = true;
    });
  }
  String? get code => (error as PortMapException?)?.code;
}

TypeMatcher<PortMapException> pmError(String code) =>
    isA<PortMapException>().having((e) => e.code, 'code', code);

PortMapHandle acquireSync(FakeAsync async,
    {PortMapper? instance,
    PortMapper? instance6,
    PortMapperFactory? factory,
    String description = 'webrtc ice',
    int lifetime = 3600,
    Duration timeout = const Duration(seconds: 3),
    PortMapperOptions? mapperOptions}) {
  final o = Outcome(acquirePortMapper(
      instance: instance,
      instance6: instance6,
      factory: factory,
      description: description,
      lifetime: lifetime,
      timeout: timeout,
      mapperOptions: mapperOptions));
  async.flushMicrotasks();
  return o.value!;
}

/* ====================== Fake gateway ====================== */

class FakeGateway {
  final RawDatagramSocket socket;
  final DatagramSender sender;
  String mode; // 'pcp' | 'natpmp' | 'silent'
  String externalIp = '203.0.113.7';
  int? grantLifetime;
  int startResult = 0;
  int mapResult = 0;
  int dropFirst = 0;
  int portDelta = 0;
  bool corruptNonce = false;
  final requests = <Uint8List>[];
  int? lastFrom;

  FakeGateway._(this.socket, this.mode) : sender = DatagramSender(socket) {
    socket.listen((ev) {
      if (ev != RawSocketEvent.read) return;
      Datagram? dg;
      while ((dg = socket.receive()) != null) {
        _on(dg!);
      }
    });
  }

  static Future<FakeGateway> start(String mode) async => FakeGateway._(
      await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0), mode);

  int get port => socket.port;

  void close() {
    sender.close();
    socket.close();
  }

  List<Uint8List> get maps => [
        for (final r in requests)
          if ((r[0] == 0 && r[1] != 0) || (r[0] == 2 && r[1] == 1)) r
      ];

  void _on(Datagram dg) {
    final d = dg.data;
    requests.add(d);
    lastFrom = dg.port;
    if (mode == 'silent') return;
    if (dropFirst > 0) {
      dropFirst--;
      return;
    }
    final out = mode == 'natpmp' ? _natPmp(d) : _pcp(d);
    if (out != null) sender.send(out, dg.address, dg.port);
  }

  Uint8List? _natPmp(Uint8List d) {
    final b = ByteData(16);
    b.setUint32(4, 99); // epoch
    if (d[0] != 0) {
      b.setUint16(2, 1);
      return b.buffer.asUint8List(0, 8);
    }
    final req = ByteData.sublistView(d);
    if (d[1] == 0) {
      b.setUint8(1, 128);
      b.setUint16(2, startResult);
      final ip = externalIp.split('.').map(int.parse).toList();
      for (var i = 0; i < 4; i++) {
        b.setUint8(8 + i, ip[i]);
      }
      return b.buffer.asUint8List(0, 12);
    }
    final lifetime = req.getUint32(8);
    b.setUint8(1, 128 + d[1]);
    b.setUint16(2, mapResult);
    b.setUint16(8, req.getUint16(4));
    b.setUint16(10, lifetime == 0 ? 0 : req.getUint16(6) + portDelta);
    b.setUint32(12, lifetime == 0 ? 0 : grantLifetime ?? lifetime);
    return b.buffer.asUint8List();
  }

  Uint8List? _pcp(Uint8List d) {
    if (d[0] != 2) return null;
    final op = d[1];
    final req = ByteData.sublistView(d);
    final lifetime = req.getUint32(4);
    final out = Uint8List(op == 1 ? 60 : 24);
    final b = ByteData.sublistView(out);
    out[0] = 2;
    out[1] = 0x80 | op;
    b.setUint32(8, 99);
    if (op == 0) {
      out[3] = startResult;
      return out;
    }
    out[3] = mapResult;
    b.setUint32(4, lifetime == 0 ? 0 : grantLifetime ?? lifetime);
    out.setRange(24, 40, d.sublist(24, 40));
    if (corruptNonce) out[24] ^= 0xff;
    b.setUint16(40, req.getUint16(40));
    b.setUint16(42, lifetime == 0 ? 0 : req.getUint16(42) + portDelta);
    out[54] = 0xff;
    out[55] = 0xff;
    out.setRange(56, 60, externalIp.split('.').map(int.parse));
    return out;
  }
}

NativePortMapper nativeFor(FakeGateway gw,
        {List<String>? protocols,
        Duration negotiate = const Duration(seconds: 2)}) =>
    NativePortMapper(
        PortMapperOptions(
            gateway: '127.0.0.1',
            negotiateTimeout: negotiate,
            protocols: protocols),
        gatewayPort: gw.port,
        pcpInitialTimeout: const Duration(milliseconds: 250));

Future<void> waitFor(bool Function() cond,
    {Duration max = const Duration(seconds: 3)}) async {
  final sw = Stopwatch()..start();
  while (!cond()) {
    if (sw.elapsed > max) fail('condition not met within $max');
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
}

int u16(Uint8List d, int o) => ByteData.sublistView(d).getUint16(o);
int u32(Uint8List d, int o) => ByteData.sublistView(d).getUint32(o);

void main() {
  setUp(debugResetPortMapState);
  tearDown(debugResetPortMapState);

  /* ====================== Adapter ====================== */

  group('acquire / release', () {
    test('refcounts; release is idempotent', () {
      fakeAsync((async) {
        final m = FakeMapper();
        final a = acquireSync(async, instance: m);
        final b = acquireSync(async, instance: m);
        expect(portMapRefs, 2);
        a.release();
        a.release();
        expect(portMapRefs, 1);
        b.release();
        expect(portMapRefs, 0);
      });
    });

    test('mapPort sends the ICE request and returns the mapping', () {
      fakeAsync((async) {
        final m = FakeMapper();
        final h = acquireSync(async,
            instance: m, description: 'my app', lifetime: 600);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        final r = m.maps.single;
        expect(r.internalPort, 5000);
        expect(r.externalPort, 5000);
        expect(r.protocol, 'udp');
        expect(r.lifetime, 600);
        expect(r.description, 'my app');
        expect(r.checkLocalPort, isFalse);
        expect(o.value!.externalIp, '203.0.113.7');
        expect(o.value!.externalPort, 5001);
        expect(o.value!.via, 'natpmp');
        expect(o.value!.lifetime, 7200);
      });
    });

    test('empty description, zero lifetime and zero timeout take defaults', () {
      fakeAsync((async) {
        final m = FakeMapper()..autoAnswer = false;
        final h = acquireSync(async,
            instance: m, description: '', lifetime: 0, timeout: Duration.zero);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(m.maps.single.description, 'webrtc ice');
        expect(m.maps.single.lifetime, 3600);
        async.elapse(const Duration(milliseconds: 2999));
        expect(o.done, isFalse);
        async.elapse(const Duration(milliseconds: 1));
        expect(o.code, 'EPORTMAPBUDGET');
      });
    });

    test('one mapper per family per process, with ICE defaults', () {
      fakeAsync((async) {
        final created = <FakeMapper>[];
        PortMapper factory(PortMapperOptions o) {
          final m = FakeMapper(o);
          created.add(m);
          return m;
        }

        final a = acquireSync(async, factory: factory, description: 'x');
        final b = acquireSync(async, factory: factory);
        a.mapPort(5000);
        async.flushMicrotasks();
        b.mapPort(5002);
        async.flushMicrotasks();
        expect(created, hasLength(1));
        expect(created[0].starts, 2); // the second joins via start()
        final o = created[0].options!;
        expect(o.family, 'ipv4');
        expect(o.description, 'x');
        expect(o.negotiateTimeout, const Duration(seconds: 3));
        expect(o.searchTimeout, const Duration(seconds: 2));
        b.mapPort(5004, 'IPv6');
        async.flushMicrotasks();
        expect(created, hasLength(2));
        expect(created[1].options!.family, 'ipv6');
      });
    });

    test('mapperOptions override the ICE defaults, not family/description', () {
      fakeAsync((async) {
        PortMapperOptions? seen;
        final h = acquireSync(async, factory: (o) {
          seen = o;
          return FakeMapper(o);
        },
            mapperOptions: const PortMapperOptions(
                family: 'ipv6',
                description: 'nope',
                negotiateTimeout: Duration(seconds: 9),
                searchTimeout: Duration(seconds: 8),
                gateway: '192.168.1.1',
                clientAddress: '192.168.1.5',
                protocols: ['natpmp']));
        h.mapPort(5000);
        async.flushMicrotasks();
        expect(seen!.family, 'ipv4');
        expect(seen!.description, 'webrtc ice');
        expect(seen!.negotiateTimeout, const Duration(seconds: 9));
        expect(seen!.searchTimeout, const Duration(seconds: 8));
        expect(seen!.gateway, '192.168.1.1');
        expect(seen!.clientAddress, '192.168.1.5');
        expect(seen!.protocols, ['natpmp']);
      });
    });

    test('concurrent first requests create one mapper (no race)', () {
      fakeAsync((async) {
        var n = 0;
        final h = acquireSync(async, factory: (o) {
          n++;
          return FakeMapper(o);
        });
        final a = Outcome(h.mapPort(5000));
        final b = Outcome(h.mapPort(5002));
        async.flushMicrotasks();
        expect(n, 1);
        expect(a.value, isNotNull);
        expect(b.value, isNotNull);
      });
    });

    test('a factory that throws fails the request; the next one retries', () {
      fakeAsync((async) {
        var n = 0;
        final h = acquireSync(async, factory: (o) {
          if (n++ == 0) throw StateError('no interface');
          return FakeMapper(o);
        });
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(a.error, isA<StateError>());
        final b = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(b.value, isNotNull);
        expect(n, 2);
      });
    });

    test('injected instances are never closed', () {
      fakeAsync((async) {
        final m4 = FakeMapper();
        final m6 = FakeMapper();
        final h = acquireSync(async, instance: m4, instance6: m6);
        h.mapPort(5000);
        h.mapPort(5000, 'IPv6');
        async.flushMicrotasks();
        expect(m4.maps, hasLength(1));
        expect(m6.maps, hasLength(1));
        h.release();
        async.flushMicrotasks();
        expect(m4.closes, 0);
        expect(m6.closes, 0);
        expect(m4.unmaps, [5000]);
        expect(m6.unmaps, [5000]);
      });
    });

    test('the last release closes owned mappers; earlier ones do not', () {
      fakeAsync((async) {
        final created = <FakeMapper>[];
        PortMapper f(PortMapperOptions o) {
          final m = FakeMapper(o);
          created.add(m);
          return m;
        }

        final a = acquireSync(async, factory: f);
        final b = acquireSync(async, factory: f);
        a.mapPort(5000);
        a.mapPort(5000, 'IPv6');
        async.flushMicrotasks();
        a.release();
        async.flushMicrotasks();
        expect(created.map((m) => m.closes), [0, 0]);
        b.release();
        async.flushMicrotasks();
        expect(created.map((m) => m.closes), [1, 1]);

        // State is reset: a new holder gets a fresh mapper.
        final c = acquireSync(async, factory: f);
        c.mapPort(5000);
        async.flushMicrotasks();
        expect(created, hasLength(3));
      });
    });

    test('release unmaps only its own mappings, even while others hold', () {
      fakeAsync((async) {
        final m = FakeMapper();
        final a = acquireSync(async, instance: m);
        final b = acquireSync(async, instance: m);
        a.mapPort(5000);
        b.mapPort(6000);
        async.flushMicrotasks();
        a.release();
        async.flushMicrotasks();
        expect(m.unmaps, [5000]);
        b.release();
        async.flushMicrotasks();
        expect(m.unmaps, [5000, 6000]);
      });
    });

    test('unmapPort removes an own mapping once', () {
      fakeAsync((async) {
        final m = FakeMapper();
        final h = acquireSync(async, instance: m);
        h.mapPort(5000);
        async.flushMicrotasks();
        h.unmapPort(5000, 'IPv6'); // other family: not ours
        h.unmapPort(5000);
        h.unmapPort(5000);
        async.flushMicrotasks();
        expect(m.unmaps, [5000]);
        h.release();
        async.flushMicrotasks();
        expect(m.unmaps, [5000]);
      });
    });

    test('unmapPort never touches a sibling handle\'s mapping', () {
      fakeAsync((async) {
        final m = FakeMapper();
        final a = acquireSync(async, instance: m);
        final b = acquireSync(async, instance: m);
        b.mapPort(5000);
        async.flushMicrotasks();
        a.unmapPort(5000);
        async.flushMicrotasks();
        expect(m.unmaps, isEmpty);
      });
    });

    test('unmap errors are swallowed', () {
      fakeAsync((async) {
        final m = _ThrowingUnmap();
        final h = acquireSync(async, instance: m);
        h.mapPort(5000);
        async.flushMicrotasks();
        final u = Outcome(h.unmapPort(5000));
        async.flushMicrotasks();
        expect(u.done, isTrue);
        expect(u.error, isNull);
        h.mapPort(5002);
        async.flushMicrotasks();
        final r = Outcome(h.release());
        async.flushMicrotasks();
        expect(r.error, isNull);
      });
    });
  });

  group('gathering budget', () {
    test('a silent map is abandoned at the budget and cancelled', () {
      fakeAsync((async) {
        final m = FakeMapper()..autoAnswer = false;
        final h = acquireSync(async,
            instance: m, timeout: const Duration(milliseconds: 500));
        final o = Outcome(h.mapPort(5000));
        async.elapse(const Duration(milliseconds: 499));
        expect(o.done, isFalse);
        expect(m.ops.single.cancelled, isNull);
        async.elapse(const Duration(milliseconds: 1));
        expect(o.error, pmError('EPORTMAPBUDGET'));
        expect('${o.error}', contains('500ms budget'));
        expect(m.ops.single.cancelled, 'ICE gathering budget elapsed');
      });
    });

    test('the budget covers negotiation too', () {
      fakeAsync((async) {
        final m = FakeMapper()..startGate = Completer();
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.elapse(const Duration(seconds: 3));
        expect(o.code, 'EPORTMAPBUDGET');
        m.startGate!.complete(m.info);
        async.flushMicrotasks();
        expect(m.maps, isEmpty);
      });
    });

    test('a mapping that lands after the budget is removed', () {
      fakeAsync((async) {
        final m = FakeMapper()..autoAnswer = false;
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.elapse(const Duration(seconds: 3));
        m.ops.single.c.complete(m.mappingFor(m.maps.single));
        async.flushMicrotasks();
        expect(o.code, 'EPORTMAPBUDGET');
        expect(m.unmaps, [5000]);
        h.release();
        async.flushMicrotasks();
        expect(m.unmaps, [5000]); // never became ours
      });
    });

    test('an error after the budget is swallowed', () {
      fakeAsync((async) {
        final m = FakeMapper()..autoAnswer = false;
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.elapse(const Duration(seconds: 3));
        m.ops.single.c.completeError(StateError('late'));
        async.flushMicrotasks();
        expect(o.code, 'EPORTMAPBUDGET');
        expect(m.unmaps, isEmpty);
      });
    });

    test('a map error before the budget wins and stops the timer', () {
      fakeAsync((async) {
        final m = FakeMapper()..autoAnswer = false;
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        m.ops.single.c.completeError(StateError('refused'));
        async.flushMicrotasks();
        expect(o.error, isA<StateError>());
        expect(async.pendingTimers, isEmpty);
        expect(m.ops.single.cancelled, isNull);
      });
    });

    test('success stops the timer', () {
      fakeAsync((async) {
        final h = acquireSync(async, instance: FakeMapper());
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(o.value, isNotNull);
        expect(async.pendingTimers, isEmpty);
      });
    });

    test('map() throwing fails the request', () {
      fakeAsync((async) {
        final m = FakeMapper()..mapThrows = StateError('boom');
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(o.error, isA<StateError>());
        expect(async.pendingTimers, isEmpty);
      });
    });
  });

  group('CGNAT / dead gateway', () {
    test('a CGNAT gateway kills the family with one clear error', () {
      fakeAsync((async) {
        final m = FakeMapper()
          ..info = const GatewayInfo(
              via: 'natpmp', externalIp: '100.64.1.2', addressKind: 'cgnat');
        final h = acquireSync(async, instance: m, instance6: FakeMapper());
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(a.error, pmError('EPORTMAPCGNAT'));
        expect('${a.error}', contains('100.64.1.2 is cgnat'));
        expect('${a.error}', contains('carrier-grade NAT'));
        expect(m.maps, isEmpty);

        // Fails fast, without asking the gateway again.
        final b = Outcome(h.mapPort(5002));
        async.flushMicrotasks();
        expect(identical(b.error, a.error), isTrue);
        expect(m.starts, 1);

        // The other family is unaffected.
        final c = Outcome(h.mapPort(5000, 'IPv6'));
        async.flushMicrotasks();
        expect(c.value, isNotNull);
      });
    });

    test('a private external address means double NAT', () {
      fakeAsync((async) {
        final m = FakeMapper()
          ..info = const GatewayInfo(
              via: 'natpmp', externalIp: '192.168.0.2', addressKind: 'private');
        final h = acquireSync(async, instance: m);
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(a.error, pmError('EPORTMAPCGNAT'));
        expect('${a.error}', contains('(double NAT upstream)'));
        expect('${a.error}', isNot(contains('carrier-grade')));
      });
    });

    test('an unknown address kind at start is let through', () {
      fakeAsync((async) {
        final m = FakeMapper()..info = const GatewayInfo(via: 'pcp');
        final h = acquireSync(async, instance: m);
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(a.value, isNotNull);
      });
    });

    test('a non-public mapping is refused and removed, the family lives on',
        () {
      fakeAsync((async) {
        final m = FakeMapper()..mappingKind = 'cgnat';
        final h = acquireSync(async, instance: m);
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(a.error, pmError('EPORTMAPCGNAT'));
        expect(m.unmaps, [5000]);
        m.mappingKind = null;
        final b = Outcome(h.mapPort(5002));
        async.flushMicrotasks();
        expect(b.value, isNotNull);
        h.release();
        async.flushMicrotasks();
        expect(m.unmaps, [5000, 5002]);
      });
    });

    test('a mapping on a private address is refused too (double NAT)', () {
      fakeAsync((async) {
        final m = FakeMapper()..mappingKind = 'private';
        final h = acquireSync(async, instance: m);
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(a.error, pmError('EPORTMAPCGNAT'));
        expect('${a.error}', contains('(double NAT upstream)'));
        expect(m.unmaps, [5000]);
      });
    });

    test('a failed start is cached: later requests fail fast', () {
      fakeAsync((async) {
        final err = PortMapException('EPORTMAPNOGATEWAY', 'none');
        final m = FakeMapper()..startError = err;
        final h = acquireSync(async, instance: m);
        final a = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(identical(a.error, err), isTrue);
        m.startError = null; // a gateway that would now answer
        final b = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(identical(b.error, err), isTrue);
        expect(m.starts, 1);
        expect(m.maps, isEmpty);
      });
    });

    test('a dead verdict reached meanwhile beats a later successful start', () {
      fakeAsync((async) {
        // A mapper whose start() does not replay: each call settles alone.
        final first = Completer<GatewayInfo>();
        final second = Completer<GatewayInfo>();
        final m = FakeMapper()..startQueue.addAll([first, second]);
        final h = acquireSync(async, instance: m);
        final a = Outcome(h.mapPort(5000));
        final b = Outcome(h.mapPort(5002));
        async.flushMicrotasks();
        expect(m.starts, 2);
        final err = StateError('no gateway');
        first.completeError(err);
        async.flushMicrotasks();
        second.complete(m.info);
        async.flushMicrotasks();
        expect(identical(a.error, err), isTrue);
        expect(identical(b.error, err), isTrue);
        expect(m.maps, isEmpty);
      });
    });

    test('a dead verdict lasts until the last holder leaves', () {
      fakeAsync((async) {
        final m = FakeMapper()..startError = StateError('x');
        final h = acquireSync(async, instance: m);
        Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        h.release();
        m.startError = null;
        final h2 = acquireSync(async, instance: m);
        final b = Outcome(h2.mapPort(5000));
        async.flushMicrotasks();
        expect(b.value, isNotNull);
      });
    });
  });

  group('released handle', () {
    test('mapPort after release fails with EPORTMAPRELEASED', () {
      fakeAsync((async) {
        final m = FakeMapper();
        final h = acquireSync(async, instance: m);
        h.release();
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        expect(o.error, pmError('EPORTMAPRELEASED'));
        expect(m.starts, 0);
      });
    });

    test('release during negotiation fails the request', () {
      fakeAsync((async) {
        final m = FakeMapper()..startGate = Completer();
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        h.release();
        m.startGate!.complete(m.info);
        async.flushMicrotasks();
        expect(o.error, pmError('EPORTMAPRELEASED'));
        expect(m.maps, isEmpty);
      });
    });

    test('release wins over a negotiation error', () {
      fakeAsync((async) {
        final m = FakeMapper()..startGate = Completer();
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        h.release();
        m.startGate!.completeError(StateError('x'));
        async.flushMicrotasks();
        expect(o.error, pmError('EPORTMAPRELEASED'));
      });
    });

    test('a mapping that lands after release is removed, not handed out', () {
      fakeAsync((async) {
        final m = FakeMapper()..autoAnswer = false;
        final keep = acquireSync(async, instance: m);
        final h = acquireSync(async, instance: m);
        final o = Outcome(h.mapPort(5000));
        async.flushMicrotasks();
        h.release();
        m.ops.single.c.complete(m.mappingFor(m.maps.single));
        async.flushMicrotasks();
        expect(o.error, pmError('EPORTMAPRELEASED'));
        expect(m.unmaps, [5000]);
        keep.release();
      });
    });
  });

  test('family: IPv6 picks instance6, anything else IPv4', () {
    fakeAsync((async) {
      final m4 = FakeMapper();
      final m6 = FakeMapper();
      final h = acquireSync(async, instance: m4, instance6: m6);
      h.mapPort(1, 'IPv6');
      h.mapPort(2, 'ipv6');
      h.mapPort(3);
      async.flushMicrotasks();
      expect(m6.maps.map((r) => r.internalPort), [1]);
      expect(m4.maps.map((r) => r.internalPort), [2, 3]);
    });
  });

  /* ====================== Codecs ====================== */

  group('NAT-PMP codec (RFC 6886)', () {
    test('external address request', () {
      expect(natPmpExternalAddressRequest(), [0, 0]);
    });

    test('map request', () {
      expect(
          natPmpMapRequest(
              protocol: 'udp',
              internalPort: 5000,
              externalPort: 5001,
              lifetime: 3600),
          [0, 1, 0, 0, 0x13, 0x88, 0x13, 0x89, 0, 0, 0x0e, 0x10]);
      expect(
          natPmpMapRequest(
              protocol: 'tcp', internalPort: 1, externalPort: 0, lifetime: 0),
          [0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    });

    test('external address response', () {
      final r = parseNatPmpResponse(
          Uint8List.fromList([0, 128, 0, 0, 0, 0, 1, 2, 203, 0, 113, 7]))!;
      expect(r.opcode, 128);
      expect(r.resultCode, 0);
      expect(r.epoch, 258);
      expect(r.externalIp, '203.0.113.7');
    });

    test('map response', () {
      final r = parseNatPmpResponse(Uint8List.fromList([
        0, 129, 0, 3, 0, 0, 0, 9, //
        0x13, 0x88, 0x13, 0x89, 0, 0, 0x1c, 0x20
      ]))!;
      expect(r.opcode, 129);
      expect(r.resultCode, 3);
      expect(r.internalPort, 5000);
      expect(r.externalPort, 5001);
      expect(r.lifetime, 7200);
      expect(
          parseNatPmpResponse(Uint8List.fromList(
                  [0, 130, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 0, 0, 3]))!
              .opcode,
          130);
    });

    test('unsupported-version reply (§3.5)', () {
      final r =
          parseNatPmpResponse(Uint8List.fromList([0, 0, 0, 1, 0, 0, 0, 5]))!;
      expect(r.resultCode, 1);
      expect(r.externalIp, isNull);
    });

    test('rejects what is not a NAT-PMP response', () {
      expect(parseNatPmpResponse(Uint8List.fromList([0, 128, 0, 0, 0, 0, 0])),
          isNull);
      expect(
          parseNatPmpResponse(
              Uint8List.fromList([2, 128, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4])),
          isNull);
      // A truncated success is meaningless.
      expect(
          parseNatPmpResponse(Uint8List.fromList([0, 129, 0, 0, 0, 0, 0, 0])),
          isNull);
      expect(
          parseNatPmpResponse(
              Uint8List.fromList([0, 128, 0, 0, 0, 0, 0, 0, 1, 2, 3])),
          isNull);
    });
  });

  group('PCP codec (RFC 6887)', () {
    final nonce = List.generate(12, (i) => i + 1);

    test('ANNOUNCE request', () {
      expect(pcpAnnounceRequest(InternetAddress('192.168.1.10')), [
        2, 0, 0, 0, 0, 0, 0, 0, //
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 10
      ]);
    });

    test('MAP request, IPv4', () {
      expect(
          pcpMapRequest(
              nonce: nonce,
              protocol: 'udp',
              internalPort: 5000,
              externalPort: 5001,
              lifetime: 3600,
              client: InternetAddress('192.168.1.10')),
          [
            2, 1, 0, 0, 0, 0, 0x0e, 0x10, //
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 10,
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, //
            17, 0, 0, 0, 0x13, 0x88, 0x13, 0x89,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0,
          ]);
    });

    test('MAP request, IPv6 with a suggested external address', () {
      final r = pcpMapRequest(
          nonce: nonce,
          protocol: 'tcp',
          internalPort: 1,
          externalPort: 2,
          lifetime: 0,
          client: InternetAddress('2001:db8::5'),
          externalIp: InternetAddress('2001:db8::9'));
      expect(r.sublist(0, 8), [2, 1, 0, 0, 0, 0, 0, 0]);
      expect(r.sublist(8, 24), InternetAddress('2001:db8::5').rawAddress);
      expect(r[36], 6);
      expect(r.sublist(44), InternetAddress('2001:db8::9').rawAddress);
      final v6zero = pcpMapRequest(
          nonce: nonce,
          protocol: 'udp',
          internalPort: 1,
          externalPort: 2,
          lifetime: 1,
          client: InternetAddress('2001:db8::5'));
      expect(v6zero.sublist(44), List.filled(16, 0));
    });

    test('MAP response', () {
      final d = Uint8List(60);
      d.setAll(0, [2, 0x81, 0, 8, 0, 0, 0x1c, 0x20, 0, 0, 0, 7]);
      d.setRange(24, 36, nonce);
      d[36] = 17;
      d.setAll(40, [0x13, 0x88, 0x13, 0x89]);
      d.setAll(54, [0xff, 0xff, 203, 0, 113, 7]);
      final r = parsePcpResponse(d)!;
      expect(r.opcode, 1);
      expect(r.resultCode, 8);
      expect(r.lifetime, 7200);
      expect(r.epoch, 7);
      expect(r.nonce, nonce);
      expect(r.protocol, 17);
      expect(r.internalPort, 5000);
      expect(r.externalPort, 5001);
      expect(r.externalIp, '203.0.113.7');
      d.setRange(44, 60, InternetAddress('2001:db8::9').rawAddress);
      expect(parsePcpResponse(d)!.externalIp, '2001:db8::9');
    });

    test('ANNOUNCE response and short error replies', () {
      final d = Uint8List(24)
        ..[0] = 2
        ..[1] = 0x80
        ..[3] = 0;
      final r = parsePcpResponse(d)!;
      expect(r.opcode, 0);
      expect(r.nonce, isNull);
      final e = Uint8List(24)
        ..[0] = 2
        ..[1] = 0x81
        ..[3] = 3;
      expect(parsePcpResponse(e)!.nonce, isNull);
      expect(parsePcpResponse(e)!.resultCode, 3);
    });

    test('rejects requests, other versions and short packets', () {
      expect(parsePcpResponse(Uint8List(24)..[0] = 2), isNull); // R = 0
      expect(
          parsePcpResponse(Uint8List(24)
            ..[0] = 1
            ..[1] = 0x80),
          isNull);
      expect(
          parsePcpResponse(Uint8List(23)
            ..[0] = 2
            ..[1] = 0x80),
          isNull);
    });
  });

  group('addressKind / guessGateway', () {
    test('classifies', () {
      const table = {
        '203.0.113.7': 'public',
        '8.8.8.8': 'public',
        '100.64.0.1': 'cgnat',
        '100.127.255.255': 'cgnat',
        '100.63.255.255': 'public',
        '100.128.0.0': 'public',
        '10.1.2.3': 'private',
        '172.16.0.1': 'private',
        '172.31.255.255': 'private',
        '172.32.0.1': 'public',
        '172.15.0.1': 'public',
        '192.168.0.1': 'private',
        '192.169.0.1': 'public',
        '169.254.1.1': 'private',
        '127.0.0.1': 'loopback',
        '0.0.0.0': 'unspecified',
        '::': 'unspecified',
        '::1': 'loopback',
        'fd00::1': 'private',
        'fc00::1': 'private',
        'fe80::1': 'private',
        'fec0::1': 'public',
        '2001:db8::1': 'public',
        '::ffff:100.64.0.1': 'cgnat',
        'nope': 'invalid',
      };
      table.forEach((ip, kind) => expect(addressKind(ip), kind, reason: ip));
    });

    test('guesses x.y.z.1 of the first private IPv4 interface', () {
      final g = guessGateway(const [
        NetIf('127.0.0.1', v4: true, internal: true),
        NetIf('fe80::1', v4: false),
        NetIf('169.254.3.4', v4: true),
        NetIf('203.0.113.9', v4: true),
        NetIf('10.0.0.1', v4: true), // that is the gateway itself
        NetIf('192.168.7.42', v4: true),
      ])!;
      expect(g.$1.address, '192.168.7.1');
      expect(g.$2.address, '192.168.7.42');
      expect(guessGateway(const [NetIf('203.0.113.9', v4: true)]), isNull);
    });
  });

  /* ====================== Native backend e2e ====================== */

  test('IPv6 needs an explicit gateway; family must match', () {
    expect(() => NativePortMapper(const PortMapperOptions(family: 'ipv6')),
        throwsA(pmError('EPORTMAPNOGATEWAY')));
    expect(
        () => NativePortMapper(
            const PortMapperOptions(family: 'ipv4', gateway: '::1')),
        throwsA(pmError('EPORTMAPNOGATEWAY')));
    expect(
        () => NativePortMapper(const PortMapperOptions(
            family: 'ipv6', gateway: '::1', protocols: ['natpmp'])),
        throwsA(pmError('EPORTMAPNOGATEWAY')));
  });

  group('NativePortMapper against a fake gateway', () {
    late FakeGateway gw;
    NativePortMapper? mapper;
    tearDown(() async {
      await mapper?.close();
      mapper = null;
      gw.close();
    });

    test('NAT-PMP: start learns the external address, map, unmap', () async {
      gw = await FakeGateway.start('natpmp');
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      final info = await m.start();
      expect(info.via, 'natpmp');
      expect(info.externalIp, '203.0.113.7');
      expect(info.addressKind, 'public');
      expect(info.gateway, '127.0.0.1');
      expect(gw.requests.single, [0, 0]);

      gw.portDelta = 1;
      final r = await m
          .map(const PortMapRequest(
              internalPort: 5000, externalPort: 5000, lifetime: 600))
          .result;
      expect(r.via, 'natpmp');
      expect(r.externalIp, '203.0.113.7');
      expect(r.externalPort, 5001);
      expect(r.internalPort, 5000);
      expect(r.lifetime, 600);
      expect(r.addressKind, 'public');
      expect(
          gw.requests.last,
          natPmpMapRequest(
              protocol: 'udp',
              internalPort: 5000,
              externalPort: 5000,
              lifetime: 600));
      expect(m.mappingCount, 1);

      await m.unmap(5000);
      expect(gw.requests.last, [0, 1, 0, 0, 0x13, 0x88, 0, 0, 0, 0, 0, 0]);
      expect(m.mappingCount, 0);
      final n = gw.requests.length;
      await m.unmap(5000); // idempotent: nothing sent
      expect(gw.requests.length, n);
    });

    test('start is joinable and replays', () async {
      gw = await FakeGateway.start('natpmp');
      final m = mapper = nativeFor(gw);
      final a = m.start();
      final b = m.start();
      expect(identical(a, b), isTrue);
      await a;
      expect(identical(m.start(), a), isTrue);
    });

    test('PCP: ANNOUNCE, then MAP with the external address', () async {
      gw = await FakeGateway.start('pcp');
      final m = mapper = nativeFor(gw);
      final info = await m.start();
      expect(info.via, 'pcp');
      expect(info.externalIp, isNull);
      expect(info.addressKind, isNull);
      expect(
          gw.requests.single, pcpAnnounceRequest(InternetAddress('127.0.0.1')));

      final r = await m
          .map(const PortMapRequest(
              internalPort: 5000, externalPort: 5000, lifetime: 600))
          .result;
      expect(r.via, 'pcp');
      expect(r.externalIp, '203.0.113.7');
      expect(r.externalPort, 5000);
      expect(r.lifetime, 600);
      final req = gw.maps.single;
      expect(req.length, 60);
      expect(req[36], 17);
      expect(u16(req, 40), 5000);
      expect(u32(req, 4), 600);

      await m.unmap(5000);
      final del = gw.maps.last;
      expect(u32(del, 4), 0);
      expect(del.sublist(24, 36), req.sublist(24, 36)); // same nonce
      expect(u16(del, 40), 5000);
    });

    test('PCP to a NAT-PMP gateway falls back to NAT-PMP', () async {
      gw = await FakeGateway.start('natpmp');
      final m = mapper = nativeFor(gw);
      final info = await m.start();
      expect(info.via, 'natpmp');
      expect(info.externalIp, '203.0.113.7');
      expect(gw.requests[0][0], 2);
      expect(gw.requests[1], [0, 0]);
      expect(m.via, 'natpmp');
    });

    test('PCP only to a NAT-PMP gateway fails', () async {
      gw = await FakeGateway.start('natpmp');
      final m = mapper = nativeFor(gw, protocols: ['pcp']);
      await expectLater(m.start(), throwsA(pmError('EPORTMAPGATEWAY')));
    });

    test('a CGNAT external address is classified', () async {
      gw = await FakeGateway.start('natpmp')
        ..externalIp = '100.64.9.9';
      final m = mapper = nativeFor(gw);
      final info = await m.start();
      expect(info.addressKind, 'cgnat');
    });

    test('PCP renews at half-life with the same nonce and port', () async {
      gw = await FakeGateway.start('pcp')
        ..grantLifetime = 1
        ..portDelta = 7;
      final m = mapper = nativeFor(gw);
      final r = await m
          .map(const PortMapRequest(
              internalPort: 5000, externalPort: 5000, lifetime: 600))
          .result;
      expect(r.externalPort, 5007);
      expect(r.lifetime, 1);
      final sw = Stopwatch()..start();
      await waitFor(() => gw.maps.length >= 2);
      expect(sw.elapsedMilliseconds, inInclusiveRange(300, 900));
      final first = gw.maps[0];
      final renew = gw.maps[1];
      expect(renew.sublist(24, 36), first.sublist(24, 36));
      expect(u32(renew, 4), 600); // asks for the original lifetime again
      expect(u16(renew, 42), 5007); // and the port it was given
      expect(renew.sublist(56, 60), [203, 0, 113, 7]);

      await m.unmap(5000);
      final n = gw.maps.length;
      await Future<void>.delayed(const Duration(milliseconds: 800));
      expect(gw.maps.length, n); // no renewal after unmap
    });

    test('NAT-PMP renews at half-life', () async {
      gw = await FakeGateway.start('natpmp')
        ..grantLifetime = 1;
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      await m
          .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
          .result;
      await waitFor(() => gw.maps.length >= 2);
      expect(u16(gw.maps[1], 4), 5000);
      expect(u32(gw.maps[1], 8), 3600);
    });

    test('a failed renewal lets the mapping lapse', () async {
      gw = await FakeGateway.start('natpmp')
        ..grantLifetime = 1;
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      await m
          .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
          .result;
      gw.mapResult = 4;
      await waitFor(() => m.mappingCount == 0);
    });

    test('NAT-PMP error result codes', () async {
      gw = await FakeGateway.start('natpmp')
        ..mapResult = 2;
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      final f = m
          .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
          .result;
      await expectLater(
          f,
          throwsA(pmError('EPORTMAPGATEWAY')
              .having((e) => e.resultCode, 'resultCode', 2)
              .having((e) => e.message, 'message',
                  'NAT-PMP: Not Authorized/Refused (2)')));
      expect(m.mappingCount, 0);
    });

    test('NAT-PMP start error (no external address yet)', () async {
      gw = await FakeGateway.start('natpmp')
        ..startResult = 3;
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      await expectLater(
          m.start(),
          throwsA(pmError('EPORTMAPGATEWAY')
              .having((e) => e.resultCode, 'resultCode', 3)));
    });

    test('PCP ignores a reply with another nonce', () async {
      gw = await FakeGateway.start('pcp')
        ..corruptNonce = true;
      final m = mapper = nativeFor(gw);
      final op =
          m.map(const PortMapRequest(internalPort: 5000, externalPort: 5000));
      final res = expectLater(op.result, throwsA(pmError('EPORTMAPCANCELLED')));
      await waitFor(() => gw.maps.length >= 2); // answered, yet retransmitted
      op.cancel();
      await res;
      expect(m.mappingCount, 0);
    });

    test('mapping a mapped port again suggests what was assigned', () async {
      gw = await FakeGateway.start('pcp')
        ..portDelta = 7;
      final m = mapper = nativeFor(gw);
      await m
          .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
          .result;
      gw.portDelta = 0;
      final r = await m
          .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
          .result;
      expect(r.externalPort, 5007);
      expect(u16(gw.maps[1], 42), 5007);
      expect(gw.maps[1].sublist(24, 36), gw.maps[0].sublist(24, 36));
      expect(m.mappingCount, 1);
    });

    test('PCP error result codes', () async {
      gw = await FakeGateway.start('pcp')
        ..mapResult = 2;
      final m = mapper = nativeFor(gw);
      await expectLater(
          m
              .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
              .result,
          throwsA(pmError('EPORTMAPGATEWAY')
              .having((e) => e.message, 'message', 'PCP: NOT_AUTHORIZED (2)')));
    });

    test('PCP ANNOUNCE error fails start', () async {
      gw = await FakeGateway.start('pcp')
        ..startResult = 1;
      final m = mapper = nativeFor(gw);
      await expectLater(
          m.start(),
          throwsA(pmError('EPORTMAPGATEWAY')
              .having((e) => e.resultCode, 'resultCode', 1)));
    });

    test('a silent gateway fails start at negotiateTimeout', () async {
      gw = await FakeGateway.start('silent');
      final m =
          mapper = nativeFor(gw, negotiate: const Duration(milliseconds: 400));
      final sw = Stopwatch()..start();
      await expectLater(m.start(), throwsA(pmError('EPORTMAPNOGATEWAY')));
      expect(sw.elapsedMilliseconds, greaterThanOrEqualTo(350));
      // PCP retransmits: 0, 250 ms.
      expect(gw.requests.length, 2);
      expect(gw.requests.every((r) => r[0] == 2), isTrue);
    });

    test('NAT-PMP retransmits a lost request after 250 ms', () async {
      gw = await FakeGateway.start('natpmp')
        ..dropFirst = 2;
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      final sw = Stopwatch()..start();
      await m.start();
      // Sends at 0, 250, 750 ms.
      expect(sw.elapsedMilliseconds, greaterThanOrEqualTo(700));
      expect(gw.requests, hasLength(3));
    });

    test('a cancelled map fails and sends a delete', () async {
      gw = await FakeGateway.start('pcp');
      final m = mapper = nativeFor(gw);
      await m.start();
      gw.mode = 'silent';
      final op =
          m.map(const PortMapRequest(internalPort: 5000, externalPort: 5000));
      await waitFor(() => gw.maps.isNotEmpty);
      op.cancel('budget');
      await expectLater(op.result, throwsA(pmError('EPORTMAPCANCELLED')));
      await waitFor(() => gw.maps.length == 2);
      expect(u32(gw.maps[1], 4), 0);
      expect(gw.maps[1].sublist(24, 36), gw.maps[0].sublist(24, 36));
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(gw.maps, hasLength(2)); // no more retransmissions
      expect(m.mappingCount, 0);
    });

    test('unmap during an in-flight map cancels it', () async {
      gw = await FakeGateway.start('natpmp');
      final m = mapper = nativeFor(gw, protocols: ['natpmp']);
      await m.start();
      gw.mode = 'silent';
      final op =
          m.map(const PortMapRequest(internalPort: 5000, externalPort: 5000));
      await waitFor(() => gw.maps.isNotEmpty);
      gw.mode = 'natpmp';
      final res = expectLater(op.result, throwsA(pmError('EPORTMAPCANCELLED')));
      await m.unmap(5000);
      await res;
      expect(u32(gw.maps.last, 8), 0);
    });

    test('close deletes what is left, then refuses', () async {
      gw = await FakeGateway.start('pcp');
      final m = nativeFor(gw);
      await m
          .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
          .result;
      await m
          .map(const PortMapRequest(internalPort: 5002, externalPort: 5002))
          .result;
      await m.close();
      final deletes =
          gw.maps.where((r) => u32(r, 4) == 0).map((r) => u16(r, 40));
      expect(deletes.toSet(), {5000, 5002});
      expect(m.mappingCount, 0);
      await expectLater(m.start(), throwsA(pmError('EPORTMAPCLOSED')));
      await expectLater(m.unmap(5000), throwsA(pmError('EPORTMAPCLOSED')));
      await expectLater(
          m
              .map(const PortMapRequest(internalPort: 5000, externalPort: 5000))
              .result,
          throwsA(pmError('EPORTMAPCLOSED')));
      await m.close();
    });

    test('ignores replies from anywhere but the gateway', () async {
      gw = await FakeGateway.start('silent');
      final m = mapper = nativeFor(gw,
          protocols: ['natpmp'], negotiate: const Duration(milliseconds: 600));
      final f = m.start();
      await waitFor(() => gw.requests.isNotEmpty);
      final other =
          await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      // Same reply, wrong source port.
      final ourPort = gw.lastFrom!;
      other.send([0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 7],
          InternetAddress.loopbackIPv4, ourPort);
      await expectLater(f, throwsA(pmError('EPORTMAPNOGATEWAY')));
      other.close();
    });

    test('adapter + backend: map through the shared handle', () async {
      gw = await FakeGateway.start('natpmp');
      final m = nativeFor(gw);
      final h = await acquirePortMapper(instance: m);
      final r = await h.mapPort(5000);
      expect(r.externalIp, '203.0.113.7');
      expect(r.externalPort, 5000);
      expect(r.via, 'natpmp');
      await h.release();
      await waitFor(() => u32(gw.maps.last, 8) == 0);
      expect(m.mappingCount, 0);
      await m.close();
    });

    test('adapter + backend: a CGNAT gateway is refused', () async {
      gw = await FakeGateway.start('natpmp')
        ..externalIp = '100.64.0.5';
      final m = mapper = nativeFor(gw);
      final h = await acquirePortMapper(instance: m);
      await expectLater(h.mapPort(5000), throwsA(pmError('EPORTMAPCGNAT')));
      expect(gw.maps, isEmpty);
      await h.release();
    });

    test('adapter + backend: a PCP mapping on a CGNAT address is removed',
        () async {
      gw = await FakeGateway.start('pcp')
        ..externalIp = '100.64.0.5';
      final m = mapper = nativeFor(gw);
      final h = await acquirePortMapper(instance: m);
      await expectLater(h.mapPort(5000), throwsA(pmError('EPORTMAPCGNAT')));
      await waitFor(() => gw.maps.length == 2);
      expect(u32(gw.maps[1], 4), 0);
      await h.release();
    });

    test('adapter + backend: the budget cancels a silent map', () async {
      gw = await FakeGateway.start('natpmp');
      final m = mapper = nativeFor(gw);
      final h = await acquirePortMapper(
          instance: m, timeout: const Duration(milliseconds: 600));
      await m.start();
      gw.mode = 'silent';
      await expectLater(h.mapPort(5000), throwsA(pmError('EPORTMAPBUDGET')));
      // 0, 250 ms, then cancelled: a delete, and nothing more.
      await Future<void>.delayed(const Duration(milliseconds: 1200));
      final maps = gw.maps;
      expect(maps.length, 3);
      expect(u32(maps.last, 8), 0);
      await h.release();
    });
  });
}

class _ThrowingUnmap extends FakeMapper {
  @override
  Future<void> unmap(int internalPort, {String protocol = 'udp'}) async {
    unmaps.add(internalPort);
    throw StateError('gateway gone');
  }
}
