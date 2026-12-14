import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

void main() {
  group('ICMP for a failed relay send (RFC 8656 §11.5)', () {
    test('ICMPv4 Destination Unreachable codes', () {
      expect(icmpForErrorCode('ECONNREFUSED', false),
          const IcmpValue(type: 3, code: 3));
      expect(icmpForErrorCode('EHOSTUNREACH', false),
          const IcmpValue(type: 3, code: 1));
      expect(icmpForErrorCode('ENETUNREACH', false),
          const IcmpValue(type: 3, code: 0));
      expect(icmpForErrorCode('EMSGSIZE', false),
          const IcmpValue(type: 3, code: 4));
    });

    test('ICMPv6 (RFC 4443) has its own types and codes', () {
      expect(icmpForErrorCode('ECONNREFUSED', true),
          const IcmpValue(type: 1, code: 4));
      expect(icmpForErrorCode('EHOSTUNREACH', true),
          const IcmpValue(type: 1, code: 3));
      expect(icmpForErrorCode('ENETUNREACH', true),
          const IcmpValue(type: 1, code: 0));
      expect(icmpForErrorCode('EMSGSIZE', true),
          const IcmpValue(type: 2, code: 0));
    });

    test('anything else is not an ICMP condition', () {
      expect(icmpForErrorCode('EACCES', false), isNull);
      expect(icmpForErrorCode(null, true), isNull);
    });
  });

  group('socket buffer sizes', () {
    test('null: 4 MB; 0 or false: the OS default; else positive ints', () {
      expect(checkedSocketBufferSize(null), 4 << 20);
      expect(checkedSocketBufferSize(0), 0);
      expect(checkedSocketBufferSize(false), 0);
      expect(checkedSocketBufferSize(65536), 65536);
      expect(checkedSocketBufferSize(0x7fffffff), 0x7fffffff);
      for (final bad in [-1, 0x80000000, 1.5, '1', true]) {
        expect(() => checkedSocketBufferSize(bad, 'x'), throwsRangeError,
            reason: '$bad');
      }
    });

    test('applied to a socket', () async {
      final s = await RawDatagramSocket.bind('127.0.0.1', 0);
      addTearDown(s.close);
      final before = receiveBufferSize(s);
      applySocketBufferSize(s, 0);
      expect(receiveBufferSize(s), before);
      applySocketBufferSize(s, 96 * 1024);
      final after = receiveBufferSize(s);
      if (after != null) expect(after, greaterThanOrEqualTo(96 * 1024));
    });
  });

  group('DatagramSender', () {
    test('a refused send is retried, in order', () async {
      final sock = _RefusingSocket(refuse: 3);
      final s = DatagramSender(sock);
      final errs = <Object>[];
      for (var i = 0; i < 5; i++) {
        s.send([i], InternetAddress.loopbackIPv4, 9, errs.add);
      }
      expect(sock.sent, isEmpty);
      expect(s.queued, 5);
      while (s.queued > 0) {
        await Future<void>.delayed(const Duration(milliseconds: 2));
      }
      expect(sock.sent, [
        [0],
        [1],
        [2],
        [3],
        [4]
      ]);
      expect(errs, isEmpty);
    });

    test('past maxQueued datagrams are dropped and counted', () {
      final sock = _RefusingSocket(refuse: 1000);
      final s = DatagramSender(sock, maxQueued: 2);
      for (var i = 0; i < 5; i++) {
        s.send([i], InternetAddress.loopbackIPv4, 9);
      }
      expect(s.queued, 2);
      expect(s.dropped, 3);
      s.close();
      expect(s.queued, 0);
    });

    test('a send that throws while retrying does not stall the rest', () async {
      final sock = _RefusingSocket(refuse: 1, throwOnce: 1);
      final s = DatagramSender(sock);
      final errs = <Object>[];
      for (var i = 0; i < 3; i++) {
        s.send([i], InternetAddress.loopbackIPv4, 9, errs.add);
      }
      final end = DateTime.now().add(const Duration(seconds: 2));
      while (s.queued > 0 && DateTime.now().isBefore(end)) {
        await Future<void>.delayed(const Duration(milliseconds: 2));
      }
      expect(errs, hasLength(1));
      expect(sock.sent, [
        [1],
        [2]
      ]);
    });

    test('a send that throws goes to onError, not the next datagram', () {
      final sock = _RefusingSocket(refuse: 0, throws: true);
      final s = DatagramSender(sock);
      final errs = <Object>[];
      s.send([1], InternetAddress.loopbackIPv4, 9, errs.add);
      expect(errs, hasLength(1));
      expect(s.queued, 0);
    });
  });

  group('net helpers', () {
    test("Node's text forms and checks", () {
      expect(ipText(InternetAddress('::FFFF:1.2.3.4')), '::ffff:1.2.3.4');
      expect(ipText(InternetAddress('2001:DB8:0:0:0:0:0:1')), '2001:db8::1');
      expect(isIP('1.2.3.4'), 4);
      expect(isIP('::1'), 6);
      expect(isIP('1.2.3'), 0);
      expect(isIP(null), 0);
      expect(unmapIPv4('::ffff:1.2.3.4'), '1.2.3.4');
      expect(unmapIPv4('::ffff:abcd'), '::ffff:abcd');
      expect(unmapIPv4('1.2.3.4'), '1.2.3.4');
    });
  });

  group('standalone server-side socket', () {
    // A TurnSocket with no Server: the client Session wired to it directly.
    (Session, TurnSocket) pair({TurnSocketOptions? o}) {
      final client = Session();
      late TurnSocket sock;
      sock = TurnSocket(o ??
          TurnSocketOptions(
              isServer: true,
              source: StunAddress('127.0.0.1', 1),
              relayIp: '127.0.0.1',
              allowLoopback: true,
              send: (b) => client.message(b)));
      client.on('message', (Uint8List b) => sock.feed(b));
      addTearDown(sock.close);
      return (client, sock);
    }

    test('owns its reservations: closed with it', () async {
      final (c, sock) = pair();
      final ok = <StunMessage>[];
      c.on('allocate:success', (StunMessage m) => ok.add(m));
      c.allocate(evenPort: const EvenPort(reserve: true));
      while (ok.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      final relayed =
          ok.single.getAttribute(StunAttr.xorRelayedAddress) as StunAddress;
      expect(ok.single.has(StunAttr.reservationToken), isTrue);
      sock.close();
      (await RawDatagramSocket.bind('127.0.0.1', relayed.port + 1,
              reuseAddress: false))
          .close();
    });

    test("'allocate:expired' only for an announced allocation", () async {
      final (c, sock) = pair();
      final events = <String>[];
      sock.on('allocate', (Allocation _) => events.add('allocate'));
      sock.on('allocate:expired', (Allocation _) => events.add('expired'));
      c.allocate();
      // Closed before the relay port is bound.
      sock.close();
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(events, isEmpty);
      expect(sock.getRelayAddress(), isNull);
    });

    test('CHANGE-REQUEST is answered through secondarySend', () {
      final sent = <(Uint8List, ChangeRequest)>[];
      final client = Session();
      final sock = TurnSocket(TurnSocketOptions(
          isServer: true,
          source: StunAddress('127.0.0.1', 1),
          secondaryAddress: StunAddress('127.0.0.2', 3479),
          send: client.message,
          secondarySend: (b, ch) => sent.add((b, ch))));
      addTearDown(sock.close);
      client.on('message', (Uint8List b) => sock.feed(b));
      client.binding([
        const StunAttribute(
            StunAttr.changeRequest, ChangeRequest(changePort: true))
      ]);
      final (buf, change) = sent.single;
      expect(change.changePort, isTrue);
      final m = decodeMessage(buf)!;
      expect(m.cls, StunClass.success);
      expect(m.has(StunAttr.xorMappedAddress), isTrue);
    });
  });
}

class _RefusingSocket implements RawDatagramSocket {
  int refuse;
  final bool throws;
  int throwOnce;
  final sent = <List<int>>[];
  _RefusingSocket(
      {required this.refuse, this.throws = false, this.throwOnce = 0});

  @override
  int send(List<int> buffer, InternetAddress address, int port) {
    if (throws) throw const SocketException('unreachable');
    if (refuse > 0) {
      refuse--;
      return 0;
    }
    if (throwOnce > 0) {
      throwOnce--;
      throw const SocketException('reset');
    }
    sent.add(buffer);
    return buffer.length;
  }

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}
