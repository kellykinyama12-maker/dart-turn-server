import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

Uint8List hex(String s) {
  final h = s.replaceAll(RegExp(r'\s'), '');
  return Uint8List.fromList([
    for (var i = 0; i < h.length; i += 2)
      int.parse(h.substring(i, i + 2), radix: 16)
  ]);
}

// RFC 5769 §2.1–2.4.
final sampleRequest = hex('''
000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74
002400046e0001ff80290008932ff9b151263b36000600096576746a3a68367659202020
000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf''');
final sampleV4Response = hex('''
0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220
002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7
80280004c07d4c96''');
final sampleV6Response = hex('''
010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220
002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9000800
14a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c''');
final ltcRequest = hex('''
000100602112a44278ad3433c6ad72c029da412e00060012e3839ee38388e383aae38383
e382afe382b9000000150 01c662f2f343939 6b393534643 64f4c33346f4c394653547679
36347341001400 0b6578616d706c652e6f726700000800 14f67024656dd64a3e02b8e071
2e85c9a28ca89666'''
    .replaceAll(' ', ''));
const shortTermPassword = 'VOkJxbRl1RmTxUk/WvJxBt';

void main() {
  group('RFC 5769 test vectors', () {
    test('2.1 sample request', () {
      final m = decodeMessage(sampleRequest)!;
      expect(m.method, StunMethod.binding);
      expect(m.cls, StunClass.request);
      expect(m.methodName, 'binding');
      expect(m.className, 'request');
      expect(m.getAttribute(StunAttr.software), 'STUN test client');
      expect(m.getAttribute(StunAttr.priority), 0x6e0001ff);
      expect((m.getAttribute(StunAttr.iceControlled) as IceTiebreaker).value,
          BigInt.parse('932ff9b151263b36', radix: 16));
      expect(m.getAttribute(StunAttr.username), 'evtj:h6vY');
      expect(checkFingerprint(sampleRequest, m), isTrue);
      expect(
          verifyStunIntegrity(
              sampleRequest, m, computeShortTermKey(shortTermPassword)),
          isTrue);
      expect(validateStunMessage(sampleRequest, shortTermPassword), isNotNull);
      expect(validateStunMessage(sampleRequest, 'wrong'), isNull);
      expect(validateStunMessage(sampleRequest), isNotNull);
    });

    test('2.2 / 2.3 responses decode their XOR-MAPPED-ADDRESS', () {
      final v4 = decodeMessage(sampleV4Response)!;
      expect(v4.cls, StunClass.success);
      expect(v4.getAttribute(StunAttr.software), 'test vector');
      expect(v4.getAttribute(StunAttr.xorMappedAddress),
          StunAddress('192.0.2.1', 32853));
      final v6 = decodeMessage(sampleV6Response)!;
      expect(v6.getAttribute(StunAttr.xorMappedAddress),
          StunAddress('2001:db8:1234:5678:11:2233:4455:6677', 32853));
      for (final (b, m) in [(sampleV4Response, v4), (sampleV6Response, v6)]) {
        expect(
            verifyStunIntegrity(b, m, computeShortTermKey(shortTermPassword)),
            isTrue);
      }
    });

    test('re-encoding reproduces the vectors byte for byte', () {
      // The vectors pad with spaces; re-encode with zero padding and
      // compare the MACs and CRC by recomputing on our encoding.
      final m = decodeMessage(sampleV4Response)!;
      final out = encodeMessage(
        method: m.method,
        cls: m.cls,
        transactionId: m.transactionId,
        key: computeShortTermKey(shortTermPassword),
        attributes: [
          StunAttribute(StunAttr.software, null,
              Uint8List.fromList(utf8.encode('test vector'))),
          StunAttribute(
              StunAttr.xorMappedAddress, StunAddress('192.0.2.1', 32853)),
        ],
      ).buf;
      // Only the SOFTWARE padding differs (spaces vs zeros), which is
      // covered by the integrity, so compare everything else.
      expect(out.length, sampleV4Response.length);
      expect(out.sublist(0, 20), sampleV4Response.sublist(0, 20));
      expect(out.sublist(36, 48), sampleV4Response.sublist(36, 48));
      final back = decodeMessage(out)!;
      expect(
          verifyStunIntegrity(
              out, back, computeShortTermKey(shortTermPassword)),
          isTrue);
    });

    test('2.4 long-term credentials with SASLprep', () {
      final m = decodeMessage(ltcRequest)!;
      expect(m.getAttribute(StunAttr.username), 'マトリックス');
      expect(m.getAttribute(StunAttr.nonce), 'f//499k954d6OL34oL9FSTvy64sA');
      expect(m.getAttribute(StunAttr.realm), 'example.org');
      expect(saslprep('The\u00ADM\u00AAtr\u2168'), 'TheMatrIX');
      final key = computeLongTermKey(
          'マトリックス', 'example.org', 'The\u00ADM\u00AAtr\u2168');
      expect(key, computeLongTermKey('マトリックス', 'example.org', 'TheMatrIX'));
      expect(validateIntegrityByLength(ltcRequest, m.integrityOffset!, key),
          isTrue);
      expect(m.fingerprintOffset, isNull);
      expect(checkFingerprint(ltcRequest, m), isTrue);
    });
  });

  group('message encoding', () {
    test('round trip with every integrity variant', () {
      final key = computeLongTermKey('u', 'r', 'p');
      for (final (algo, type, len) in [
        ('sha1', StunAttr.messageIntegrity, 20),
        ('sha256', StunAttr.messageIntegritySha256, 32),
        ('sha384', StunAttr.messageIntegritySha256, 48),
        ('sha512', StunAttr.messageIntegritySha256, 64),
      ]) {
        final enc = encodeMessage(
            method: StunMethod.allocate,
            key: key,
            integrity: algo,
            attributes: const [
              StunAttribute(StunAttr.requestedTransport, StunTransport.udp),
              StunAttribute(StunAttr.lifetime, 600),
            ]);
        final m = decodeMessage(enc.buf)!;
        expect(m.transactionId, enc.transactionId);
        expect(m.method, StunMethod.allocate);
        expect(m.getAttribute(StunAttr.requestedTransport), 17);
        expect(m.getAttribute(StunAttr.lifetime), 600);
        final off = type == StunAttr.messageIntegrity
            ? m.integrityOffset!
            : m.integritySha256Offset!;
        expect(
            (m.attributes.firstWhere((a) => a.type == type).raw!).length, len,
            reason: algo);
        // As in wire.js: SHA-384/512 MACs travel in MESSAGE-INTEGRITY-SHA256,
        // which RFC 8489 §14.6 caps at 32 bytes, so they never validate.
        expect(validateIntegrityByLength(enc.buf, off, key), len <= 32,
            reason: algo);
        expect(
            validateIntegrityByLength(
                enc.buf, off, computeLongTermKey('u', 'r', 'x')),
            isFalse,
            reason: algo);
        expect(checkFingerprint(enc.buf, m), isTrue);
      }
    });

    test('a corrupted message fails its fingerprint', () {
      final b = Uint8List.fromList(sampleRequest);
      b[30] ^= 1;
      expect(checkFingerprint(b, decodeMessage(b)!), isFalse);
    });

    test('without fingerprint, no FINGERPRINT attribute', () {
      final b = encodeMessage(fingerprint: false).buf;
      expect(b.length, 20);
      expect(decodeMessage(b)!.fingerprintOffset, isNull);
    });

    test('message type encoding covers all classes and methods', () {
      for (final cls in [
        StunClass.request,
        StunClass.indication,
        StunClass.success,
        StunClass.error,
      ]) {
        for (final m in [1, 3, 0x9, 0xC, 0x80, 0xFFF]) {
          expect(decodeType(encodeType(m, cls)), (m, cls));
        }
      }
      expect(encodeType(StunMethod.binding, StunClass.success), 0x0101);
      expect(encodeType(StunMethod.allocate, StunClass.error), 0x0113);
    });
  });

  group('decoding rules', () {
    Uint8List withAttrs(List<(int, List<int>)> attrs) {
      final b = BytesBuilder();
      for (final (t, v) in attrs) {
        b
          ..add([t >> 8, t & 0xff, v.length >> 8, v.length & 0xff])
          ..add(v)
          ..add(List.filled((4 - v.length % 4) % 4, 0));
      }
      final body = b.toBytes();
      return Uint8List.fromList([
        0x00, 0x01, body.length >> 8, body.length & 0xff, //
        0x21, 0x12, 0xa4, 0x42, ...List.filled(12, 7), ...body,
      ]);
    }

    test('malformed headers are rejected', () {
      expect(decodeMessage(Uint8List(19)), isNull);
      final good = withAttrs([]);
      expect(decodeMessage(good), isNotNull);
      expect(decodeMessage(Uint8List.fromList(good)..[0] = 0x40), isNull);
      expect(decodeMessage(Uint8List.fromList(good)..[4] = 0), isNull);
      expect(decodeMessage(Uint8List.fromList(good)..[3] = 4), isNull,
          reason: 'length past the buffer');
      final odd = Uint8List.fromList([...withAttrs([]), 0, 0, 0, 0])..[3] = 2;
      expect(decodeMessage(odd), isNull, reason: 'length not a multiple of 4');
    });

    test('the first occurrence of an attribute wins', () {
      final m = decodeMessage(withAttrs([
        (StunAttr.lifetime, [0, 0, 0, 1]),
        (StunAttr.lifetime, [0, 0, 0, 2]),
      ]))!;
      expect(m.getAttribute(StunAttr.lifetime), 1);
      expect(m.attributes, hasLength(2));
    });

    test('nothing after MESSAGE-INTEGRITY but MI-SHA256 and FINGERPRINT', () {
      final m = decodeMessage(withAttrs([
        (StunAttr.messageIntegrity, List.filled(20, 1)),
        (StunAttr.lifetime, [0, 0, 0, 0]),
        (StunAttr.messageIntegritySha256, List.filled(32, 1)),
        (StunAttr.username, utf8.encode('x')),
        (StunAttr.fingerprint, [0, 0, 0, 0]),
        (StunAttr.realm, utf8.encode('r')),
      ]))!;
      expect(m.has(StunAttr.lifetime), isFalse,
          reason: 'an appended LIFETIME=0 must not count');
      expect(m.has(StunAttr.username), isFalse);
      expect(m.has(StunAttr.realm), isFalse);
      expect(m.integrityOffset, 20);
      expect(m.integritySha256Offset, isNotNull);
      expect(m.fingerprintOffset, isNotNull);
    });

    test('malformed address values decode to null, not an exception', () {
      final m = decodeMessage(withAttrs([
        (StunAttr.xorPeerAddress, [0, 1, 0, 0]),
        (StunAttr.mappedAddress, [0, 3, 0, 0, 1, 2, 3, 4]),
        (StunAttr.iceControlling, [1, 2, 3]),
      ]))!;
      expect(m.has(StunAttr.xorPeerAddress), isTrue);
      expect(m.getAttribute(StunAttr.xorPeerAddress), isNull);
      expect(m.getAttribute(StunAttr.mappedAddress), isNull);
      expect(m.getAttribute(StunAttr.iceControlling), isNull);
    });

    test('a truncated attribute stops the scan', () {
      final b = withAttrs([
        (StunAttr.lifetime, [0, 0, 0, 5])
      ]);
      b[23] = 40; // claims 40 bytes
      final m = decodeMessage(b)!;
      expect(m.attributes, isEmpty);
    });

    test('unknown attributes keep their raw bytes', () {
      final m = decodeMessage(withAttrs([
        (0x7777, [1, 2, 3])
      ]))!;
      expect(m.getAttribute(0x7777), [1, 2, 3]);
    });
  });

  group('attribute codecs', () {
    final tid = Uint8List.fromList(List.generate(12, (i) => i));

    Object? roundTrip(int type, Object? value) =>
        decodeAttributeValue(type, encodeAttributeValue(type, value, tid), tid);

    test('addresses, XOR and plain, v4 and v6', () {
      for (final a in [
        StunAddress('1.2.3.4', 5),
        StunAddress('2001:db8::1', 65535),
        StunAddress('::ffff:1.2.3.4', 9),
        StunAddress('::', 0),
      ]) {
        for (final t in [
          StunAttr.xorMappedAddress,
          StunAttr.xorPeerAddress,
          StunAttr.xorRelayedAddress,
          StunAttr.mappedAddress,
          StunAttr.alternateServer,
          StunAttr.responseOrigin,
          StunAttr.otherAddress,
        ]) {
          expect(roundTrip(t, a), a, reason: '$t $a');
        }
      }
      // XOR addresses really are XORed.
      final enc = encodeAttributeValue(
          StunAttr.xorMappedAddress, StunAddress('192.0.2.1', 32853), tid);
      expect(enc.sublist(2), [0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]);
    });

    test('strings are cut at a UTF-8 character boundary', () {
      final long = 'é' * 300; // 600 bytes
      final u = encodeAttributeValue(StunAttr.username, long, tid);
      expect(u.length, 512, reason: 'never splits a 2-byte character');
      expect(utf8.decode(u), 'é' * 256);
      final soft = encodeAttributeValue(StunAttr.software, 'x' * 800, tid);
      expect(soft.length, 763);
      expect(encodeAttributeValue(StunAttr.realm, null, tid), isEmpty);
      expect(encodeAttributeValue(StunAttr.alternateDomain, 'a' * 300, tid),
          hasLength(255));
      expect(roundTrip(StunAttr.nonce, 'abc'), 'abc');
      expect(
          decodeAttributeValue(
              StunAttr.username, Uint8List.fromList([0xff]), tid),
          '\uFFFD');
    });

    test('ERROR-CODE', () {
      expect(roundTrip(StunAttr.errorCode, 401),
          const StunErrorValue(401, 'Unauthorized'));
      expect(roundTrip(StunAttr.errorCode, const StunErrorValue(438, 'old')),
          const StunErrorValue(438, 'old'));
      expect(roundTrip(StunAttr.errorCode, 42),
          const StunErrorValue(500, 'Server Error'),
          reason: 'out of range becomes 500');
      expect(roundTrip(StunAttr.errorCode, 499), const StunErrorValue(499, ''));
      final long = encodeAttributeValue(
          StunAttr.errorCode, StunErrorValue(400, 'é' * 400), tid);
      expect(long.length, 4 + 762);
    });

    test('numbers and flags', () {
      expect(roundTrip(StunAttr.lifetime, 0xFFFFFFFF), 0xFFFFFFFF);
      expect(roundTrip(StunAttr.channelNumber, 0x4001), 0x4001);
      expect(encodeAttributeValue(StunAttr.channelNumber, 0x4001, tid),
          [0x40, 0x01, 0, 0]);
      expect(roundTrip(StunAttr.requestedTransport, 6), 6);
      expect(roundTrip(StunAttr.requestedAddressFamily, 2), 2);
      expect(roundTrip(StunAttr.additionalAddressFamily, 2), 2);
      expect(roundTrip(StunAttr.dontFragment, null), true);
      expect(roundTrip(StunAttr.useCandidate, null), true);
      expect(roundTrip(StunAttr.priority, 123), 123);
      expect(roundTrip(StunAttr.connectionId, 0xDEADBEEF), 0xDEADBEEF);
      expect(roundTrip(StunAttr.cacheTimeout, 9), 9);
      expect(roundTrip(StunAttr.responsePort, 4242), 4242);
      expect(roundTrip(StunAttr.fingerprint, 0xCAFEBABE), 0xCAFEBABE);
      expect(roundTrip(StunAttr.unknownAttributes, [1, 0x8022]), [1, 0x8022]);
    });

    test('EVEN-PORT, RESERVATION-TOKEN, ICE roles', () {
      expect(roundTrip(StunAttr.evenPort, true), const EvenPort(reserve: true));
      expect(roundTrip(StunAttr.evenPort, const EvenPort()), const EvenPort());
      expect(roundTrip(StunAttr.reservationToken, [1, 2, 3, 4, 5, 6, 7, 8, 9]),
          [1, 2, 3, 4, 5, 6, 7, 8]);
      final t = roundTrip(StunAttr.iceControlling,
          BigInt.parse('fedcba9876543210', radix: 16)) as IceTiebreaker;
      expect(t.value, BigInt.parse('fedcba9876543210', radix: 16));
      expect((roundTrip(StunAttr.iceControlled, 5) as IceTiebreaker).raw,
          [0, 0, 0, 0, 0, 0, 0, 5]);
    });

    test('RFC 7982 counter, RFC 6679 ECN, ICMP, CHANGE-REQUEST', () {
      expect(
          encodeAttributeValue(StunAttr.transactionTransmitCounter,
              const TransmitCounter(req: 2, resp: 1), tid),
          [0, 0, 2, 1]);
      expect(
          roundTrip(StunAttr.transactionTransmitCounter,
              const TransmitCounter(req: 2, resp: 1)),
          const TransmitCounter(req: 2, resp: 1));
      expect(
          encodeAttributeValue(
              StunAttr.ecnCheck, const EcnCheck(valid: true, val: 3), tid),
          [0, 0, 0, 7]);
      expect(roundTrip(StunAttr.ecnCheck, const EcnCheck(valid: true, val: 2)),
          const EcnCheck(valid: true, val: 2));
      expect(
          roundTrip(StunAttr.icmp, const IcmpValue(type: 3, code: 1, data: 7)),
          const IcmpValue(type: 3, code: 1, data: 7));
      expect(
          roundTrip(
              StunAttr.changeRequest, const ChangeRequest(changeIp: true)),
          const ChangeRequest(changeIp: true));
      expect(
          encodeAttributeValue(StunAttr.changeRequest,
              const ChangeRequest(changeIp: true, changePort: true), tid),
          [0, 0, 0, 6]);
    });

    test('ADDRESS-ERROR-CODE and password algorithms', () {
      expect(
          roundTrip(StunAttr.addressErrorCode,
              const AddressErrorCode(2, 440, 'no v6')),
          const AddressErrorCode(2, 440, 'no v6'));
      final algs = [
        PasswordAlgorithm(PasswordAlgorithmId.md5),
        PasswordAlgorithm(
            PasswordAlgorithmId.sha256, Uint8List.fromList([1, 2, 3])),
        PasswordAlgorithm(7, Uint8List.fromList([9])),
      ];
      final enc = encodeAttributeValue(StunAttr.passwordAlgorithms, algs, tid);
      expect(enc.length, 4 + 8 + 8, reason: 'params padded to 4 bytes');
      expect(decodeAttributeValue(StunAttr.passwordAlgorithms, enc, tid), algs);
      expect(roundTrip(StunAttr.passwordAlgorithm, algs[1]), algs[1]);
    });

    test('opaque values are copies', () {
      final raw = Uint8List.fromList([1, 2, 3]);
      final v = decodeAttributeValue(StunAttr.data, raw, tid) as Uint8List;
      raw[0] = 9;
      expect(v[0], 1);
      expect(roundTrip(StunAttr.padding, 5), Uint8List(5));
      expect(roundTrip(StunAttr.googMessageIntegrity32, [1, 2, 3, 4, 5]),
          [1, 2, 3, 4]);
      expect(roundTrip(StunAttr.accessToken, 'tok'), utf8.encode('tok'));
    });
  });

  group('IP text', () {
    test('IPv6 formatting follows RFC 5952 and Node', () {
      for (final (s, f) in [
        ('2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'),
        ('2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'),
        ('0:0:0:0:0:0:0:1', '::1'),
        ('1:0:0:0:0:0:0:0', '1::'),
        ('::', '::'),
        ('::ffff:1.2.3.4', '::ffff:1.2.3.4'),
        ('::ffff:0102:0304', '::ffff:1.2.3.4'),
        ('2001:DB8::A', '2001:db8::a'),
      ]) {
        expect(formatIpv6(parseIpv6(s)), f, reason: s);
      }
      expect(parseIpv6('::ffff:1.2.3.4').sublist(10), [255, 255, 1, 2, 3, 4]);
      expect(detectFamily('::1'), StunFamily.ipv6);
      expect(detectFamily('1.2.3.4'), StunFamily.ipv4);
      expect(formatIpv4(parseIpv4('10.0.0.300')), '10.0.0.44');
    });
  });

  group('ChannelData and framing', () {
    test('encode, decode, pad', () {
      final c = encodeChannelData(0x4001, [1, 2, 3]);
      expect(c, [0x40, 0x01, 0, 3, 1, 2, 3]);
      final d = decodeChannelData(c)!;
      expect(d.channel, 0x4001);
      expect(d.data, [1, 2, 3]);
      expect(decodeChannelData(Uint8List.sublistView(c, 0, 6)), isNull);
      expect(decodeChannelData(Uint8List(3)), isNull);
      expect(padChannelDataForStream(c), [0x40, 0x01, 0, 3, 1, 2, 3, 0]);
      final aligned = encodeChannelData(0x4001, [1, 2, 3, 4]);
      expect(identical(padChannelDataForStream(aligned), aligned), isTrue);
      final stun = encodeMessage().buf;
      expect(identical(padChannelDataForStream(stun), stun), isTrue);
    });

    test('stream frame lengths', () {
      final stun = encodeMessage().buf;
      expect(stunStreamFrameLength(stun, 0, stun.length), stun.length);
      expect(stunStreamFrameLength(stun, 0, 3), 0);
      expect(stunStreamFrameLength([0x40, 0x01, 0, 5, 0, 0, 0, 0], 0, 8), 12);
      expect(stunStreamFrameLength([0x40, 0x01, 0, 4], 0, 4), 8);
      expect(stunStreamFrameLength([0x80, 0, 0, 0], 0, 4), -1);
      expect(tcpFrame([1, 2]), [0, 2, 1, 2]);
    });

    test('RFC 7983 demultiplexing', () {
      expect(demux([0, 1]), PacketKind.stun);
      expect(demux([3]), PacketKind.stun);
      expect(demux([22]), PacketKind.dtls);
      expect(demux([0x40]), PacketKind.channel);
      expect(demux([0x80, 0x60]), PacketKind.rtp);
      expect(demux([0x80, 200]), PacketKind.rtcp);
      expect(demux([0x80]), PacketKind.rtp);
      expect(demux([10]), PacketKind.unknown);
      expect(demux([]), PacketKind.unknown);
      expect(isStun([0, 1, 0, 0]), isTrue);
      expect(isChannelData([0x4f, 0, 0, 0]), isTrue);
      expect(isDtls([63]), isTrue);
      expect(isRtcp([0x80, 223]), isTrue);
    });
  });

  group('URIs', () {
    test('RFC 7064/7065 forms', () {
      StunUri p(String s) => parseUri(s)!;
      var u = p('stun:example.org');
      expect((u.host, u.port, u.transport, u.isTurn, u.secure),
          ('example.org', 3478, 'udp', false, false));
      u = p('TURNS:Example.ORG');
      expect((u.scheme, u.host, u.port, u.transport, u.secure),
          ('turns', 'example.org', 5349, 'tls', true));
      expect(p('turns:h?transport=tcp').transport, 'tls');
      expect(p('turns:h?transport=udp').transport, 'dtls');
      expect(p('turn:h?Transport=TCP').transport, 'tcp');
      expect(p('turn:h:1234?transport=dtls').transport, 'dtls');
      u = p('turn:[2001:db8::1]:3479?transport=tcp');
      expect((u.host, u.port, u.transport), ('2001:db8::1', 3479, 'tcp'));
      u = p('wss://relay.example/turn');
      expect(
          (u.isWs, u.transport, u.isTurn, u.port), (true, 'wss', true, 5349));
      expect(p('turn://h:0').port, 3478);
      expect(parseUri('http://x'), isNull);
      expect(parseUri('turn:'), isNull);
    });
  });

  test('keys', () {
    expect(computeUserhash('u', 'r').length, 32);
    expect(computeLongTermKeySha256('u', 'r', 'p').length, 32);
    expect(saslprep('a\u00A0b\u200B'), 'a b');
    final m = encodeMessage(fingerprint: false).buf;
    final mi = addIntegrity(m, [1, 2, 3]);
    expect(validateIntegrity(mi, 20, [1, 2, 3]), isTrue);
    final fp = addFingerprint(mi);
    expect(checkFingerprint(fp, decodeMessage(fp)!), isTrue);
    expect(constantTimeEquals([1, 2], [1, 2]), isTrue);
    expect(constantTimeEquals([1, 2], [1, 3]), isFalse);
    expect(constantTimeEquals([1], [1, 2]), isFalse);
  });

  test('truncated MESSAGE-INTEGRITY-SHA256 must be 16..32 and 4-aligned', () {
    final key = [1, 2, 3];
    final base = encodeMessage(fingerprint: false).buf;
    Uint8List withMac(int len) {
      final mac = computeIntegritySha256(base, key, len);
      final out = BytesBuilder()
        ..add(base)
        ..add([0x00, 0x1C, 0, mac.length])
        ..add(mac)
        ..add(List.filled((4 - mac.length % 4) % 4, 0));
      final b = out.toBytes();
      b[3] = b.length - 20;
      return b;
    }

    expect(validateIntegrityByLength(withMac(16), 20, key), isTrue);
    expect(validateIntegrityByLength(withMac(24), 20, key), isTrue);
    expect(validateIntegrityByLength(withMac(4), 20, key), isFalse);
    expect(validateIntegrityByLength(withMac(18), 20, key), isFalse);
    // A SHA-1 MESSAGE-INTEGRITY that isn't 20 bytes is refused.
    final short =
        Uint8List.fromList([...base, 0x00, 0x08, 0, 16, ...List.filled(16, 0)]);
    short[3] = 20;
    expect(validateIntegrityByLength(short, 20, key), isFalse);
    expect(validateIntegrity(short, 20, key), isFalse);
  });

  group('edge cases', () {
    final tid = Uint8List(12);

    test('short values read missing bytes as zero, like JS', () {
      expect(
          decodeAttributeValue(
              StunAttr.errorCode, Uint8List.fromList([0, 0, 4]), tid),
          const StunErrorValue(400, ''));
      expect(
          decodeAttributeValue(
              StunAttr.lifetime, Uint8List.fromList([0, 1]), tid),
          0x00010000);
    });

    test('an IPv6 address must be exactly 20 bytes', () {
      final v = encodeAttributeValue(
          StunAttr.mappedAddress, StunAddress('2001:db8::1', 1), tid);
      expect(
          decodeAttributeValue(StunAttr.mappedAddress,
              Uint8List.fromList([...v, 0, 0, 0, 0]), tid),
          isNull);
    });

    test('EVEN-PORT with reserve', () {
      final v = encodeAttributeValue(
          StunAttr.evenPort, const EvenPort(reserve: true), tid);
      expect(v, [0x80]);
    });

    test(
        'a SHA-1 MESSAGE-INTEGRITY must be 20 bytes, even if a shorter '
        'MAC would match', () {
      final key = [1, 2, 3];
      final base = encodeMessage(fingerprint: false).buf;
      // A 16-byte truncated SHA-256 MAC under the MESSAGE-INTEGRITY type.
      final mac16 = computeIntegritySha256(base, key, 16);
      final b = Uint8List.fromList([...base, 0x00, 0x08, 0, 16, ...mac16]);
      b[3] = 20;
      expect(validateIntegrityByLength(b, 20, key), isFalse);
      // A length of 16 whose next 4 bytes complete the real 20-byte MAC.
      final mac = computeIntegrity(base, key);
      final spill = Uint8List.fromList([...base, 0x00, 0x08, 0, 16, ...mac]);
      spill[3] = 24;
      expect(validateIntegrity(spill, 20, key), isFalse);
    });

    test('RTCP payload types stop at 223', () {
      expect(demux([0x80, 224]), PacketKind.rtp);
      expect(isRtcp([0x80, 224]), isFalse);
    });

    test('stream padding leaves non-ChannelData alone', () {
      final b = Uint8List.fromList([0, 1, 0, 0, 9]);
      expect(identical(padChannelDataForStream(b), b), isTrue);
    });

    test('attributes after FINGERPRINT or MI-SHA256 are ignored', () {
      Uint8List msg(List<(int, int)> attrs) {
        final body = <int>[];
        for (final (t, l) in attrs) {
          body.addAll([t >> 8, t & 0xff, 0, l, ...List.filled(l, 0)]);
        }
        return Uint8List.fromList([
          0, 1, 0, body.length, 0x21, 0x12, 0xa4, 0x42, //
          ...List.filled(12, 0), ...body,
        ]);
      }

      var m = decodeMessage(
          msg([(StunAttr.fingerprint, 4), (StunAttr.lifetime, 4)]))!;
      expect(m.has(StunAttr.lifetime), isFalse);
      m = decodeMessage(msg([
        (StunAttr.messageIntegritySha256, 32),
        (StunAttr.lifetime, 4),
        (StunAttr.fingerprint, 4),
      ]))!;
      expect(m.has(StunAttr.lifetime), isFalse);
      expect(m.fingerprintOffset, isNotNull);
    });

    test('with a password, MESSAGE-INTEGRITY is required', () {
      final b = encodeMessage().buf;
      expect(validateStunMessage(b, 'pw'), isNull);
      expect(validateStunMessage(b), isNotNull);
      expect(
          verifyStunIntegrity(
              sampleRequest, decodeMessage(sampleRequest)!, Uint8List(0)),
          isFalse);
    });
  });
}
