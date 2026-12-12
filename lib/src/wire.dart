// Port of src/wire.js: the STUN / TURN wire format (RFC 8489, RFC 8656,
// RFC 6062, RFC 5780, RFC 7635, ICE attributes and vendor extensions),
// message integrity, fingerprints, ChannelData, RFC 7983 demultiplexing and
// STUN/TURN URIs.
//
// Like the JavaScript, IP addresses are strings in Node's text form (IPv4
// dotted quad, RFC 5952 IPv6, IPv4-mapped as ::ffff:a.b.c.d) because the
// server keys permissions and allocations by that text. Reads past the end
// of a short attribute yield zero bytes, as JS typed-array reads do.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:unorm_dart/unorm_dart.dart' as unorm;

const magicCookie = 0x2112A442;
final magicCookieBytes = Uint8List.fromList([0x21, 0x12, 0xA4, 0x42]);
const headerSize = 20;
const fingerprintXor = 0x5354554E;

/// Message classes, as the bits they occupy in the message type.
abstract final class StunClass {
  static const request = 0x0000;
  static const indication = 0x0010;
  static const success = 0x0100;
  static const error = 0x0110;
}

abstract final class StunMethod {
  static const binding = 0x0001;
  static const allocate = 0x0003;
  static const refresh = 0x0004;
  static const send = 0x0006;
  static const data = 0x0007;
  static const createPermission = 0x0008;
  static const channelBind = 0x0009;
  static const connect = 0x000A;
  static const connectionBind = 0x000B;
  static const connectionAttempt = 0x000C;
  static const googPing = 0x080;
}

abstract final class StunAttr {
  static const mappedAddress = 0x0001;
  static const changeRequest = 0x0003;
  static const username = 0x0006;
  static const messageIntegrity = 0x0008;
  static const errorCode = 0x0009;
  static const unknownAttributes = 0x000A;
  static const channelNumber = 0x000C;
  static const lifetime = 0x000D;
  static const xorPeerAddress = 0x0012;
  static const data = 0x0013;
  static const realm = 0x0014;
  static const nonce = 0x0015;
  static const xorRelayedAddress = 0x0016;
  static const requestedAddressFamily = 0x0017;
  static const evenPort = 0x0018;
  static const requestedTransport = 0x0019;
  static const dontFragment = 0x001A;
  static const accessToken = 0x001B;
  static const messageIntegritySha256 = 0x001C;
  static const passwordAlgorithm = 0x001D;
  static const userhash = 0x001E;
  static const xorMappedAddress = 0x0020;
  static const reservationToken = 0x0022;
  static const priority = 0x0024;
  static const useCandidate = 0x0025;
  static const padding = 0x0026;
  static const responsePort = 0x0027;
  static const connectionId = 0x002A;
  static const additionalAddressFamily = 0x8000;
  static const addressErrorCode = 0x8001;
  static const passwordAlgorithms = 0x8002;
  static const alternateDomain = 0x8003;
  static const icmp = 0x8004;
  static const software = 0x8022;
  static const alternateServer = 0x8023;
  static const transactionTransmitCounter = 0x8025;
  static const cacheTimeout = 0x8027;
  static const fingerprint = 0x8028;
  static const iceControlled = 0x8029;
  static const iceControlling = 0x802A;
  static const responseOrigin = 0x802B;
  static const otherAddress = 0x802C;
  static const ecnCheck = 0x802D;
  static const thirdPartyAuthorization = 0x802E;
  static const origin = 0x802F;
  static const mobilityTicket = 0x8030;
  static const ciscoStunFlowdata = 0xC000;
  static const enfFlowDescription = 0xC001;
  static const enfNetworkStatus = 0xC002;
  static const ciscoWebexFlowInfo = 0xC003;
  static const citrixTransactionId = 0xC056;
  static const googNetworkInfo = 0xC057;
  static const googLastIceCheckReceived = 0xC058;
  static const googMiscInfo = 0xC059;
  static const googObsolete1 = 0xC05A;
  static const googConnectionId = 0xC05B;
  static const googDelta = 0xC05C;
  static const googDeltaAck = 0xC05D;
  static const googDeltaSyncReq = 0xC05E;
  static const googMessageIntegrity32 = 0xC060;
  static const metaDtlsInStun = 0xC070;
  static const metaDtlsInStunAck = 0xC071;
}

abstract final class StunError {
  static const tryAlternate = 300;
  static const badRequest = 400;
  static const unauthorized = 401;
  static const forbidden = 403;
  static const mobilityForbidden = 405;
  static const unknownAttribute = 420;
  static const allocationMismatch = 437;
  static const staleNonce = 438;
  static const addressFamilyNotSupported = 440;
  static const wrongCredentials = 441;
  static const unsupportedTransport = 442;
  static const peerAddressFamilyMismatch = 443;
  static const connectionAlreadyExists = 446;
  static const connectionTimeoutOrFailure = 447;
  static const allocationQuota = 486;
  static const roleConflict = 487;
  static const serverError = 500;
  static const insufficientCapacity = 508;
}

const errorReasons = <int, String>{
  300: 'Try Alternate',
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  405: 'Mobility Forbidden',
  420: 'Unknown Attribute',
  437: 'Allocation Mismatch',
  438: 'Stale Nonce',
  440: 'Address Family not Supported',
  441: 'Wrong Credentials',
  442: 'Unsupported Transport Protocol',
  443: 'Peer Address Family Mismatch',
  446: 'Connection Already Exists',
  447: 'Connection Timeout or Failure',
  486: 'Allocation Quota Reached',
  487: 'Role Conflict',
  500: 'Server Error',
  508: 'Insufficient Capacity',
};

abstract final class StunTransport {
  static const udp = 17;
  static const tcp = 6;
}

abstract final class StunFamily {
  static const ipv4 = 0x01;
  static const ipv6 = 0x02;
}

const methodNames = <int, String>{
  0x0001: 'binding',
  0x0003: 'allocate',
  0x0004: 'refresh',
  0x0006: 'send',
  0x0007: 'data',
  0x0008: 'create_permission',
  0x0009: 'channel_bind',
  0x000A: 'connect',
  0x000B: 'connection_bind',
  0x000C: 'connection_attempt',
  0x0080: 'goog_ping',
};

const classNames = <int, String>{
  0x0000: 'request',
  0x0010: 'indication',
  0x0100: 'success',
  0x0110: 'error',
};

// ---------------------------------------------------------------- bytes --

int _u8(List<int> d, int i) => i < d.length ? d[i] & 0xff : 0;
int _u16(List<int> d, int i) => (_u8(d, i) << 8) | _u8(d, i + 1);
int _u32(List<int> d, int i) =>
    (_u8(d, i) << 24) |
    (_u8(d, i + 1) << 16) |
    (_u8(d, i + 2) << 8) |
    _u8(d, i + 3);

/// JavaScript's `slice`: clamped, always a copy.
Uint8List _slice(List<int> d, int start, [int? end]) {
  final e = min(end ?? d.length, d.length);
  final s = min(start, e);
  return Uint8List.fromList(d.sublist(s, e));
}

Uint8List _u16Bytes(int v) => Uint8List.fromList([(v >> 8) & 0xff, v & 0xff]);
Uint8List _u32Bytes(int v) => Uint8List.fromList(
    [(v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff]);

// ------------------------------------------------------------ addresses --

/// Parse a dotted quad leniently (each part `parseInt & 0xff`, like JS).
Uint8List parseIpv4(String s) {
  final parts = s.split('.');
  final out = Uint8List(4);
  for (var i = 0; i < 4; i++) {
    out[i] = i < parts.length ? (_jsParseInt(parts[i], 10) & 0xff) : 0;
  }
  return out;
}

String formatIpv4(List<int> b) => '${b[0]}.${b[1]}.${b[2]}.${b[3]}';

/// Parse an IPv6 address, including a dotted IPv4 tail (`::ffff:1.2.3.4`).
Uint8List parseIpv6(String s) {
  final lastColon = s.lastIndexOf(':');
  if (lastColon >= 0 && s.indexOf('.', lastColon) > lastColon) {
    final v4 = parseIpv4(s.substring(lastColon + 1));
    s = '${s.substring(0, lastColon + 1)}'
        '${((v4[0] << 8) | v4[1]).toRadixString(16)}:'
        '${((v4[2] << 8) | v4[3]).toRadixString(16)}';
  }
  final halves = s.split('::');
  final left = halves[0].isEmpty ? <String>[] : halves[0].split(':');
  final right = halves.length > 1 && halves[1].isNotEmpty
      ? halves[1].split(':')
      : <String>[];
  final missing = 8 - left.length - right.length;
  final groups = [...left, for (var i = 0; i < missing; i++) '0', ...right];
  final out = Uint8List(16);
  for (var g = 0; g < 8; g++) {
    final v = g < groups.length ? _jsParseInt(groups[g], 16) : 0;
    out[g * 2] = (v >> 8) & 0xff;
    out[g * 2 + 1] = v & 0xff;
  }
  return out;
}

/// JS `parseInt(s, radix)` for the inputs that matter: leading digits, NaN
/// (here 0) when there are none.
int _jsParseInt(String s, int radix) {
  final m =
      RegExp(radix == 16 ? r'^\s*([0-9a-fA-F]+)' : r'^\s*(\d+)').firstMatch(s);
  if (m == null) return 0;
  return int.tryParse(m.group(1)!, radix: radix) ?? 0;
}

/// RFC 5952 text; IPv4-mapped addresses as `::ffff:a.b.c.d` (Node's form).
String formatIpv6(List<int> b) {
  final groups = [for (var i = 0; i < 16; i += 2) (b[i] << 8) | b[i + 1]];
  if (groups[0] == 0 &&
      groups[1] == 0 &&
      groups[2] == 0 &&
      groups[3] == 0 &&
      groups[4] == 0 &&
      groups[5] == 0xffff) {
    return '::ffff:${formatIpv4(b.sublist(12, 16))}';
  }
  var bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (var j = 0; j < 8; j++) {
    if (groups[j] == 0) {
      if (curStart < 0) curStart = j;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.map((g) => g.toRadixString(16)).join(':');
  final parts = <String>[];
  for (var k = 0; k < 8; k++) {
    if (k == bestStart) {
      parts.add('');
      if (k == 0) parts.add('');
      continue;
    }
    if (k > bestStart && k < bestStart + bestLen) continue;
    parts.add(groups[k].toRadixString(16));
  }
  if (bestStart + bestLen == 8) parts.add('');
  return parts.join(':');
}

int detectFamily(String ip) =>
    ip.contains(':') ? StunFamily.ipv6 : StunFamily.ipv4;

/// A transport address carried by a *-ADDRESS attribute.
class StunAddress {
  final int family;
  final String ip;
  final int port;
  StunAddress(this.ip, this.port, {int? family})
      : family = family ?? detectFamily(ip);

  @override
  bool operator ==(Object other) =>
      other is StunAddress &&
      other.family == family &&
      other.ip == ip &&
      other.port == port;

  @override
  int get hashCode => Object.hash(family, ip, port);

  @override
  String toString() => family == StunFamily.ipv6 ? '[$ip]:$port' : '$ip:$port';
}

Uint8List _encodeAddress(
    StunAddress v, int xorPort, List<int>? xorIp, List<int>? xorIp6Extra) {
  final port = (v.port ^ xorPort) & 0xffff;
  if (v.family == StunFamily.ipv4) {
    final ip = parseIpv4(v.ip);
    if (xorIp != null) {
      for (var i = 0; i < 4; i++) {
        ip[i] ^= xorIp[i];
      }
    }
    return Uint8List.fromList([0, StunFamily.ipv4, ..._u16Bytes(port), ...ip]);
  }
  final ip6 = parseIpv6(v.ip);
  if (xorIp != null) {
    for (var j = 0; j < 4; j++) {
      ip6[j] ^= xorIp[j];
    }
  }
  if (xorIp6Extra != null) {
    for (var k = 0; k < 12; k++) {
      ip6[4 + k] ^= xorIp6Extra[k];
    }
  }
  return Uint8List.fromList([0, StunFamily.ipv6, ..._u16Bytes(port), ...ip6]);
}

/// Null for a malformed attribute (bad family or length).
StunAddress? _decodeAddress(
    List<int> d, int xorPort, List<int>? xorIp, List<int>? xorIp6Extra) {
  final family = _u8(d, 1);
  final port = _u16(d, 2) ^ xorPort;
  if (!((family == StunFamily.ipv4 && d.length == 8) ||
      (family == StunFamily.ipv6 && d.length == 20))) {
    return null;
  }
  if (family == StunFamily.ipv4) {
    final a = Uint8List.fromList(d.sublist(4, 8));
    if (xorIp != null) {
      for (var i = 0; i < 4; i++) {
        a[i] ^= xorIp[i];
      }
    }
    return StunAddress(formatIpv4(a), port, family: StunFamily.ipv4);
  }
  final a = Uint8List.fromList(d.sublist(4, 20));
  if (xorIp != null) {
    for (var j = 0; j < 4; j++) {
      a[j] ^= xorIp[j];
    }
  }
  if (xorIp6Extra != null) {
    for (var k = 0; k < 12; k++) {
      a[4 + k] ^= xorIp6Extra[k];
    }
  }
  return StunAddress(formatIpv6(a), port, family: StunFamily.ipv6);
}

// ------------------------------------------------------ attribute values --

/// ERROR-CODE value. [reason] defaults to the standard phrase.
class StunErrorValue {
  final int code;
  final String reason;
  const StunErrorValue(this.code, [this.reason = '']);
  @override
  bool operator ==(Object other) =>
      other is StunErrorValue && other.code == code && other.reason == reason;
  @override
  int get hashCode => Object.hash(code, reason);
  @override
  String toString() => '$code $reason';
}

/// EVEN-PORT: present means "even port"; [reserve] asks for port+1 too.
class EvenPort {
  final bool reserve;
  const EvenPort({this.reserve = false});
  @override
  bool operator ==(Object other) =>
      other is EvenPort && other.reserve == reserve;
  @override
  int get hashCode => reserve.hashCode;
}

/// ICE-CONTROLLED / ICE-CONTROLLING tie-breaker.
class IceTiebreaker {
  final Uint8List raw;
  final BigInt value;
  IceTiebreaker(this.raw)
      : value = raw.fold(BigInt.zero, (v, b) => (v << 8) | BigInt.from(b));
}

class IcmpValue {
  final int type, code, data;
  const IcmpValue({this.type = 0, this.code = 0, this.data = 0});
  @override
  bool operator ==(Object other) =>
      other is IcmpValue &&
      other.type == type &&
      other.code == code &&
      other.data == data;
  @override
  int get hashCode => Object.hash(type, code, data);
}

class TransmitCounter {
  final int req, resp;
  const TransmitCounter({this.req = 0, this.resp = 0});
  @override
  bool operator ==(Object other) =>
      other is TransmitCounter && other.req == req && other.resp == resp;
  @override
  int get hashCode => Object.hash(req, resp);
}

class EcnCheck {
  final bool valid;
  final int val;
  const EcnCheck({this.valid = false, this.val = 0});
  @override
  bool operator ==(Object other) =>
      other is EcnCheck && other.valid == valid && other.val == val;
  @override
  int get hashCode => Object.hash(valid, val);
}

class ChangeRequest {
  final bool changeIp, changePort;
  const ChangeRequest({this.changeIp = false, this.changePort = false});
  @override
  bool operator ==(Object other) =>
      other is ChangeRequest &&
      other.changeIp == changeIp &&
      other.changePort == changePort;
  @override
  int get hashCode => Object.hash(changeIp, changePort);
}

class AddressErrorCode {
  final int family, code;
  final String reason;
  const AddressErrorCode(this.family, this.code, [this.reason = '']);
  @override
  bool operator ==(Object other) =>
      other is AddressErrorCode &&
      other.family == family &&
      other.code == code &&
      other.reason == reason;
  @override
  int get hashCode => Object.hash(family, code, reason);
}

abstract final class PasswordAlgorithmId {
  static const md5 = 0x0001;
  static const sha256 = 0x0002;
}

class PasswordAlgorithm {
  final int algorithm;
  final Uint8List params;
  PasswordAlgorithm(this.algorithm, [Uint8List? params])
      : params = params ?? Uint8List(0);
  @override
  bool operator ==(Object other) =>
      other is PasswordAlgorithm &&
      other.algorithm == algorithm &&
      _listEq(other.params, params);
  @override
  int get hashCode => Object.hash(algorithm, Object.hashAll(params));
}

bool _listEq(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

// ------------------------------------------------------------- codecs --

typedef _Encode = Uint8List Function(Object? v, Uint8List tid);
typedef _Decode = Object? Function(Uint8List d, Uint8List tid);

class _Codec {
  final _Encode encode;
  final _Decode decode;
  const _Codec(this.encode, this.decode);
}

/// Cut UTF-8 [bytes] to at most [max] bytes at a character boundary.
Uint8List _utf8Cut(Uint8List bytes, int max) {
  var n = max;
  while (n > 0 && (bytes[n] & 0xC0) == 0x80) {
    n--;
  }
  return Uint8List.sublistView(bytes, 0, n);
}

Uint8List _bytesOf(Object? v) => switch (v) {
      null => Uint8List(0),
      Uint8List() => v,
      List<int>() => Uint8List.fromList(v),
      String() => Uint8List.fromList(utf8.encode(v)),
      _ => throw ArgumentError.value(v, 'value', 'expected bytes'),
    };

String _str(List<int> d) => utf8.decode(d, allowMalformed: true);

_Codec _strCodec(int max) => _Codec((v, _) {
      if (v == null) return Uint8List(0);
      if (v is String) {
        final b = Uint8List.fromList(utf8.encode(v));
        return b.length > max ? _utf8Cut(b, max) : b;
      }
      final b = _bytesOf(v);
      return b.length > max ? Uint8List.sublistView(b, 0, max) : b;
    }, (d, _) => _str(d));

final _opaque = _Codec((v, _) => _bytesOf(v), (d, _) => Uint8List.fromList(d));
final _uint32 = _Codec((v, _) => _u32Bytes(v as int), (d, _) => _u32(d, 0));
final _uint16Padded = _Codec(
    (v, _) => Uint8List.fromList([..._u16Bytes(v as int), 0, 0]),
    (d, _) => _u16(d, 0));
final _byteThenPad = _Codec(
    (v, _) => Uint8List.fromList([(v as int) & 0xff, 0, 0, 0]),
    (d, _) => _u8(d, 0));
final _flag = _Codec((_, __) => Uint8List(0), (_, __) => true);
final _mapped = _Codec(
    (v, _) => _encodeAddress(v as StunAddress, 0, null, null),
    (d, _) => _decodeAddress(d, 0, null, null));
final _xorAddress = _Codec(
    (v, tid) => _encodeAddress(v as StunAddress, 0x2112, magicCookieBytes, tid),
    (d, tid) => _decodeAddress(d, 0x2112, magicCookieBytes, tid));

Uint8List _errorBytes(int family, int code, String reason) {
  var rb = Uint8List.fromList(utf8.encode(reason));
  if (rb.length > 763) rb = _utf8Cut(rb, 763);
  return Uint8List.fromList(
      [family & 0xff, 0, (code ~/ 100) & 0x07, code % 100, ...rb]);
}

Uint8List _passwordAlgorithmBytes(PasswordAlgorithm v) => Uint8List.fromList([
      ..._u16Bytes(v.algorithm),
      ..._u16Bytes(v.params.length),
      ...v.params,
    ]);

final Map<int, _Codec> _codecs = {
  StunAttr.mappedAddress: _mapped,
  StunAttr.xorMappedAddress: _xorAddress,
  StunAttr.xorPeerAddress: _xorAddress,
  StunAttr.xorRelayedAddress: _xorAddress,
  StunAttr.alternateServer: _mapped,
  StunAttr.responseOrigin: _mapped,
  StunAttr.otherAddress: _mapped,
  StunAttr.fingerprint: _uint32,
  StunAttr.username: _strCodec(513),
  StunAttr.realm: _strCodec(763),
  StunAttr.nonce: _strCodec(763),
  StunAttr.software: _strCodec(763),
  StunAttr.origin: _strCodec(763),
  StunAttr.thirdPartyAuthorization: _strCodec(763),
  StunAttr.alternateDomain: _strCodec(255),
  StunAttr.errorCode: _Codec((v, _) {
    var code = v is StunErrorValue ? v.code : v as int;
    // RFC 5389 §15.6: 300-699.
    if (code < 300 || code > 699) code = 500;
    final given = v is StunErrorValue ? v.reason : '';
    return _errorBytes(
        0, code, given.isNotEmpty ? given : errorReasons[code] ?? '');
  }, (d, _) {
    final code = (_u8(d, 2) & 0x07) * 100 + _u8(d, 3);
    return StunErrorValue(code, d.length > 4 ? _str(d.sublist(4)) : '');
  }),
  StunAttr.unknownAttributes: _Codec(
      (v, _) =>
          Uint8List.fromList([for (final t in v as List<int>) ..._u16Bytes(t)]),
      (d, _) => [for (var o = 0; o + 2 <= d.length; o += 2) _u16(d, o)]),
  StunAttr.channelNumber: _uint16Padded,
  StunAttr.lifetime: _uint32,
  StunAttr.requestedTransport: _byteThenPad,
  StunAttr.evenPort: _Codec((v, _) {
    final reserve = v == true || (v is EvenPort && v.reserve);
    return Uint8List.fromList([reserve ? 0x80 : 0x00]);
  }, (d, _) => EvenPort(reserve: (_u8(d, 0) & 0x80) != 0)),
  StunAttr.reservationToken: _Codec((v, _) {
    final o = Uint8List(8);
    final b = _bytesOf(v);
    o.setRange(0, min(8, b.length), b);
    return o;
  }, (d, _) => _slice(d, 0, 8)),
  StunAttr.dontFragment: _flag,
  StunAttr.requestedAddressFamily: _byteThenPad,
  StunAttr.additionalAddressFamily: _byteThenPad,
  StunAttr.data: _opaque,
  StunAttr.priority: _uint32,
  StunAttr.useCandidate: _flag,
  StunAttr.iceControlled: _iceRole,
  StunAttr.iceControlling: _iceRole,
  StunAttr.icmp: _Codec((v, _) {
    final i = v as IcmpValue;
    return Uint8List.fromList(
        [0, 0, i.type & 0xff, i.code & 0xff, ..._u32Bytes(i.data)]);
  }, (d, _) => IcmpValue(type: _u8(d, 2), code: _u8(d, 3), data: _u32(d, 4))),
  StunAttr.accessToken: _opaque,
  StunAttr.cacheTimeout: _uint32,
  StunAttr.transactionTransmitCounter: _Codec((v, _) {
    final c = v as TransmitCounter;
    return Uint8List.fromList([0, 0, c.req & 0xff, c.resp & 0xff]);
  }, (d, _) => TransmitCounter(req: _u8(d, 2), resp: _u8(d, 3))),
  StunAttr.ecnCheck: _Codec((v, _) {
    final e = v as EcnCheck;
    return Uint8List.fromList(
        [0, 0, 0, ((e.val & 0x03) << 1) | (e.valid ? 1 : 0)]);
  },
      (d, _) =>
          EcnCheck(valid: (_u8(d, 3) & 1) != 0, val: (_u8(d, 3) >> 1) & 3)),
  StunAttr.mobilityTicket: _opaque,
  StunAttr.userhash: _opaque,
  StunAttr.metaDtlsInStun: _opaque,
  StunAttr.metaDtlsInStunAck: _opaque,
  StunAttr.ciscoStunFlowdata: _opaque,
  StunAttr.ciscoWebexFlowInfo: _opaque,
  StunAttr.enfFlowDescription: _opaque,
  StunAttr.enfNetworkStatus: _opaque,
  StunAttr.citrixTransactionId: _opaque,
  StunAttr.googNetworkInfo: _opaque,
  StunAttr.googLastIceCheckReceived: _opaque,
  StunAttr.googMiscInfo: _opaque,
  StunAttr.googObsolete1: _opaque,
  StunAttr.googConnectionId: _opaque,
  StunAttr.googDelta: _opaque,
  StunAttr.googDeltaAck: _opaque,
  StunAttr.googDeltaSyncReq: _opaque,
  StunAttr.googMessageIntegrity32:
      _Codec((v, _) => _bytesOf(v), (d, _) => _slice(d, 0, 4)),
  StunAttr.messageIntegrity: _opaque,
  StunAttr.messageIntegritySha256: _opaque,
  StunAttr.connectionId: _uint32,
  StunAttr.changeRequest: _Codec((v, _) {
    final c = v as ChangeRequest;
    return _u32Bytes((c.changeIp ? 0x04 : 0) | (c.changePort ? 0x02 : 0));
  }, (d, _) {
    final f = _u32(d, 0);
    return ChangeRequest(changeIp: f & 0x04 != 0, changePort: f & 0x02 != 0);
  }),
  StunAttr.padding: _Codec((v, _) => v is int ? Uint8List(v) : _bytesOf(v),
      (d, _) => Uint8List.fromList(d)),
  StunAttr.responsePort: _uint16Padded,
  StunAttr.addressErrorCode: _Codec((v, _) {
    final a = v as AddressErrorCode;
    return _errorBytes(a.family, a.code, a.reason);
  },
      (d, _) => AddressErrorCode(
          _u8(d, 0),
          (_u8(d, 2) & 0x07) * 100 + _u8(d, 3),
          d.length > 4 ? _str(d.sublist(4)) : '')),
  StunAttr.passwordAlgorithm:
      _Codec((v, _) => _passwordAlgorithmBytes(v as PasswordAlgorithm), (d, _) {
    final len = _u16(d, 2);
    return PasswordAlgorithm(
        _u16(d, 0), len > 0 ? _slice(d, 4, 4 + len) : Uint8List(0));
  }),
  // RFC 8489 §14.11: each algorithm's parameters are padded to 4 bytes.
  StunAttr.passwordAlgorithms: _Codec((v, _) {
    final b = BytesBuilder();
    for (final a in v as List<PasswordAlgorithm>) {
      final part = _passwordAlgorithmBytes(a);
      b
        ..add(part)
        ..add(Uint8List((4 - part.length % 4) % 4));
    }
    return b.toBytes();
  }, (d, _) {
    final out = <PasswordAlgorithm>[];
    var off = 0;
    while (off + 4 <= d.length) {
      final len = _u16(d, off + 2);
      out.add(PasswordAlgorithm(_u16(d, off),
          len > 0 ? _slice(d, off + 4, off + 4 + len) : Uint8List(0)));
      off += 4 + len + (4 - len % 4) % 4;
    }
    return out;
  }),
};

final _iceRole = _Codec((v, _) {
  if (v is Uint8List) return v;
  if (v is IceTiebreaker) return v.raw;
  final big = v is BigInt ? v : BigInt.from(v as int);
  final o = Uint8List(8);
  for (var i = 7, x = big; i >= 0; i--, x >>= 8) {
    o[i] = (x & BigInt.from(0xff)).toInt();
  }
  return o;
}, (d, _) => d.length == 8 ? IceTiebreaker(Uint8List.fromList(d)) : null);

/// Whether [type] has a structured codec (others are raw bytes).
bool hasAttributeCodec(int type) => _codecs.containsKey(type);

/// Encode one attribute value; throws on a value of the wrong type.
Uint8List encodeAttributeValue(int type, Object? value, Uint8List tid) {
  final c = _codecs[type];
  if (c != null) return c.encode(value, tid);
  return value is Uint8List ? value : Uint8List(0);
}

/// Decode one attribute value; null if it is malformed.
Object? decodeAttributeValue(int type, Uint8List raw, Uint8List tid) {
  final c = _codecs[type];
  if (c == null) return raw;
  try {
    return c.decode(raw, tid);
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------- message type --

int encodeType(int method, int cls) {
  final m = method & 0xFFF, c = cls & 0x110;
  final c0 = (c >> 4) & 1, c1 = (c >> 8) & 1;
  return ((m & 0x0F80) << 2) |
      (c1 << 8) |
      ((m & 0x0070) << 1) |
      (c0 << 4) |
      (m & 0x000F);
}

(int method, int cls) decodeType(int type) {
  final c0 = (type >> 4) & 1, c1 = (type >> 8) & 1;
  return (
    ((type & 0x3E00) >> 2) | ((type & 0x00E0) >> 1) | (type & 0x000F),
    (c1 << 8) | (c0 << 4),
  );
}

// --------------------------------------------------- integrity & keys --

final _mapToNothing = RegExp(
    '[\u00AD\u034F\u1806\u180B-\u180D\u200B-\u200D\u2060\uFE00-\uFE0F\uFEFF]');
final _nonAsciiSpace = RegExp('[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]');

/// SASLprep (RFC 4013 §2.1–2.2): mapping, then NFKC. Prohibited-output and
/// bidi checks are not applied (a configured credential must still work).
String saslprep(String s) =>
    unorm.nfkc(s.replaceAll(_mapToNothing, '').replaceAll(_nonAsciiSpace, ' '));

Uint8List computeLongTermKey(String username, String realm, String password) =>
    Uint8List.fromList(crypto.md5
        .convert(utf8.encode(
            '${saslprep(username)}:${saslprep(realm)}:${saslprep(password)}'))
        .bytes);

Uint8List computeLongTermKeySha256(
        String username, String realm, String password) =>
    Uint8List.fromList(crypto.sha256
        .convert(utf8.encode(
            '${saslprep(username)}:${saslprep(realm)}:${saslprep(password)}'))
        .bytes);

Uint8List computeShortTermKey(String password) =>
    Uint8List.fromList(utf8.encode(saslprep(password)));

/// RFC 8489 §14.4: USERHASH = SHA-256(username ":" realm).
Uint8List computeUserhash(String username, String realm) =>
    Uint8List.fromList(crypto.sha256
        .convert(utf8.encode('${saslprep(username)}:${saslprep(realm)}'))
        .bytes);

const _hashes = {
  'sha1': (crypto.sha1, 20),
  'sha256': (crypto.sha256, 32),
  'sha384': (crypto.sha384, 48),
  'sha512': (crypto.sha512, 64),
};

/// HMAC over [msg] (header + attributes before the integrity attribute)
/// with the length field counting the integrity attribute about to follow.
Uint8List computeIntegrityHmac(String algo, List<int> msg, List<int> key,
    [int? truncate]) {
  final (hash, digestLen) = _hashes[algo]!;
  final hmacLen = truncate ?? digestLen;
  final attrTotal = algo == 'sha1' ? 24 : 4 + hmacLen;
  final copy = Uint8List.fromList(msg);
  final newLen = copy.length - headerSize + attrTotal;
  copy[2] = (newLen >> 8) & 0xff;
  copy[3] = newLen & 0xff;
  final full = crypto.Hmac(hash, key).convert(copy).bytes;
  return Uint8List.fromList(
      hmacLen < digestLen ? full.sublist(0, hmacLen) : full);
}

Uint8List computeIntegrity(List<int> msg, List<int> key) =>
    computeIntegrityHmac('sha1', msg, key, 20);
Uint8List computeIntegritySha256(List<int> msg, List<int> key,
        [int? truncate]) =>
    computeIntegrityHmac('sha256', msg, key, truncate ?? 32);
Uint8List computeIntegritySha384(List<int> msg, List<int> key) =>
    computeIntegrityHmac('sha384', msg, key, 48);
Uint8List computeIntegritySha512(List<int> msg, List<int> key) =>
    computeIntegrityHmac('sha512', msg, key, 64);

/// Constant-time byte comparison.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var r = 0;
  for (var i = 0; i < a.length; i++) {
    r |= a[i] ^ b[i];
  }
  return r == 0;
}

/// Check the integrity attribute at [integrityOffset] of [raw], choosing
/// the HMAC by its type and length.
bool validateIntegrityByLength(
    List<int> raw, int integrityOffset, List<int> key) {
  final hmacLen = _u16(raw, integrityOffset + 2);
  final type = _u16(raw, integrityOffset);
  final before = raw.sublist(0, integrityOffset);
  if (type == StunAttr.messageIntegrity && hmacLen != 20) return false;
  // RFC 8489 §14.6: a truncated SHA-256 MAC is at least 16 bytes and a
  // multiple of 4 (a 1-byte MAC would take 256 guesses).
  if (type == StunAttr.messageIntegritySha256 &&
      (hmacLen < 16 || hmacLen > 32 || hmacLen % 4 != 0)) {
    return false;
  }
  Uint8List expected;
  if (hmacLen == 20 && type != StunAttr.messageIntegritySha256) {
    expected = computeIntegrity(before, key);
  } else if (hmacLen >= 16 && hmacLen <= 32 && hmacLen % 4 == 0) {
    expected = computeIntegritySha256(before, key, hmacLen);
  } else if (hmacLen == 48) {
    expected = computeIntegritySha384(before, key);
  } else if (hmacLen == 64) {
    expected = computeIntegritySha512(before, key);
  } else {
    return false;
  }
  final actual =
      _slice(raw, integrityOffset + 4, integrityOffset + 4 + hmacLen);
  return constantTimeEquals(expected, actual);
}

bool validateIntegritySha256(List<int> raw, int offset, List<int> key) =>
    validateIntegrityByLength(raw, offset, key);

/// SHA-1 MESSAGE-INTEGRITY only (the ICE fast path).
bool validateIntegrity(List<int> raw, int integrityOffset, List<int> key) {
  if (_u16(raw, integrityOffset + 2) != 20) return false;
  final expected = computeIntegrity(raw.sublist(0, integrityOffset), key);
  final actual = _slice(raw, integrityOffset + 4, integrityOffset + 24);
  return constantTimeEquals(expected, actual);
}

final List<int> _crcTable = List<int>.generate(256, (n) {
  var c = n;
  for (var k = 0; k < 8; k++) {
    c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
  }
  return c;
});

int crc32(List<int> data) {
  var c = 0xFFFFFFFF;
  for (final b in data) {
    c = _crcTable[(c ^ b) & 0xff] ^ (c >> 8);
  }
  return (c ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

/// FINGERPRINT over [msg] with the length counting the attribute to come.
int computeFingerprint(List<int> msg) {
  final copy = Uint8List.fromList(msg);
  final newLen = copy.length - headerSize + 8;
  copy[2] = (newLen >> 8) & 0xff;
  copy[3] = newLen & 0xff;
  return (crc32(copy) ^ fingerprintXor) & 0xFFFFFFFF;
}

Uint8List _appendAttr(List<int> msg, int type, List<int> value) {
  final out = Uint8List(msg.length + 4 + value.length);
  out.setAll(0, msg);
  out.setAll(msg.length, [..._u16Bytes(type), ..._u16Bytes(value.length)]);
  out.setAll(msg.length + 4, value);
  final newLen = out.length - headerSize;
  out[2] = (newLen >> 8) & 0xff;
  out[3] = newLen & 0xff;
  return out;
}

/// Append a SHA-1 MESSAGE-INTEGRITY to an encoded message.
Uint8List addIntegrity(List<int> msg, List<int> key) =>
    _appendAttr(msg, StunAttr.messageIntegrity, computeIntegrity(msg, key));

/// Append a FINGERPRINT to an encoded message.
Uint8List addFingerprint(List<int> msg) =>
    _appendAttr(msg, StunAttr.fingerprint, _u32Bytes(computeFingerprint(msg)));

// ------------------------------------------------------ RFC 7983 demux --

enum PacketKind { stun, dtls, channel, rtp, rtcp, unknown }

bool isDtls(List<int> b) => b.isNotEmpty && b[0] >= 20 && b[0] <= 63;
bool isRtp(List<int> b) => b.length >= 2 && b[0] >= 128 && b[0] <= 191;
bool isRtcp(List<int> b) => isRtp(b) && b[1] >= 192 && b[1] <= 223;
bool isStun(List<int> b) => b.length >= 4 && (b[0] & 0xC0) == 0;
bool isChannelData(List<int> b) =>
    b.length >= 4 && b[0] >= 0x40 && b[0] <= 0x4F;

PacketKind demux(List<int> b) {
  if (b.isEmpty) return PacketKind.unknown;
  final b0 = b[0];
  if (b0 <= 3) return PacketKind.stun;
  if (b0 >= 20 && b0 <= 63) return PacketKind.dtls;
  if (b0 >= 0x40 && b0 <= 0x4F) return PacketKind.channel;
  if (b0 >= 128 && b0 <= 191) {
    return b.length >= 2 && b[1] >= 192 && b[1] <= 223
        ? PacketKind.rtcp
        : PacketKind.rtp;
  }
  return PacketKind.unknown;
}

final Random _random = Random.secure();

Uint8List randomBytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _random.nextInt(256)));

Uint8List generateTransactionId() => randomBytes(12);

// ---------------------------------------------------------- ChannelData --

/// RFC 8656 §12.5: over TCP/TLS ChannelData is padded to 4 bytes.
Uint8List padChannelDataForStream(Uint8List b) {
  if (b.length < 4 || b[0] < 0x40 || b[0] > 0x4F) return b;
  final rem = b.length % 4;
  if (rem == 0) return b;
  return Uint8List(b.length + 4 - rem)..setAll(0, b);
}

Uint8List encodeChannelData(int channel, List<int> data) {
  final out = Uint8List(4 + data.length);
  out
    ..setAll(0, [..._u16Bytes(channel), ..._u16Bytes(data.length)])
    ..setAll(4, data);
  return out;
}

/// The channel and a view of its data; null if [b] is short or truncated.
({int channel, Uint8List data})? decodeChannelData(Uint8List b) {
  if (b.length < 4) return null;
  final len = _u16(b, 2);
  if (4 + len > b.length) return null;
  return (channel: _u16(b, 0), data: Uint8List.sublistView(b, 4, 4 + len));
}

/// RFC 4571 framing (2-byte length prefix).
Uint8List tcpFrame(List<int> data) =>
    Uint8List.fromList([..._u16Bytes(data.length), ...data]);

/// Length of the next STUN / ChannelData frame in a byte stream: > 0 the
/// frame length (ChannelData padded to 4), 0 need more bytes, -1 an
/// unrecognised first byte (skip it to resynchronise).
int stunStreamFrameLength(List<int> buf, int off, int avail) {
  if (avail < 4) return 0;
  final first = buf[off];
  if ((first & 0xC0) == 0) return 20 + _u16(buf, off + 2);
  if (first >= 0x40 && first <= 0x4F) {
    var n = 4 + _u16(buf, off + 2);
    if (n % 4 != 0) n += 4 - n % 4;
    return n;
  }
  return -1;
}

// ------------------------------------------------------------ messages --

/// An attribute: [value] is the decoded (or to-be-encoded) value; [raw],
/// when set on encode, is written as-is.
class StunAttribute {
  final int type;
  final Object? value;
  final Uint8List? raw;
  const StunAttribute(this.type, [this.value, this.raw]);
}

class StunMessage {
  final int method;
  final int cls;
  final Uint8List transactionId;
  final int length;
  final List<StunAttribute> attributes;

  /// First occurrence of each attribute (a malformed one maps to null).
  final Map<int, Object?> attr;

  /// The buffer this was decoded from (may extend past the message).
  final Uint8List raw;
  final int? integrityOffset;
  final int? integritySha256Offset;
  final int? fingerprintOffset;

  StunMessage._(
      this.method,
      this.cls,
      this.transactionId,
      this.length,
      this.attributes,
      this.attr,
      this.raw,
      this.integrityOffset,
      this.integritySha256Offset,
      this.fingerprintOffset);

  String? get methodName => methodNames[method];
  String? get className => classNames[cls];

  Object? getAttribute(int type) => attr[type];
  bool has(int type) => attr.containsKey(type);
}

/// Encode a message in one pass, optionally with an integrity attribute
/// ([integrity]: sha1, sha256, sha384 or sha512; all but sha1 use
/// MESSAGE-INTEGRITY-SHA256) and FINGERPRINT.
({Uint8List buf, Uint8List transactionId}) encodeMessage({
  int method = StunMethod.binding,
  int cls = StunClass.request,
  Uint8List? transactionId,
  List<int>? key,
  bool fingerprint = true,
  String integrity = 'sha1',
  List<StunAttribute> attributes = const [],
}) {
  final tid = transactionId ?? generateTransactionId();
  final b = BytesBuilder();
  for (final a in attributes) {
    final v = a.raw ?? encodeAttributeValue(a.type, a.value, tid);
    b
      ..add(_u16Bytes(a.type))
      ..add(_u16Bytes(v.length))
      ..add(v)
      ..add(Uint8List((4 - v.length % 4) % 4));
  }
  final body = b.toBytes();
  var msg = Uint8List(headerSize + body.length)
    ..setAll(0, _u16Bytes(encodeType(method, cls)))
    ..setAll(2, _u16Bytes(body.length))
    ..setAll(4, _u32Bytes(magicCookie))
    ..setAll(8, tid)
    ..setAll(headerSize, body);
  if (key != null) {
    final mac = switch (integrity) {
      'sha384' => computeIntegritySha384(msg, key),
      'sha512' => computeIntegritySha512(msg, key),
      'sha256' => computeIntegritySha256(msg, key, 32),
      _ => computeIntegrity(msg, key),
    };
    msg = _appendAttr(
        msg,
        integrity == 'sha1'
            ? StunAttr.messageIntegrity
            : StunAttr.messageIntegritySha256,
        mac);
  }
  if (fingerprint) msg = addFingerprint(msg);
  return (buf: msg, transactionId: tid);
}

/// Decode a message; null if [buf] isn't a well-formed STUN message.
///
/// After MESSAGE-INTEGRITY only MESSAGE-INTEGRITY-SHA256 and FINGERPRINT
/// count, after MESSAGE-INTEGRITY-SHA256 only FINGERPRINT, after FINGERPRINT
/// nothing (RFC 8489 §14.5–14.7): anything else is skipped, so an attacker
/// can't append to a signed message.
StunMessage? decodeMessage(Uint8List buf) {
  if (buf.length < headerSize) return null;
  final rawType = _u16(buf, 0);
  if (rawType & 0xC000 != 0) return null;
  final (method, cls) = decodeType(rawType);
  final msgLen = _u16(buf, 2);
  if (_u32(buf, 4) != magicCookie) return null;
  final tid = Uint8List.fromList(buf.sublist(8, 20));
  if (headerSize + msgLen > buf.length) return null;
  if (msgLen % 4 != 0) return null;

  final attributes = <StunAttribute>[];
  final map = <int, Object?>{};
  int? mi, mi256, fp;
  final end = headerSize + msgLen;
  var off = headerSize;
  while (off + 4 <= end) {
    final at = _u16(buf, off);
    final al = _u16(buf, off + 2);
    off += 4;
    if (off + al > end) break;
    final pad = (4 - al % 4) % 4;
    final ignored = fp != null ||
        (mi256 != null && at != StunAttr.fingerprint) ||
        (mi != null &&
            at != StunAttr.messageIntegritySha256 &&
            at != StunAttr.fingerprint);
    if (ignored) {
      off += al + pad;
      continue;
    }
    final ar = Uint8List.fromList(buf.sublist(off, off + al));
    if (at == StunAttr.messageIntegrity) mi = off - 4;
    if (at == StunAttr.messageIntegritySha256) mi256 = off - 4;
    if (at == StunAttr.fingerprint) fp = off - 4;
    final dv = decodeAttributeValue(at, ar, tid);
    attributes.add(StunAttribute(at, dv, ar));
    map.putIfAbsent(at, () => dv);
    off += al + pad;
  }
  return StunMessage._(
      method, cls, tid, msgLen, attributes, map, buf, mi, mi256, fp);
}

/// Whether [msg]'s FINGERPRINT (if any) matches [buf].
bool checkFingerprint(Uint8List buf, StunMessage msg) {
  final off = msg.fingerprintOffset;
  if (off == null) return true;
  return msg.getAttribute(StunAttr.fingerprint) ==
      computeFingerprint(buf.sublist(0, off));
}

/// FINGERPRINT if present, and a required SHA-1 MESSAGE-INTEGRITY under
/// [key] (a short-term key).
bool verifyStunIntegrity(Uint8List buf, StunMessage msg, List<int>? key) {
  if (!checkFingerprint(buf, msg)) return false;
  final off = msg.integrityOffset;
  if (off == null || key == null || key.isEmpty) return false;
  return validateIntegrity(buf, off, key);
}

/// Decode and check an ICE connectivity check: with a [password]
/// MESSAGE-INTEGRITY is required (RFC 8445 §7.3); without, only the
/// FINGERPRINT is checked.
StunMessage? validateStunMessage(Uint8List buf, [String? password]) {
  final msg = decodeMessage(buf);
  if (msg == null) return null;
  if (password == null || password.isEmpty) {
    return checkFingerprint(buf, msg) ? msg : null;
  }
  return verifyStunIntegrity(buf, msg, computeShortTermKey(password))
      ? msg
      : null;
}

// ----------------------------------------------------------------- URIs --

/// A parsed `stun:` / `turn:` / `turns:` / `ws:` URI (RFC 7064/7065).
class StunUri {
  final String scheme;
  final String host;
  final int port;

  /// udp, tcp, tls, dtls, ws or wss.
  final String transport;
  final bool secure;
  final bool isTurn;
  final bool isWs;
  final Map<String, String> params;
  const StunUri(this.scheme, this.host, this.port, this.transport, this.secure,
      this.isTurn, this.isWs, this.params);
}

final _uriV6 = RegExp(
    r'^(stuns?|turns?|wss?):(?://)?\[([^\]]+)\](?::(\d+))?(?:[/?](.*))?$',
    caseSensitive: false);
final _uriHost = RegExp(
    r'^(stuns?|turns?|wss?):(?://)?([^/?:]+)(?::(\d+))?(?:[/?](.*))?$',
    caseSensitive: false);

/// Parse a STUN/TURN URI; null if it isn't one. Scheme, host and
/// parameters are case-insensitive.
StunUri? parseUri(String uri) {
  final m = _uriV6.firstMatch(uri) ?? _uriHost.firstMatch(uri);
  if (m == null) return null;
  final scheme = m.group(1)!.toLowerCase();
  final host = m.group(2)!.toLowerCase();
  var port = m.group(3) == null ? 0 : int.parse(m.group(3)!);
  final params = <String, String>{};
  final q = m.group(4);
  if (q != null && q.isNotEmpty) {
    for (final p in q.split('&')) {
      final kv = p.split('=');
      params[kv[0].toLowerCase()] = (kv.length > 1 ? kv[1] : '').toLowerCase();
    }
  }
  final isWs = scheme == 'ws' || scheme == 'wss';
  final secure = scheme == 'stuns' || scheme == 'turns' || scheme == 'wss';
  final isTurn = scheme == 'turn' || scheme == 'turns' || isWs;
  final t = params['transport'];
  final String transport;
  if (isWs) {
    transport = scheme;
  } else if (t == 'dtls') {
    transport = 'dtls';
  } else if (secure && t == 'udp') {
    transport = 'dtls'; // RFC 7350 §3.2
  } else if (secure && t == 'tcp') {
    transport = 'tls'; // RFC 7065 §3: TLS over TCP
  } else {
    transport = (t != null && t.isNotEmpty) ? t : (secure ? 'tls' : 'udp');
  }
  if (port == 0) port = secure ? 5349 : 3478;
  return StunUri(scheme, host, port, transport, secure, isTurn, isWs, params);
}
