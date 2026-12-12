// Port of src/peer_policy.js: which peer addresses a TURN relay may send to.
//
// Left open, a relay proxies into its own network (router admin pages, the
// LAN, cloud metadata at 169.254.169.254, localhost services): coturn's
// CVE-2020-26262 and CVE-2026-27624 (the same addresses as IPv4-mapped
// IPv6). So the check works on address bytes, and an IPv6 address carrying
// an IPv4 one (::ffff:a.b.c.d, ::a.b.c.d, NAT64, 6to4) is judged by the
// IPv4 address inside it.
//
// Decision order:
//   1. not an IP, or unspecified / reserved           → blocked, always
//   2. in allowedPeers                                 → allowed
//   3. in deniedPeers                                  → blocked
//   4. loopback / multicast / private-ish              → blocked unless the
//      matching allow* option is set
//   5. public unicast                                  → allowed

import 'dart:io';
import 'dart:typed_data';

/// How an address is classified.
enum PeerClass { invalid, reserved, loopback, multicast, private }

class _Ip {
  final int v;
  final Uint8List b;
  _Ip(this.v, this.b);
}

_Ip? _parse(String ip) {
  final pct = ip.indexOf('%');
  final bare = pct >= 0 ? ip.substring(0, pct) : ip;
  final a = InternetAddress.tryParse(bare);
  if (a == null) return null;
  return switch (a.type) {
    InternetAddressType.IPv4 => _Ip(4, a.rawAddress),
    InternetAddressType.IPv6 => _Ip(6, a.rawAddress),
    _ => null,
  };
}

/// The IPv4 address embedded in an IPv6 one, or null.
Uint8List? _embeddedV4(Uint8List b) {
  bool zero(int from, int to) {
    for (var i = from; i < to; i++) {
      if (b[i] != 0) return false;
    }
    return true;
  }

  final zero10 = zero(0, 10);
  // ::ffff:a.b.c.d (mapped)
  if (zero10 && b[10] == 0xFF && b[11] == 0xFF) return b.sublist(12, 16);
  // ::a.b.c.d (compatible, deprecated) — but not :: and ::1
  if (zero10 && b[10] == 0 && b[11] == 0) {
    final tailZero = b[12] == 0 && b[13] == 0 && b[14] == 0;
    if (!(tailZero && (b[15] == 0 || b[15] == 1))) return b.sublist(12, 16);
  }
  // ::ffff:0:a.b.c.d (translated)
  if (zero(0, 8) && b[8] == 0xFF && b[9] == 0xFF && b[10] == 0 && b[11] == 0) {
    return b.sublist(12, 16);
  }
  final nat64 = b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B;
  // 64:ff9b::/96 (RFC 6052)
  if (nat64 && zero(4, 12)) return b.sublist(12, 16);
  // 64:ff9b:1::/48 (RFC 8215)
  if (nat64 && b[4] == 0x00 && b[5] == 0x01) return b.sublist(12, 16);
  // 2002::/16 6to4: bytes 2..5
  if (b[0] == 0x20 && b[1] == 0x02) return b.sublist(2, 6);
  return null;
}

bool _in4(List<int> b, int a0, int a1, int a2, int a3, int bits) {
  final net = [a0, a1, a2, a3];
  for (var i = 0; i < 4 && bits > 0; i++, bits -= 8) {
    final m = bits >= 8 ? 0xFF : (0xFF << (8 - bits)) & 0xFF;
    if ((b[i] & m) != (net[i] & m)) return false;
  }
  return true;
}

PeerClass? _classV4(List<int> b) {
  if (_in4(b, 0, 0, 0, 0, 8)) return PeerClass.reserved; // 0/8
  if (_in4(b, 240, 0, 0, 0, 4)) return PeerClass.reserved; // 240/4
  if (_in4(b, 127, 0, 0, 0, 8)) return PeerClass.loopback;
  if (_in4(b, 224, 0, 0, 0, 4)) return PeerClass.multicast;
  if (_in4(b, 10, 0, 0, 0, 8) ||
      _in4(b, 172, 16, 0, 0, 12) ||
      _in4(b, 192, 168, 0, 0, 16) ||
      _in4(b, 169, 254, 0, 0, 16) || // link-local, cloud metadata
      _in4(b, 100, 64, 0, 0, 10) || // CGNAT
      _in4(b, 192, 0, 0, 0, 24) ||
      _in4(b, 192, 0, 2, 0, 24) || // TEST-NET-1
      _in4(b, 198, 18, 0, 0, 15) || // benchmarking
      _in4(b, 198, 51, 100, 0, 24) || // TEST-NET-2
      _in4(b, 203, 0, 113, 0, 24)) {
    // TEST-NET-3
    return PeerClass.private;
  }
  return null;
}

PeerClass? _classV6(Uint8List b) {
  var allZero = true;
  for (var i = 0; i < 15; i++) {
    if (b[i] != 0) {
      allZero = false;
      break;
    }
  }
  if (allZero && b[15] == 0) return PeerClass.reserved; // ::
  if (allZero && b[15] == 1) return PeerClass.loopback; // ::1
  final v4 = _embeddedV4(b);
  if (v4 != null) return _classV4(v4);
  if (b[0] == 0xFF) return PeerClass.multicast;
  if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return PeerClass.private;
  if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0) return PeerClass.private;
  if ((b[0] & 0xFE) == 0xFC) return PeerClass.private; // fc00::/7
  if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) {
    return PeerClass.private; // 2001:db8::/32
  }
  if (b[0] == 0x01 &&
      b[1] == 0x00 &&
      b[2] == 0 &&
      b[3] == 0 &&
      b[4] == 0 &&
      b[5] == 0 &&
      b[6] == 0 &&
      b[7] == 0) {
    return PeerClass.reserved; // 100::/64 discard
  }
  return null;
}

/// A CIDR range (or single address).
class PeerRange {
  final int v;
  final Uint8List b;
  final int bits;
  PeerRange._(this.v, this.b, this.bits);

  /// Parse `10.0.0.0/8`, `2001:db8::/32` or an address; throws
  /// [FormatException] for a bad one.
  factory PeerRange.parse(String s) {
    final slash = s.indexOf('/');
    final addr = slash >= 0 ? s.substring(0, slash) : s;
    final p = _parse(addr);
    if (p == null) throw FormatException('not an IP address or CIDR range: $s');
    final max = p.v == 4 ? 32 : 128;
    final bits = slash >= 0 ? int.tryParse(s.substring(slash + 1)) : max;
    if (bits == null || bits < 0 || bits > max) {
      throw FormatException('bad prefix length: $s');
    }
    return PeerRange._(p.v, p.b, bits);
  }

  bool _matches(int v, List<int> b) {
    if (v != this.v) return false;
    var bits = this.bits;
    for (var i = 0; bits > 0; i++, bits -= 8) {
      final m = bits >= 8 ? 0xFF : (0xFF << (8 - bits)) & 0xFF;
      if ((b[i] & m) != (this.b[i] & m)) return false;
    }
    return true;
  }
}

List<PeerRange> compilePeerRanges(Iterable<String>? list) =>
    [for (final s in list ?? const <String>[]) PeerRange.parse(s)];

/// An address matches a range in either family: 192.168.0.0/16 also
/// catches ::ffff:192.168.1.1.
bool _inRanges(_Ip p, List<PeerRange> ranges) {
  if (ranges.isEmpty) return false;
  final alt = p.v == 6 ? _embeddedV4(p.b) : null;
  for (final r in ranges) {
    if (r._matches(p.v, p.b)) return true;
    if (alt != null && r._matches(4, alt)) return true;
  }
  return false;
}

PeerClass? _classOf(_Ip p) => p.v == 4 ? _classV4(p.b) : _classV6(p.b);

/// The relay's peer policy. Construction throws [FormatException] on a bad
/// range, so a config typo fails at startup.
class PeerPolicy {
  final bool allowLoopback;
  final bool allowMulticast;
  final bool allowPrivatePeers;
  final List<PeerRange> allowed;
  final List<PeerRange> denied;

  PeerPolicy({
    this.allowLoopback = false,
    this.allowMulticast = false,
    this.allowPrivatePeers = false,
    Iterable<String>? allowedPeers,
    Iterable<String>? deniedPeers,
  })  : allowed = compilePeerRanges(allowedPeers),
        denied = compilePeerRanges(deniedPeers);

  /// The address's class; null for public unicast.
  PeerClass? classify(String ip) {
    final p = _parse(ip);
    return p == null ? PeerClass.invalid : _classOf(p);
  }

  bool isBlocked(String ip) {
    final p = _parse(ip);
    if (p == null) return true;
    final cls = _classOf(p);
    if (cls == PeerClass.reserved) return true;
    if (_inRanges(p, allowed)) return false;
    if (_inRanges(p, denied)) return true;
    return switch (cls) {
      PeerClass.loopback => !allowLoopback,
      PeerClass.multicast => !allowMulticast,
      PeerClass.private => !allowPrivatePeers,
      _ => false,
    };
  }

  /// Did the administrator name this peer explicitly (in allowedPeers, or
  /// loopback under allowLoopback)? The server's own-address rule yields to
  /// that.
  bool isExplicitlyAllowed(String ip) {
    final p = _parse(ip);
    if (p == null) return false;
    if (_inRanges(p, allowed)) return true;
    return _classOf(p) == PeerClass.loopback && allowLoopback;
  }
}
