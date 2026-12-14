// Port of src/ice_candidate.js: pure ICE candidate primitives - no state, no
// sockets, no agent. Safe to import from the SDP layer for parseCandidate /
// formatCandidate.
//
// Spec references:
//   RFC 8445 §5.1.2   - priority formula
//   RFC 8445 §5.1.1.3 - foundation rules
//   RFC 8445 §6.1.2.3 - pair priority
//   RFC 8839 §B.1     - SDP candidate-attribute ABNF grammar
//   RFC 8839 §5.3     - end-of-candidates attribute
//   RFC 4566          - SDP connection-address (IP4 / IP6 / FQDN / extn-addr)
//   RFC 6544 §4.5     - tcptype values (active / passive / so)
//
// Official ABNF (RFC 8839 §B.1):
//
//   candidate-attribute = "candidate" ":" foundation SP component-id SP
//                         transport SP priority SP connection-address SP
//                         port SP cand-type
//                         [SP rel-addr] [SP rel-port]
//                         *(SP cand-extension)
//
//   foundation          = 1*32 ice-char
//   component-id        = 1*3 DIGIT
//   transport           = "UDP" / transport-extension
//   transport-extension = token
//   priority            = 1*10 DIGIT
//   cand-type           = "typ" SP candidate-types
//   candidate-types     = "host" / "srflx" / "prflx" / "relay" / token
//   rel-addr            = "raddr" SP connection-address
//   rel-port            = "rport" SP port
//   cand-extension      = extension-att-name SP extension-att-value
//   extension-att-name  = token
//   extension-att-value = *VCHAR
//   ice-char            = ALPHA / DIGIT / "+" / "/"

import 'dart:convert';

import 'package:crypto/crypto.dart';

/// RFC 8445 §5.1.2.2 recommended type preferences.
const Map<String, int> typePreference = {
  'host': 126,
  'prflx': 110,
  'srflx': 100,
  'relay': 0,
};

/// Well-known candidate types (RFC 8445 §5.1.1.1). Other tokens are legal
/// per the RFC 8839 ABNF.
const List<String> standardTypes = ['host', 'srflx', 'prflx', 'relay'];

/// Well-known TCP candidate types (RFC 6544 §4.5).
const List<String> standardTcpTypes = ['active', 'passive', 'so'];

/// SDP trickle ICE end-of-candidates marker (RFC 8839 §5.3).
const String endOfCandidatesLine = 'a=end-of-candidates';

/// An ICE candidate, as parseCandidate produces and formatCandidate consumes.
///
/// Extensions the parser does not know (generation, ufrag, network-id,
/// network-cost, ...) are kept verbatim in [extensions], in line order.
class IceCandidate {
  String foundation;
  int component;

  /// Transport, lower-case when parsed.
  String protocol;
  int priority;

  /// Connection address: IPv4, IPv6 (zone id stripped when parsed), FQDN or
  /// mDNS name.
  String ip;
  int port;

  /// Candidate type, lower-case when parsed.
  String type;
  String? relatedAddress;
  int? relatedPort;
  String? tcpType;

  /// A null value is skipped by formatCandidate.
  Map<String, String?>? extensions;

  IceCandidate({
    required this.foundation,
    required this.component,
    required this.protocol,
    required this.priority,
    required this.ip,
    required this.port,
    required this.type,
    this.relatedAddress,
    this.relatedPort,
    this.tcpType,
    this.extensions,
  });

  /// Value equality, extensions compared in order. Do not mutate a candidate
  /// held in a hashed collection.
  @override
  bool operator ==(Object other) =>
      other is IceCandidate &&
      other.foundation == foundation &&
      other.component == component &&
      other.protocol == protocol &&
      other.priority == priority &&
      other.ip == ip &&
      other.port == port &&
      other.type == type &&
      other.relatedAddress == relatedAddress &&
      other.relatedPort == relatedPort &&
      other.tcpType == tcpType &&
      _extensionsEqual(other.extensions, extensions);

  @override
  int get hashCode => Object.hash(
        foundation,
        component,
        protocol,
        priority,
        ip,
        port,
        type,
        relatedAddress,
        relatedPort,
        tcpType,
        extensions == null
            ? null
            : Object.hashAll([
                for (final e in extensions!.entries) ...[e.key, e.value]
              ]),
      );

  @override
  String toString() => 'IceCandidate(${formatCandidate(this)})';
}

bool _extensionsEqual(Map<String, String?>? a, Map<String, String?>? b) {
  if (a == null || b == null) return a == b;
  if (a.length != b.length) return false;
  final ia = a.entries.iterator, ib = b.entries.iterator;
  while (ia.moveNext() && ib.moveNext()) {
    if (ia.current.key != ib.current.key ||
        ia.current.value != ib.current.value) {
      return false;
    }
  }
  return true;
}

/* ========================= Priority ========================= */

/// priority = 2^24 * typePref + 2^8 * localPref + (256 - componentId),
/// RFC 8445 §5.1.2.1. An unknown [type] has preference 0; [localPreference]
/// defaults to 65535 and [componentId] (null or 0) to 1.
int computeCandidatePriority(String? type,
    [int? localPreference, int? componentId]) {
  final typePref = typePreference[type] ?? 0;
  final localPref = localPreference ?? 65535;
  final compId = (componentId == null || componentId == 0) ? 1 : componentId;
  return typePref * 0x01000000 + localPref * 0x100 + (256 - compId);
}

const int _maxPriority = 0x7FFFFFFF;

// A candidate priority is an integer 1 .. 2^31-1 (RFC 8445 §5.1.2.1);
// anything else a peer signals (NaN, a fraction, out of range) is taken as
// its integer part clamped to [0, 2^31 - 1], so the pair priority is always
// defined.
int _pairPriorityInput(num? p) {
  if (p == null || !(p > 0)) return 0; // also NaN
  if (p >= _maxPriority) return _maxPriority;
  return p.truncate();
}

/// priority = 2^32 * min(G,D) + 2 * max(G,D) + (G>D ? 1 : 0), where G is the
/// controlling and D the controlled agent's candidate priority
/// (RFC 8445 §6.1.2.3).
///
/// Exact: with both inputs clamped to 2^31-1 the result is at most 2^63-2,
/// which fits a VM int. A double drops the low bits - the 2*MAX(G,D) and G>D
/// terms that order two pairs sharing MIN(G,D).
int computePairPriority(
    bool controlling, num? localPriority, num? remotePriority) {
  final g = _pairPriorityInput(controlling ? localPriority : remotePriority);
  final d = _pairPriorityInput(controlling ? remotePriority : localPriority);
  final min = g < d ? g : d;
  final max = g < d ? d : g;
  return (min << 32) + max * 2 + (g > d ? 1 : 0);
}

/* ========================= Foundation ========================= */

/// An ICE foundation: same foundation <=> same type, base, STUN/TURN server
/// and protocol (RFC 8445 §5.1.1.3).
///
/// 8 lower-case hex chars (an MD5 prefix), so always valid `1*32 ice-char`.
/// [stunServer] identifies the server the candidate came from (empty for
/// host and prflx).
String computeFoundation(String type, String baseIp,
    [String? protocol, String? stunServer]) {
  final p = (protocol == null || protocol.isEmpty) ? 'udp' : protocol;
  final input = '$type|$baseIp|$p|${stunServer ?? ''}';
  return md5.convert(utf8.encode(input)).toString().substring(0, 8);
}

/* ========================= Formatting / parsing ========================= */

// VCHAR per RFC 5234: %x21-7E (printable ASCII, no space).
final _vcharRe = RegExp(r'^[\x21-\x7E]+$');

// token per RFC 3261.
final _tokenRe = RegExp(r"^[A-Za-z0-9\-.!%*_+`'~]+$");

// ice-char per RFC 8839: ALPHA / DIGIT / "+" / "/".
final _iceCharRe = RegExp(r'^[A-Za-z0-9+/]+$');

final _whitespaceRe = RegExp(r'\s+');
final _edgeWhitespaceRe = RegExp(r'^\s+|\s+$');
final _leadingIntRe = RegExp(r'^[+-]?[0-9]+');

// JS String.prototype.trim: unlike Dart's trim it keeps U+0085.
String _jsTrim(String s) => s.replaceAll(_edgeWhitespaceRe, '');

// JS parseInt(s, 10) on a whitespace-free token: the leading [+-]digits, null
// when there are none. Also null past the 64-bit range, where JS carries on
// with an inexact double.
int? _parseInt(String s) {
  final m = _leadingIntRe.firstMatch(s);
  return m == null ? null : int.tryParse(m[0]!);
}

/// Serializes [c] as an SDP attribute value (without `a=candidate:`), or ''
/// when a required field is missing or out of range. RFC 8839 §B.1.
///
/// protocol, type and tcpType are written lower-case (as Chrome and Firefox
/// do); whitespace in extension values is removed, empty or null ones are
/// skipped.
String formatCandidate(IceCandidate? c) {
  if (c == null) return '';

  // Reject rather than produce broken SDP.
  if (c.foundation.isEmpty) return '';
  if (c.component < 1 || c.component > 256) return '';
  if (c.protocol.isEmpty) return '';
  if (c.priority < 0) return '';
  if (c.ip.isEmpty) return '';
  if (c.port < 0 || c.port > 65535) return '';
  if (c.type.isEmpty) return '';

  final s = StringBuffer('${c.foundation} ${c.component} '
      '${c.protocol.toLowerCase()} ${c.priority} ${c.ip} ${c.port} '
      'typ ${c.type.toLowerCase()}');

  final raddr = c.relatedAddress;
  if (raddr != null && raddr.isNotEmpty) s.write(' raddr $raddr');
  if (c.relatedPort != null) s.write(' rport ${c.relatedPort}');
  final tcpType = c.tcpType;
  // RFC 6544 §4.5: tcptype is an ordinary extension on the wire.
  if (tcpType != null && tcpType.isNotEmpty) {
    s.write(' tcptype ${tcpType.toLowerCase()}');
  }

  final ext = c.extensions;
  if (ext != null) {
    for (final MapEntry(:key, :value) in ext.entries) {
      if (value == null) continue;
      // extension-att-value = *VCHAR: a space would break the line.
      final v = value.replaceAll(_whitespaceRe, '');
      if (v.isEmpty) continue;
      s.write(' $key $v');
    }
  }
  return s.toString();
}

/// formatCandidate with the `candidate:` prefix (no `a=`), or ''.
String buildCandidateAttr(IceCandidate? c) {
  final v = formatCandidate(c);
  return v.isEmpty ? '' : 'candidate:$v';
}

/// Parses `a=candidate:...`, `candidate:...` or the bare value; null when
/// structurally malformed.
///
/// Lenient on purpose: semantic limits (component 1-256, priority range,
/// ...) are not enforced, since peers occasionally emit slightly off-spec
/// candidates that still interoperate. Use [validateCandidate] for strict
/// checks.
IceCandidate? parseCandidate(String? str) {
  if (str == null || str.isEmpty) return null;

  var s = _jsTrim(str);
  if (s.startsWith('a=') || s.startsWith('A=')) s = s.substring(2);
  if (s.startsWith('candidate:')) s = s.substring(10);
  s = _jsTrim(s);

  final p = s.split(_whitespaceRe);

  // foundation comp proto prio ip port typ X
  if (p.length < 8) return null;

  final component = _parseInt(p[1]);
  final priority = _parseInt(p[3]);
  final port = _parseInt(p[5]);
  if (component == null || priority == null || port == null) return null;
  if (p[6] != 'typ') return null;

  // Never empty: the tokens come from a split of a trimmed string.
  final type = p[7].toLowerCase();

  final cand = IceCandidate(
    foundation: p[0],
    component: component,
    protocol: p[2].toLowerCase(),
    priority: priority,
    // Zone ids are local interface names; they do not belong in SDP.
    ip: stripZoneId(p[4])!,
    port: port,
    type: type,
  );

  // The rest are key-value pairs; a trailing odd token is ignored.
  for (var i = 8; i + 1 < p.length; i += 2) {
    final k = p[i];
    final v = p[i + 1];
    switch (k) {
      case 'raddr':
        cand.relatedAddress = stripZoneId(v);
      case 'rport':
        final rp = _parseInt(v);
        if (rp != null) cand.relatedPort = rp;
      case 'tcptype':
        cand.tcpType = v.toLowerCase();
      default:
        // Kept verbatim for forward compatibility.
        (cand.extensions ??= {})[k] = v;
    }
  }
  return cand;
}

/// Whether [line] is the end-of-candidates marker (RFC 8839 §5.3), with or
/// without `a=`.
bool isEndOfCandidatesLine(String? line) {
  if (line == null || line.isEmpty) return false;
  final s = _jsTrim(line);
  return s == endOfCandidatesLine || s == 'end-of-candidates';
}

/* ========================= Validation ========================= */

/// Strict check against the RFC 8839 ABNF and RFC 8445 limits: null when
/// valid, else the violations. Many real peers are slightly off-spec and
/// still interoperate, so this is for diagnostics, not for rejecting.
List<String>? validateCandidate(IceCandidate? c) {
  if (c == null) return ['not an object'];
  final errs = <String>[];

  if (c.foundation.isEmpty || c.foundation.length > 32) {
    errs.add('foundation length must be 1..32');
  } else if (!_iceCharRe.hasMatch(c.foundation)) {
    errs.add('foundation contains non-ice-char');
  }

  // RFC 8445 §15
  if (c.component < 1 || c.component > 256) {
    errs.add('component must be integer 1..256');
  }

  if (!_tokenRe.hasMatch(c.protocol)) errs.add('protocol must be a token');

  // RFC 8445 §5.1.2.1
  if (c.priority < 1 || c.priority > _maxPriority) {
    errs.add('priority must be integer 1..(2^31-1)');
  }

  // IPv4 / IPv6 / FQDN are all legal (RFC 4566); the form is not checked.
  if (c.ip.isEmpty) errs.add('ip/connection-address missing');

  if (c.port < 0 || c.port > 65535) {
    errs.add('port must be integer 0..65535');
  }

  if (!_tokenRe.hasMatch(c.type)) errs.add('type must be a token');

  if (c.relatedAddress != null && c.relatedPort == null) {
    errs.add('relatedAddress set but relatedPort missing');
  }
  final rport = c.relatedPort;
  if (rport != null && (rport < 0 || rport > 65535)) {
    errs.add('relatedPort must be integer 0..65535');
  }

  final tcpType = c.tcpType;
  if (tcpType != null) {
    if (!standardTcpTypes.contains(tcpType.toLowerCase())) {
      errs.add('tcpType must be one of: ${standardTcpTypes.join(', ')}');
    }
    if (c.protocol.isNotEmpty && c.protocol.toLowerCase() != 'tcp') {
      errs.add('tcpType only valid with tcp protocol');
    }
  }

  final ext = c.extensions;
  if (ext != null) {
    for (final MapEntry(:key, :value) in ext.entries) {
      if (!_tokenRe.hasMatch(key)) {
        errs.add('extension name "$key" is not a token');
      }
      if (value != null && !_vcharRe.hasMatch(value)) {
        errs.add('extension "$key" value has non-VCHAR');
      }
    }
  }

  return errs.isEmpty ? null : errs;
}

/* ========================= Address helpers ========================= */

/// 'IPv6' when [ip] contains a colon, else 'IPv4' (also for FQDNs, mDNS
/// names and null).
String addressFamilyOf(String? ip) =>
    ip != null && ip.contains(':') ? 'IPv6' : 'IPv4';

/// Strips an IPv6 zone id ("fe80::1%eth0" -> "fe80::1"): it names a local
/// interface and does not belong in SDP.
String? stripZoneId(String? ip) {
  if (ip == null) return null;
  final idx = ip.indexOf('%');
  return idx >= 0 ? ip.substring(0, idx) : ip;
}

// mDNS candidates follow draft-ietf-mmusic-mdns-ice-candidates (Chrome 75+,
// Safari, Firefox; never an RFC - RFC 8839 only makes an FQDN legal as a
// connection-address, RFC 8828 motivates the concealment).

final _mdnsHostRe = RegExp(r'\.local$', caseSensitive: false);

/// Loose: this is .local space, not a literal IP - never send to it or look
/// it up as a numeric address.
bool isMdnsHost(String? ip) => ip != null && _mdnsHostRe.hasMatch(ip);

// A UUID v4 label + ".local", nothing else; what the browsers emit.
final _mdnsCandidateRe = RegExp(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
    r'\.local$',
    caseSensitive: false);

/// Strict: a name we are willing to resolve via mDNS. The draft allows one
/// label + ".local" (more dots is a plain FQDN, §3.2 step 1) and the label
/// is a v4 UUID (§3.1). Anything else is refused so that a hostile peer
/// cannot aim our connectivity checks at LAN devices with well-known names
/// (printer.local).
bool isResolvableMdnsCandidate(String? ip) =>
    ip != null && _mdnsCandidateRe.hasMatch(ip);

/* ========================= Keys ========================= */

/// Set / dedup key: component, protocol, ip and port.
String candidateKey(IceCandidate c) =>
    '${c.component}:${c.protocol}:${c.ip}:${c.port}';

String pairKey(IceCandidate local, IceCandidate remote) =>
    '${candidateKey(local)}→${candidateKey(remote)}';
