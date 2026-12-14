// The backend ice_mdns.js runs on is the npm package mdns-local, which is not
// ported. This file holds the contract the adapter (mdns.dart) needs from it,
// and UdpMdnsBackend: a minimal RFC 6762 host-name responder and resolver,
// enough for UUID ".local" ICE candidates (A/AAAA only; no probing, no
// conflict renaming, no service discovery).

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:clock/clock.dart';

import '../udp_buffers.dart';

/// An mDNS failure. [code] mirrors the JS error codes (EMDNSFORMAT,
/// EMDNSAMBIGUOUS, EMDNSRELEASED, ETIMEDOUT, EDESTROYED); null when the JS
/// error had none.
class MdnsException implements Exception {
  final String message;
  final String? code;

  MdnsException(this.message, [this.code]);

  @override
  String toString() => code == null
      ? 'MdnsException: $message'
      : 'MdnsException($code): $message';
}

/// A claimed host name; [stop] withdraws it (goodbye).
abstract interface class MdnsRegistration {
  void stop();
}

/// What the adapter needs from an mDNS implementation (mdns-local's MDNS).
abstract interface class MdnsBackend {
  /// Every address [hostname] resolves to; fails after [timeout].
  /// [unicast] sets the QU bit on the query.
  Future<List<String>> resolveHostname(String hostname,
      {required Duration timeout, bool unicast = false});

  /// Answer for "[label].local" with [addresses] until stopped.
  MdnsRegistration claimHost(String label,
      {required List<String> addresses, bool skipProbe = false});

  Future<void> destroy();
}

/* ========================= DNS codec ========================= */

const dnsTypeA = 1;
const dnsTypeAaaa = 28;
const dnsTypeAny = 255;
const dnsClassIn = 1;
const dnsClassAny = 255;
const dnsFlagResponse = 0x8000;
const dnsFlagAuthoritative = 0x0400;

// The top bit of a question's class is QU (RFC 6762 §5.4), of a record's
// class cache-flush (§10.2).
const _classTopBit = 0x8000;

class DnsQuestion {
  final String name;
  final int type;
  final int dnsClass;
  final bool unicastResponse;

  const DnsQuestion(this.name, this.type,
      {this.dnsClass = dnsClassIn, this.unicastResponse = false});
}

class DnsRecord {
  final String name;
  final int type;
  final int dnsClass;
  final bool cacheFlush;
  final int ttl;
  final Uint8List data;

  DnsRecord(this.name, this.type, this.data,
      {this.dnsClass = dnsClassIn, this.cacheFlush = false, this.ttl = 120});

  /// An A or AAAA record for [address].
  factory DnsRecord.address(String name, InternetAddress address,
          {int ttl = 120, bool cacheFlush = true}) =>
      DnsRecord(
          name,
          address.type == InternetAddressType.IPv4 ? dnsTypeA : dnsTypeAaaa,
          address.rawAddress,
          ttl: ttl,
          cacheFlush: cacheFlush);

  /// The address of a well-formed A / AAAA record, else null.
  String? get address {
    if ((type == dnsTypeA && data.length == 4) ||
        (type == dnsTypeAaaa && data.length == 16)) {
      return InternetAddress.fromRawAddress(data).address;
    }
    return null;
  }
}

class DnsMessage {
  final int id;
  final int flags;
  final List<DnsQuestion> questions;
  final List<DnsRecord> answers;
  final List<DnsRecord> authorities;
  final List<DnsRecord> additionals;

  const DnsMessage(
      {this.id = 0,
      this.flags = 0,
      this.questions = const [],
      this.answers = const [],
      this.authorities = const [],
      this.additionals = const []});

  bool get isResponse => flags & dnsFlagResponse != 0;
  int get opcode => (flags >> 11) & 0xf;
  int get rcode => flags & 0xf;
}

/// Encodes [m] without name compression.
Uint8List encodeDnsMessage(DnsMessage m) {
  final b = BytesBuilder(copy: false);
  void u16(int v) => b.add([(v >> 8) & 0xff, v & 0xff]);
  u16(m.id);
  u16(m.flags);
  u16(m.questions.length);
  u16(m.answers.length);
  u16(m.authorities.length);
  u16(m.additionals.length);
  for (final q in m.questions) {
    _encodeName(b, q.name);
    u16(q.type);
    u16(q.dnsClass | (q.unicastResponse ? _classTopBit : 0));
  }
  for (final r in [...m.answers, ...m.authorities, ...m.additionals]) {
    _encodeName(b, r.name);
    u16(r.type);
    u16(r.dnsClass | (r.cacheFlush ? _classTopBit : 0));
    u16((r.ttl >> 16) & 0xffff);
    u16(r.ttl & 0xffff);
    u16(r.data.length);
    b.add(r.data);
  }
  return b.takeBytes();
}

void _encodeName(BytesBuilder b, String name) {
  final n = name.endsWith('.') ? name.substring(0, name.length - 1) : name;
  final out = <int>[];
  if (n.isNotEmpty) {
    for (final label in n.split('.')) {
      final bytes = utf8.encode(label);
      if (bytes.isEmpty || bytes.length > 63) {
        throw ArgumentError.value(name, 'name', 'bad DNS label');
      }
      out
        ..add(bytes.length)
        ..addAll(bytes);
    }
  }
  out.add(0);
  if (out.length > 255) {
    throw ArgumentError.value(name, 'name', 'DNS name over 255 bytes');
  }
  b.add(out);
}

/// Decodes a DNS message, following compression pointers. Throws
/// [FormatException] on anything malformed.
DnsMessage decodeDnsMessage(List<int> bytes) {
  final d = bytes is Uint8List ? bytes : Uint8List.fromList(bytes);
  var o = 0;
  int u16() {
    if (o + 2 > d.length) throw const FormatException('truncated DNS message');
    final v = (d[o] << 8) | d[o + 1];
    o += 2;
    return v;
  }

  String name() {
    final (n, next) = _decodeName(d, o);
    o = next;
    return n;
  }

  DnsRecord record() {
    final n = name();
    final type = u16();
    final cls = u16();
    final ttl = (u16() << 16) | u16();
    final len = u16();
    if (o + len > d.length) throw const FormatException('truncated rdata');
    final data = Uint8List.fromList(d.sublist(o, o + len));
    o += len;
    return DnsRecord(n, type, data,
        dnsClass: cls & ~_classTopBit,
        cacheFlush: cls & _classTopBit != 0,
        ttl: ttl);
  }

  final id = u16();
  final flags = u16();
  final qd = u16();
  final an = u16();
  final ns = u16();
  final ar = u16();
  final questions = <DnsQuestion>[];
  for (var i = 0; i < qd; i++) {
    final n = name();
    final type = u16();
    final cls = u16();
    questions.add(DnsQuestion(n, type,
        dnsClass: cls & ~_classTopBit,
        unicastResponse: cls & _classTopBit != 0));
  }
  List<DnsRecord> records(int count) =>
      [for (var i = 0; i < count; i++) record()];
  final answers = records(an);
  final authorities = records(ns);
  final additionals = records(ar);
  return DnsMessage(
      id: id,
      flags: flags,
      questions: questions,
      answers: answers,
      authorities: authorities,
      additionals: additionals);
}

(String, int) _decodeName(Uint8List d, int start) {
  final labels = <String>[];
  var o = start;
  int? end;
  var length = 1;
  while (true) {
    if (o >= d.length) throw const FormatException('truncated DNS name');
    final len = d[o];
    if (len == 0) {
      o++;
      break;
    }
    if (len & 0xc0 == 0xc0) {
      if (o + 1 >= d.length) throw const FormatException('truncated pointer');
      final ptr = ((len & 0x3f) << 8) | d[o + 1];
      // Strictly backwards; with the length cap below this always ends.
      if (ptr >= o) throw const FormatException('bad compression pointer');
      end ??= o + 2;
      o = ptr;
      continue;
    }
    if (len & 0xc0 != 0) throw const FormatException('bad DNS label type');
    if (o + 1 + len > d.length) throw const FormatException('truncated label');
    length += len + 1;
    if (length > 255) throw const FormatException('DNS name over 255 bytes');
    labels
        .add(utf8.decode(d.sublist(o + 1, o + 1 + len), allowMalformed: true));
    o += 1 + len;
  }
  return (labels.join('.'), end ?? o);
}

/* ========================= UDP backend ========================= */

String _key(String name) =>
    (name.endsWith('.') ? name.substring(0, name.length - 1) : name)
        .toLowerCase();

/// RFC 6762 over one UDP socket. [UdpMdnsBackend.bind] joins the mDNS group;
/// the plain constructor takes any bound socket, and [destinations] stands
/// in for the group (tests run it on loopback unicast).
class UdpMdnsBackend implements MdnsBackend {
  static final ipv4Group = InternetAddress('224.0.0.251');
  static final ipv6Group = InternetAddress('ff02::fb');
  static const defaultPort = 5353;

  /// Host record TTL (RFC 6762 §10), and the cap for legacy unicast (§6.7).
  static const hostTtl = 120;
  static const legacyTtl = 10;

  final RawDatagramSocket socket;

  /// The mDNS port: queries from any other port are legacy unicast, and
  /// responses from any other port are ignored (RFC 6762 §6, §6.7).
  final int mdnsPort;

  /// Where multicast traffic goes.
  final List<(InternetAddress, int)> destinations;

  /// First query retransmission; doubles after each (RFC 6762 §5.2).
  final Duration queryInterval;

  /// Delay of the second announcement (RFC 6762 §8.3).
  final Duration announceInterval;

  final DatagramSender _sender;
  final _hosts = <String, _Host>{};
  final _queries = <String, _Query>{};
  final _cache = <String, Map<String, DateTime>>{};
  bool _destroyed = false;

  UdpMdnsBackend(this.socket,
      {this.mdnsPort = defaultPort,
      List<(InternetAddress, int)>? destinations,
      this.queryInterval = const Duration(seconds: 1),
      this.announceInterval = const Duration(seconds: 1)})
      : destinations = destinations ?? [(ipv4Group, defaultPort)],
        _sender = DatagramSender(socket) {
    socket.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = socket.receive()) != null) {
        handleDatagram(d!);
      }
    }, onError: (Object _) {});
  }

  /// Binds [port] (shared) and joins [group]; throws if either fails.
  static Future<UdpMdnsBackend> bind(
      {InternetAddress? group,
      int port = defaultPort,
      InternetAddress? bindAddress}) async {
    group ??= ipv4Group;
    final v6 = group.type == InternetAddressType.IPv6;
    final s = await RawDatagramSocket.bind(
        bindAddress ?? (v6 ? InternetAddress.anyIPv6 : InternetAddress.anyIPv4),
        port,
        reuseAddress: true);
    try {
      s.multicastLoopback = true;
      s.multicastHops = 255;
      s.joinMulticast(group);
    } catch (_) {
      s.close();
      rethrow;
    }
    return UdpMdnsBackend(s, mdnsPort: port, destinations: [(group, port)]);
  }

  /// One received datagram (the socket listener calls this).
  void handleDatagram(Datagram dg) {
    if (_destroyed) return;
    DnsMessage m;
    try {
      m = decodeDnsMessage(dg.data);
    } on FormatException {
      return;
    }
    // RFC 6762 §18.3, §18.11: silently ignore other opcodes and rcodes.
    if (m.opcode != 0 || m.rcode != 0) return;
    if (m.isResponse) {
      if (dg.port == mdnsPort) _onResponse(m);
    } else {
      _onQuery(m, dg.address, dg.port);
    }
  }

  void _onQuery(DnsMessage m, InternetAddress from, int port) {
    final legacy = port != mdnsPort;
    final answers = <DnsRecord>[];
    final seen = <String>{};
    var allQu = true;
    for (final q in m.questions) {
      if (q.dnsClass != dnsClassIn && q.dnsClass != dnsClassAny) continue;
      final host = _hosts[_key(q.name)];
      if (host == null) continue;
      final recs = host.records(q.type,
          ttl: legacy ? legacyTtl : hostTtl, cacheFlush: !legacy);
      for (final r in recs) {
        if (seen.add('${r.type} ${r.address}')) answers.add(r);
      }
      if (recs.isNotEmpty && !q.unicastResponse) allQu = false;
    }
    if (answers.isEmpty) return;
    const flags = dnsFlagResponse | dnsFlagAuthoritative;
    if (legacy) {
      _send(
          DnsMessage(
              id: m.id, flags: flags, questions: m.questions, answers: answers),
          from,
          port);
    } else if (allQu) {
      _send(DnsMessage(flags: flags, answers: answers), from, port);
    } else {
      _multicast(DnsMessage(flags: flags, answers: answers));
    }
  }

  void _onResponse(DnsMessage m) {
    final byName = <String, List<DnsRecord>>{};
    for (final r in [...m.answers, ...m.additionals]) {
      if (r.dnsClass != dnsClassIn || r.address == null) continue;
      byName.putIfAbsent(_key(r.name), () => []).add(r);
    }
    final now = clock.now();
    byName.forEach((key, recs) {
      final live = <String>[];
      for (final r in recs) {
        if (r.ttl > 0 && !live.contains(r.address)) live.add(r.address!);
      }
      final cache = _cache.putIfAbsent(key, () => {});
      if (recs.any((r) => r.cacheFlush && r.ttl > 0)) {
        cache.removeWhere((a, _) => !live.contains(a));
      }
      for (final r in recs) {
        if (r.ttl == 0) {
          cache.remove(r.address);
        } else {
          cache[r.address!] = now.add(Duration(seconds: r.ttl));
        }
      }
      if (cache.isEmpty) _cache.remove(key);
      if (live.isNotEmpty) _queries.remove(key)?.complete(live);
    });
  }

  List<String> _cached(String key) {
    final cache = _cache[key];
    if (cache == null) return const [];
    final now = clock.now();
    cache.removeWhere((_, expiry) => !expiry.isAfter(now));
    if (cache.isEmpty) _cache.remove(key);
    return cache.keys.toList();
  }

  void _send(DnsMessage m, InternetAddress to, int port) =>
      _sender.send(encodeDnsMessage(m), to, port);

  void _multicast(DnsMessage m) {
    final bytes = encodeDnsMessage(m);
    for (final (a, p) in destinations) {
      _sender.send(bytes, a, p);
    }
  }

  @override
  Future<List<String>> resolveHostname(String hostname,
      {required Duration timeout, bool unicast = false}) {
    if (_destroyed) {
      return Future.error(
          MdnsException('mDNS backend destroyed', 'EDESTROYED'));
    }
    final key = _key(hostname);
    final own = _hosts[key];
    if (own != null) {
      return Future.value([for (final a in own.addresses) a.address]);
    }
    final cached = _cached(key);
    if (cached.isNotEmpty) return Future.value(cached);
    final existing = _queries[key];
    if (existing != null) return existing.completer.future;

    final q = _Query();
    _queries[key] = q;
    // QU on the first query only (RFC 6762 §5.4).
    void ask(bool qu) => _multicast(DnsMessage(questions: [
          DnsQuestion(hostname, dnsTypeA, unicastResponse: qu),
          DnsQuestion(hostname, dnsTypeAaaa, unicastResponse: qu),
        ]));
    var interval = queryInterval;
    void retry() {
      ask(false);
      interval *= 2;
      q.retry = Timer(interval, retry);
    }

    ask(unicast);
    q.retry = Timer(interval, retry);
    q.timeout = Timer(timeout, () {
      if (identical(_queries[key], q)) _queries.remove(key);
      q.fail(
          MdnsException('mDNS resolution timed out: $hostname', 'ETIMEDOUT'));
    });
    return q.completer.future;
  }

  @override
  MdnsRegistration claimHost(String label,
      {required List<String> addresses, bool skipProbe = false}) {
    if (_destroyed) throw StateError('mDNS backend destroyed');
    if (!skipProbe) {
      throw UnsupportedError('probing is not implemented; claim UUID names '
          'with skipProbe (RFC 6762 §8.1 needs it, the ICE draft does not)');
    }
    final parsed = [
      for (final a in addresses)
        InternetAddress.tryParse(a) ??
            (throw ArgumentError.value(a, 'addresses', 'not an IP address'))
    ];
    if (parsed.isEmpty) throw ArgumentError.value(addresses, 'addresses');
    final name = '$label.local';
    final key = _key(name);
    if (_hosts.containsKey(key)) throw StateError('already claimed: $name');
    final host = _Host(this, name, key, parsed);
    _hosts[key] = host;
    host.announce();
    host.timer = Timer(announceInterval, host.announce);
    return host;
  }

  @override
  Future<void> destroy() async {
    if (_destroyed) return;
    final goodbyes = [
      for (final h in _hosts.values) ...h.records(dnsTypeAny, ttl: 0)
    ];
    if (goodbyes.isNotEmpty) {
      _multicast(DnsMessage(
          flags: dnsFlagResponse | dnsFlagAuthoritative, answers: goodbyes));
    }
    _destroyed = true;
    for (final h in _hosts.values) {
      h.active = false;
      h.timer?.cancel();
    }
    _hosts.clear();
    final queries = _queries.values.toList();
    _queries.clear();
    for (final q in queries) {
      q.fail(MdnsException('mDNS backend destroyed', 'EDESTROYED'));
    }
    _cache.clear();
    // Let refused sends (the goodbye) go out before the socket closes.
    for (var i = 0; i < 20 && _sender.queued > 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    _sender.close();
    socket.close();
  }
}

class _Query {
  final completer = Completer<List<String>>();
  Timer? retry;
  Timer? timeout;

  void complete(List<String> addresses) {
    retry?.cancel();
    timeout?.cancel();
    if (!completer.isCompleted) completer.complete(addresses);
  }

  void fail(Object error) {
    retry?.cancel();
    timeout?.cancel();
    if (!completer.isCompleted) completer.completeError(error);
  }
}

class _Host implements MdnsRegistration {
  final UdpMdnsBackend backend;
  final String name;
  final String key;
  final List<InternetAddress> addresses;
  bool active = true;
  Timer? timer;

  _Host(this.backend, this.name, this.key, this.addresses);

  List<DnsRecord> records(int type,
          {int ttl = UdpMdnsBackend.hostTtl, bool cacheFlush = true}) =>
      [
        for (final a in addresses)
          if (type == dnsTypeAny ||
              (type == dnsTypeA && a.type == InternetAddressType.IPv4) ||
              (type == dnsTypeAaaa && a.type == InternetAddressType.IPv6))
            DnsRecord.address(name, a, ttl: ttl, cacheFlush: cacheFlush),
      ];

  void announce() {
    if (!active) return;
    backend._multicast(DnsMessage(
        flags: dnsFlagResponse | dnsFlagAuthoritative,
        answers: records(dnsTypeAny)));
  }

  @override
  void stop() {
    if (!active) return;
    active = false;
    timer?.cancel();
    if (identical(backend._hosts[key], this)) backend._hosts.remove(key);
    if (!backend._destroyed) {
      backend._multicast(DnsMessage(
          flags: dnsFlagResponse | dnsFlagAuthoritative,
          answers: records(dnsTypeAny, ttl: 0)));
    }
  }
}
