// Client conveniences (port of index.js): STUN/TURN URI resolution with DNS
// SRV (RFC 7064/7065/7350, RFC 5928), connectUri(), getPublicIP() and
// detectNAT() (RFC 5780 behaviour discovery).

import 'dart:async';
import 'dart:io';

import 'socket.dart';
import 'wire.dart';

/// One DNS SRV answer (RFC 2782).
class SrvRecord {
  final String name;
  final int port;
  final int priority;
  final int weight;
  const SrvRecord(this.name, this.port, {this.priority = 0, this.weight = 0});
}

/// Looks up the SRV records of a name such as `_turn._udp.example.org`.
/// dart:io has no SRV query, so it is supplied by the application; a
/// failure or an empty answer falls back to the URI's host and port.
typedef SrvLookup = Future<List<SrvRecord>> Function(String name);

/// Resolves a host name to one IP address (null: keep the name).
typedef HostLookup = Future<String?> Function(String host);

/// The first address of [host], of either family (as Node's dns.lookup).
Future<String?> systemHostLookup(String host) async {
  final a = await InternetAddress.lookup(host);
  return a.isEmpty ? null : a.first.address;
}

/// The server the JS getPublicIP() asks when given none.
const defaultStunServer = 'stun:stun.l.google.com:19302';

/// A STUN error response, or a failure the client met.
class StunClientException implements Exception {
  final String message;
  final int? code;
  const StunClientException(this.message, [this.code]);
  @override
  String toString() => 'StunClientException: $message';
}

final _ipv4 = RegExp(r'^\d+\.\d+\.\d+\.\d+$');
final _explicitPort = RegExp(r'^[a-z]+:(?://)?(?:\[[^\]]*\]|[^/?:\[]+):\d+',
    caseSensitive: false);

/// `host`, `host:port`, `[v6]:port` or a bare IPv6 literal: what the JS
/// accepts when the string isn't a STUN/TURN URI. Transport udp.
StunUri _bareAddress(String s) {
  var host = s;
  int? port;
  final v6 = RegExp(r'^\[([^\]]+)\](?::(\d+))?$').firstMatch(s);
  if (v6 != null) {
    host = v6.group(1)!;
    port = v6.group(2) == null ? null : int.tryParse(v6.group(2)!);
  } else if (':'.allMatches(s).length == 1) {
    final i = s.indexOf(':');
    host = s.substring(0, i);
    port = int.tryParse(s.substring(i + 1));
  }
  return StunUri('', host, (port == null || port == 0) ? 3478 : port, 'udp',
      false, true, false, const {});
}

StunUri _withAddress(StunUri u, String host, int port) => StunUri(
    u.scheme, host, port, u.transport, u.secure, u.isTurn, u.isWs, u.params);

/// The SRV service name of [u] (RFC 7064 §4 / RFC 7065 §4 / RFC 7350 §4);
/// null for ws/wss, which have none.
String? srvNameFor(StunUri u) {
  if (u.isWs) return null;
  final service = u.secure
      ? (u.isTurn ? '_turns' : '_stuns')
      : (u.isTurn ? '_turn' : '_stun');
  // DTLS runs over UDP: _turns._udp / _stuns._udp (RFC 7350 §4).
  final proto =
      (u.transport == 'udp' || u.transport == 'dtls') ? '_udp' : '_tcp';
  return '$service.$proto.${u.host}';
}

/// Resolves a STUN/TURN [uri]: an IP literal as it is; otherwise, unless
/// the URI has a port, the best SRV record (lowest priority, then highest
/// weight) replaces host and port, and the host is then resolved to an
/// address. Lookup failures keep what is known. Throws a [FormatException]
/// for a string that isn't a URI.
Future<StunUri> resolveUri(String uri,
    {SrvLookup? srvLookup, HostLookup? hostLookup = systemHostLookup}) async {
  final parsed = parseUri(uri);
  if (parsed == null) throw FormatException('Invalid URI: $uri');
  if (_ipv4.hasMatch(parsed.host) || parsed.host.contains(':')) return parsed;

  var host = parsed.host, port = parsed.port;
  // A port in the URI means A/AAAA only, no SRV (RFC 5928 §3 step 2).
  final srvName = _explicitPort.hasMatch(uri) ? null : srvNameFor(parsed);
  if (srvLookup != null && srvName != null) {
    try {
      final records = await srvLookup(srvName);
      SrvRecord? best;
      for (final r in records) {
        // Strict comparisons: the first of equals wins, as a stable sort.
        if (best == null ||
            r.priority < best.priority ||
            (r.priority == best.priority && r.weight > best.weight)) {
          best = r;
        }
      }
      if (best != null) {
        final target = best.name.endsWith('.')
            ? best.name.substring(0, best.name.length - 1)
            : best.name;
        // "." means no service there (RFC 2782): fall back as on no answer.
        if (target.isNotEmpty) {
          host = target;
          port = best.port;
        }
      }
    } catch (_) {}
  }
  if (hostLookup != null) {
    try {
      final ip = await hostLookup(host);
      if (ip != null && ip.isNotEmpty) host = ip;
    } catch (_) {}
  }
  return _withAddress(parsed, host, port);
}

/// Opens a client [TurnSocket] to the server of [uri] (a STUN/TURN URI, or
/// `host[:port]` for UDP) and connects it; no request is sent. Long-term
/// credentials are used when both [username] and [password] are given.
///
/// SRV and address resolution apply to udp and tcp. tls connects by name
/// (the SRV target's, if any) so the certificate is checked against a name;
/// ws/wss connect to the URI as written. dtls takes SRV (`_turns._udp`)
/// but no address rewrite, as the JS; it needs [serverFingerprint] unless
/// [rejectUnauthorized] is false (see [TurnSocketOptions.serverFingerprint]).
Future<TurnSocket> connectUri(
  String uri, {
  String? username,
  String? password,
  String? software,
  int? rto,
  Object? ca,
  bool rejectUnauthorized = true,
  String? serverFingerprint,
  List<String>? alpnProtocols,
  String? wsPath,
  String? wsUrl,
  Object? socketBufferSize,
  bool autoRefresh = true,
  SrvLookup? srvLookup,
  HostLookup? hostLookup = systemHostLookup,
}) async {
  final fromUri = parseUri(uri);
  var target = fromUri ?? _bareAddress(uri);
  final transport = target.transport;

  if (fromUri != null && !target.isWs && !_ipv4.hasMatch(target.host)) {
    target = await resolveUri(uri,
        srvLookup: srvLookup,
        hostLookup:
            transport == 'tls' || transport == 'dtls' ? null : hostLookup);
  }

  final hasCreds =
      (username?.isNotEmpty ?? false) && (password?.isNotEmpty ?? false);
  final socket = TurnSocket(TurnSocketOptions(
    server: target.host,
    port: target.port,
    transportType: transport,
    username: (username?.isNotEmpty ?? false) ? username : null,
    password: (password?.isNotEmpty ?? false) ? password : null,
    authMech: hasCreds ? 'long-term' : 'none',
    software: software,
    // STUN retransmits over unreliable transports only (RFC 8489 §6.2.1).
    rto: transport == 'udp' || transport == 'dtls'
        ? ((rto == null || rto <= 0) ? 500 : rto)
        : null,
    ca: ca,
    rejectUnauthorized: rejectUnauthorized,
    serverFingerprint: serverFingerprint,
    alpnProtocols: alpnProtocols,
    wsPath: wsPath,
    wsUrl: wsUrl,
    socketBufferSize: socketBufferSize,
  ));
  if (autoRefresh) socket.session.enableAutoRefresh();

  // An 'error' with no listener throws: held here until connected.
  Object? failure;
  void onError(Object e) => failure ??= e;
  socket.on('error', onError);
  try {
    await socket.connect();
  } catch (e) {
    socket.close();
    rethrow;
  } finally {
    socket.off('error', onError);
  }
  if (failure != null) {
    socket.close();
    throw failure!;
  }
  return socket;
}

/// This host's public address as a STUN server at [server] sees it
/// (XOR-MAPPED-ADDRESS, else MAPPED-ADDRESS; null if the answer has
/// neither). Fails with a [TimeoutException] after [timeout] or when the
/// Binding transaction times out, a [StunClientException] on an error
/// response, or the socket's own error.
Future<StunAddress?> getPublicIP(String server,
    {Duration timeout = const Duration(seconds: 5),
    int rto = 500,
    String? serverFingerprint,
    bool rejectUnauthorized = true}) {
  final parsed = parseUri(server) ?? _bareAddress(server);
  final socket = TurnSocket(TurnSocketOptions(
    server: parsed.host,
    port: parsed.port,
    transportType: parsed.transport,
    rto: parsed.transport == 'udp' || parsed.transport == 'dtls' ? rto : null,
    serverFingerprint: serverFingerprint,
    rejectUnauthorized: rejectUnauthorized,
  ));
  final done = Completer<StunAddress?>();
  Timer? timer;

  void finish(Object? error, [StunAddress? value]) {
    if (done.isCompleted) return;
    timer?.cancel();
    socket.close();
    if (error != null) {
      done.completeError(error);
    } else {
      done.complete(value);
    }
  }

  socket.on('binding:success', (StunMessage msg) {
    final mapped = msg.getAttribute(StunAttr.xorMappedAddress) ??
        msg.getAttribute(StunAttr.mappedAddress);
    finish(null, mapped as StunAddress?);
  });
  socket.on('binding:error', (StunMessage msg, Object? err) {
    final code = (err as StunErrorValue?)?.code;
    finish(StunClientException('Binding error: ${code ?? 'unknown'}', code));
  });
  socket.on('timeout', () => finish(TimeoutException('STUN timeout')));
  // Name resolution, an unreachable network: one more way to fail, for the
  // caller to fall back on another server (an unheard 'error' would throw).
  socket.on('error', (Object e) => finish(e));

  timer = Timer(timeout, () => finish(TimeoutException('STUN timeout')));
  socket.connect().then((_) {
    if (!done.isCompleted) socket.binding();
  }, onError: (Object e) => finish(e));
  return done.future;
}

/// detectNAT()'s verdicts; [label] is the JS string.
enum NatType {
  fullCone('full-cone'),
  restrictedCone('restricted-cone'),
  symmetricOrPortRestricted('symmetric-or-port-restricted'),
  blocked('blocked'),
  noOtherAddress('unknown (server lacks OTHER-ADDRESS)'),

  /// The server answered a test with an error (e.g. 420 for CHANGE-REQUEST).
  unknown('unknown'),
  timeout('timeout');

  final String label;
  const NatType(this.label);
}

/// detectNAT()'s result: the verdict and what Test I learned.
class NatInfo {
  final NatType type;
  final StunAddress? mappedAddress;
  final StunAddress? otherAddress;
  const NatInfo(this.type, this.mappedAddress, this.otherAddress);
  @override
  String toString() => 'NatInfo(${type.label}, mapped: $mappedAddress, '
      'other: $otherAddress)';
}

/// NAT behaviour discovery against an RFC 5780 server, over UDP:
/// Test I (plain Binding; needs OTHER-ADDRESS), Test II (CHANGE-REQUEST
/// IP + port: an answer means full cone), Test III (port only: an answer
/// means restricted cone, none port-restricted or symmetric).
///
/// A test fails after [testTimeout] or when its transaction times out
/// (Rc/Rm at [rto]); null [testTimeout] leaves only the latter. The whole
/// run gives [NatType.timeout] after [timeout].
Future<NatInfo> detectNAT(String server,
    {Duration timeout = const Duration(seconds: 10),
    Duration? testTimeout = const Duration(seconds: 2),
    int rto = 500}) {
  final parsed = parseUri(server) ?? _bareAddress(server);
  final socket = TurnSocket(TurnSocketOptions(
    server: parsed.host,
    port: parsed.port,
    transportType: 'udp',
    rto: rto,
  ));
  final done = Completer<NatInfo>();
  StunAddress? mapped, other;
  var step = 0;
  Timer? overall, testTimer;

  void end() {
    overall?.cancel();
    testTimer?.cancel();
    socket.close();
  }

  void finish(NatType type) {
    if (done.isCompleted) return;
    end();
    done.complete(NatInfo(type, mapped, other));
  }

  void fail(Object e) {
    if (done.isCompleted) return;
    end();
    done.completeError(e);
  }

  late void Function() testFailed;
  void runTest([ChangeRequest? change]) {
    testTimer?.cancel();
    final t = testTimeout;
    if (t != null) testTimer = Timer(t, testFailed);
    socket.binding(
        [if (change != null) StunAttribute(StunAttr.changeRequest, change)]);
  }

  testFailed = () {
    if (done.isCompleted) return;
    testTimer?.cancel();
    if (step == 1) {
      step = 2;
      runTest(const ChangeRequest(changePort: true));
    } else if (step == 2) {
      finish(NatType.symmetricOrPortRestricted);
    } else {
      finish(NatType.blocked);
    }
  };

  socket.on('binding:success', (StunMessage msg) {
    if (done.isCompleted) return;
    testTimer?.cancel();
    if (step == 0) {
      mapped = msg.getAttribute(StunAttr.xorMappedAddress) as StunAddress?;
      other = msg.getAttribute(StunAttr.otherAddress) as StunAddress?;
      if (other == null) return finish(NatType.noOtherAddress);
      step = 1;
      runTest(const ChangeRequest(changeIp: true, changePort: true));
    } else if (step == 1) {
      finish(NatType.fullCone);
    } else {
      finish(NatType.restrictedCone);
    }
  });
  socket.on('binding:error', (StunMessage _, Object? __) {
    finish(NatType.unknown);
  });
  socket.on('timeout', () => testFailed());
  socket.on('error', fail);

  overall = Timer(timeout, () => finish(NatType.timeout));
  socket.connect().then((_) {
    if (!done.isCompleted) runTest();
  }, onError: fail);
  return done.future;
}
