// The TURN server (port of server.js): listeners, admission, the client
// table, built-in limits, statistics and live configuration. Each client is
// a TurnSocket (socket.dart) around a Session (session.dart).
//
// Phase 3 listens on UDP, its own sockets or an external one shared with
// another protocol (RFC 9443); TCP, TLS, WebSocket and DTLS come later.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:pure_dart_webrtc/dtls.dart';

import 'events.dart';
import 'net_util.dart';
import 'peer_policy.dart';
import 'raw_socket.dart';
import 'session.dart';
import 'socket.dart';
import 'stream_io.dart';
import 'udp_buffers.dart';
import 'wire.dart';

part 'server_dtls.dart';
part 'server_stream.dart';

// ------------------------------------------------------------- config --

/// One endpoint to listen on.
class ListenConfig {
  /// udp (Phase 3); tcp, tls, ws, wss and dtls come later. Null: udp + tcp.
  final String? transport;

  /// Default 0.0.0.0. The unspecified address is split per interface
  /// address (so a reply leaves from the address the request came to),
  /// unless [perAddress] is false or [port] is 0.
  final String? address;

  /// Null: 3478. 0: the system picks one ('listening' reports it).
  final int? port;
  final bool? perAddress;

  /// SO_REUSEADDR, opt-in: two listeners on one port split traffic
  /// unpredictably, far worse than a loud bind error.
  final bool reuseAddr;
  final Object? socketBufferSize;

  /// tls / wss: the certificate chain and key - PEM text, bytes, or a file
  /// path - falling back to [ServerOptions.tls].
  final Object? cert;
  final Object? key;

  /// tls / wss: a ready context, or one chosen per connection (in place of
  /// an SNICallback: a client of `turns:<ip>` sends no SNI, so the local
  /// address is what picks the certificate).
  final SecurityContext? securityContext;
  final SecurityContext? Function(TlsConnectionInfo info)? contextFor;

  /// tls: ALPN (RFC 7443). Default stun.turn, stun.nat-discovery.
  final List<String>? alpnProtocols;

  /// ws / wss: the upgrade path; null takes any.
  final String? path;

  const ListenConfig(
      {this.transport,
      this.address,
      this.port,
      this.perAddress,
      this.reuseAddr = false,
      this.socketBufferSize,
      this.cert,
      this.key,
      this.securityContext,
      this.contextFor,
      this.alpnProtocols,
      this.path});

  ListenConfig copyWith({String? transport, String? address}) => ListenConfig(
      transport: transport ?? this.transport,
      address: address ?? this.address,
      port: port,
      perAddress: perAddress,
      reuseAddr: reuseAddr,
      socketBufferSize: socketBufferSize,
      cert: cert,
      key: key,
      securityContext: securityContext,
      contextFor: contextFor,
      alpnProtocols: alpnProtocols,
      path: path);
}

/// Server-wide TLS material, for every tls / wss endpoint that doesn't
/// bring its own.
class TlsOptions {
  final Object? cert;
  final Object? key;
  final SecurityContext? securityContext;
  final SecurityContext? Function(TlsConnectionInfo info)? contextFor;
  const TlsOptions(
      {this.cert, this.key, this.securityContext, this.contextFor});
}

/// The connection a TLS context is chosen for.
class TlsConnectionInfo {
  final String transport;
  final StunAddress local;
  final StunAddress remote;
  TlsConnectionInfo(this.transport, this.local, this.remote);
}

/// A byte-stream connection handed to the server ([TurnServer.handleStream]):
/// TURN over a socket accepted, or TLS terminated, elsewhere.
class StreamConnection {
  /// Single-subscription; the server listens and pauses it while the
  /// 'accept' hook decides.
  final Stream<List<int>> input;
  final IOSink output;
  final StunAddress remote;
  final StunAddress? local;

  /// Tear down at once.
  final void Function() destroy;
  StreamConnection(this.input, this.output, this.remote, this.destroy,
      {this.local});
}

class RelayOptions {
  /// The address relay ports bind to (default 0.0.0.0).
  final String? ip;

  /// The address announced to clients (default [ip], or an interface
  /// address when that is unspecified).
  final String? externalIp;
  final (int, int) portRange;
  final Object? socketBufferSize;
  final RelayLocal? local;
  const RelayOptions(
      {this.ip,
      this.externalIp,
      this.portRange = (49152, 65535),
      this.socketBufferSize,
      this.local});
}

class AuthOptions {
  /// none, long-term, short-term or oauth.
  final String mechanism;
  final String? realm;
  final Map<String, String>? credentials;

  /// TURN REST API shared secret.
  final String? secret;
  const AuthOptions(
      {this.mechanism = 'none', this.realm, this.credentials, this.secret});
}

/// 'accept': may this source become a client at all?
class AcceptInfo {
  final StunAddress source;
  final String transport;
  AcceptInfo(this.source, this.transport);
}

/// realmCallback's question.
class RealmRequest {
  final String ip;
  final int port;
  final String transport;
  RealmRequest(this.ip, this.port, this.transport);
}

/// realmCallback's answer (or a plain String: the realm). Null fields keep
/// the server-wide setting.
class RealmResult {
  final String? realm;
  final String? mechanism;
  final Map<String, String>? credentials;
  final String? secret;
  const RealmResult(
      {this.realm, this.mechanism, this.credentials, this.secret});
}

/// realmCallback(info, cb): cb(String realm), cb(RealmResult) or cb(null)
/// for the defaults - now or later. No answer within hookTimeout, or a
/// throw, refuses the client (failing closed: serving it under the default
/// realm could check its credentials against another tenant's).
typedef RealmCallback = void Function(
    RealmRequest info, void Function(Object? result) cb);

/// The per-client settings admission resolved.
class ClientConfig {
  String? realm;
  String authMech;
  Map<String, String> credentials;
  String? secret;
  ClientConfig(this.realm, this.authMech, this.credentials, this.secret);
}

/// 'clientError': one client's trouble, never the server's.
class ClientErrorInfo {
  final String? transport;
  final StunAddress? source;
  ClientErrorInfo(this.transport, this.source);
}

class ListeningInfo {
  final String transport;
  final String address;
  final int port;
  ListeningInfo(this.transport, this.address, this.port);
}

/// A listener that failed, annotated so it can be retried per endpoint.
class ListenError implements Exception {
  final String transport;
  final String address;
  final int port;
  final Object cause;
  ListenError(this.transport, this.address, this.port, this.cause);
  @override
  String toString() => 'ListenError($transport $address:$port): $cause';
}

/// setConfiguration: a setting fixed on a running server was given a new
/// value (as RTCPeerConnection.setConfiguration's InvalidModificationError).
class InvalidModificationError implements Exception {
  final String message;
  InvalidModificationError(this.message);
  @override
  String toString() => 'InvalidModificationError: $message';
}

class ServerStats {
  int totalConnections = 0;
  int activeConnections = 0;
  int totalAllocations = 0;
  int activeAllocations = 0;
  int authFailures = 0;
  int packetsRelayed = 0;
  int bytesRelayed = 0;

  /// Relayed media dropped for a stream client that couldn't keep up.
  int relayDropped = 0;

  ServerStats copy() => ServerStats()
    ..totalConnections = totalConnections
    ..activeConnections = activeConnections
    ..totalAllocations = totalAllocations
    ..activeAllocations = activeAllocations
    ..authFailures = authFailures
    ..packetsRelayed = packetsRelayed
    ..bytesRelayed = bytesRelayed
    ..relayDropped = relayDropped;
}

class ServerOptions {
  final List<ListenConfig> listen;
  final RelayOptions relay;
  final AuthOptions auth;
  final TlsOptions? tls;

  /// DTLS on the external [socket] / [socket6] (RFC 7983 demux).
  final DtlsOptions? dtls;
  final String? software;
  final RealmCallback? realmCallback;
  final RelayCallback? relayCallback;
  final int maxAllocateLifetime;
  final int defaultAllocateLifetime;
  final bool secureStun;
  final bool checkOriginConsistency;
  final bool allowLoopback;
  final bool allowMulticast;

  /// Private, link-local, CGNAT and ULA peers are refused by default - the
  /// relay would otherwise be a way into the server's own network.
  final bool allowPrivatePeers;
  final List<String>? allowedPeers;
  final List<String>? deniedPeers;
  final bool allowTcpRelay;
  final int maxTcpConnectionsPerAllocation;

  // Built-in limits; 0 = unlimited.
  final int maxConnections;
  final int userQuota;
  final int totalQuota;
  final int ipQuota;
  final int maxDataSize;
  final int maxPermissionsPerAllocation;
  final int maxChannelsPerAllocation;

  /// UDP: a client's 5-tuple is forgotten after this much quiet (ms).
  final int idleTimeout;

  /// A client with no allocation is dropped after this much quiet (ms):
  /// it is cheap to make and costs a maxConnections slot all the same.
  /// 0 = idleTimeout.
  final int unallocatedTimeout;
  final int handshakeTimeout;

  /// A hook that defers its answer has this long (ms), then it's a no.
  final int hookTimeout;

  /// External socket mode: packets are fed with handlePacket().
  final RawDatagramSocket? socket;
  final RawDatagramSocket? socket6;
  final InterfaceLister? listInterfaces;

  const ServerOptions({
    this.listen = const [],
    this.relay = const RelayOptions(),
    this.auth = const AuthOptions(),
    this.tls,
    this.dtls,
    this.software,
    this.realmCallback,
    this.relayCallback,
    this.maxAllocateLifetime = 3600,
    this.defaultAllocateLifetime = 600,
    this.secureStun = false,
    this.checkOriginConsistency = false,
    this.allowLoopback = false,
    this.allowMulticast = false,
    this.allowPrivatePeers = false,
    this.allowedPeers,
    this.deniedPeers,
    this.allowTcpRelay = false,
    this.maxTcpConnectionsPerAllocation = 8,
    this.maxConnections = 0,
    this.userQuota = 0,
    this.totalQuota = 0,
    this.ipQuota = 0,
    this.maxDataSize = 0,
    this.maxPermissionsPerAllocation = 1024,
    this.maxChannelsPerAllocation = 1024,
    this.idleTimeout = 300000,
    this.unallocatedTimeout = 30000,
    this.handshakeTimeout = 10000,
    this.hookTimeout = 5000,
    this.socket,
    this.socket6,
    this.listInterfaces,
  });
}

/// The server's live state (`server.context`, as in the JavaScript).
class ServerContext {
  final List<int> nonceKey = randomBytes(16);
  final String? software;
  String relayIp;
  String? externalIp;
  (int, int) portRange;
  int relaySocketBufferSize;
  RelayLocal? relayLocal;
  final String authMech;
  final String? realm;
  final Map<String, String> credentials;
  final String? secret;
  final RealmCallback? realmCallback;
  final RelayCallback? relayCallback;
  int maxAllocateLifetime;
  int defaultAllocateLifetime;
  final bool secureStun;
  final bool checkOriginConsistency;
  bool allowLoopback;
  bool allowMulticast;
  bool allowPrivatePeers;
  List<String>? allowedPeers;
  List<String>? deniedPeers;
  bool allowTcpRelay;
  int maxTcpConnectionsPerAllocation;
  int maxConnections;
  int userQuota;
  int totalQuota;
  int ipQuota;
  int maxDataSize;
  int maxPermissionsPerAllocation;
  int maxChannelsPerAllocation;
  int idleTimeout;
  int unallocatedTimeout;
  int handshakeTimeout;

  /// TLS / WebSocket connections not yet through their handshake: they count
  /// against maxConnections too.
  int pendingHandshakes = 0;
  int hookTimeout;

  /// 5-tuples with an 'accept' decision in flight: further datagrams are
  /// dropped, not queued (STUN retransmits; a queue would let a spoofed
  /// source grow our heap).
  final pendingAccepts = <String>{};
  bool draining = false;
  bool destroyed = false;
  final stats = ServerStats();

  /// Allocations per username (userQuota) and per client IP (ipQuota).
  final userAllocations = <String, int>{};
  final ipAllocations = <String, int>{};

  /// RFC 5766 §14.9 reservations, shared by every client.
  final relayReservations = <String, Reservation>{};
  final clients = <String, TurnSocket>{};

  ServerContext(ServerOptions o)
      : software = o.software,
        relayIp = o.relay.ip ?? '0.0.0.0',
        externalIp = o.relay.externalIp,
        portRange = o.relay.portRange,
        relaySocketBufferSize = checkedSocketBufferSize(
            o.relay.socketBufferSize, 'relay.socketBufferSize'),
        relayLocal = o.relay.local,
        authMech = o.auth.mechanism,
        realm = o.auth.realm,
        credentials = {...?o.auth.credentials},
        secret = o.auth.secret,
        realmCallback = o.realmCallback,
        relayCallback = o.relayCallback,
        maxAllocateLifetime =
            o.maxAllocateLifetime == 0 ? 3600 : o.maxAllocateLifetime,
        defaultAllocateLifetime =
            o.defaultAllocateLifetime == 0 ? 600 : o.defaultAllocateLifetime,
        secureStun = o.secureStun,
        checkOriginConsistency = o.checkOriginConsistency,
        allowLoopback = o.allowLoopback,
        allowMulticast = o.allowMulticast,
        allowPrivatePeers = o.allowPrivatePeers,
        allowedPeers = o.allowedPeers,
        deniedPeers = o.deniedPeers,
        allowTcpRelay = o.allowTcpRelay,
        maxTcpConnectionsPerAllocation = o.maxTcpConnectionsPerAllocation == 0
            ? 8
            : o.maxTcpConnectionsPerAllocation,
        maxConnections = o.maxConnections,
        userQuota = o.userQuota,
        totalQuota = o.totalQuota,
        ipQuota = o.ipQuota,
        maxDataSize = o.maxDataSize,
        maxPermissionsPerAllocation = o.maxPermissionsPerAllocation,
        maxChannelsPerAllocation = o.maxChannelsPerAllocation,
        idleTimeout = o.idleTimeout,
        unallocatedTimeout = o.unallocatedTimeout,
        handshakeTimeout = o.handshakeTimeout == 0 ? 10000 : o.handshakeTimeout,
        hookTimeout = o.hookTimeout == 0 ? 5000 : o.hookTimeout;
}

// Send [out] to (addr, port); [onErr] replaces the default error report.
typedef _SendFn = void Function(Uint8List out, InternetAddress addr, int port,
    [void Function(Object err)? onErr]);

class _Listener {
  final String type;
  final String address;
  final int port;
  final void Function() close;
  _Listener(this.type, this.address, this.port, this.close);
}

/// Re-armable idle timer: fires [ms] after the last [refresh].
class _Idle {
  final int ms;
  final void Function() fire;
  int _last = _now();
  Timer? _t;
  _Idle(this.ms, this.fire) {
    _t = Timer(Duration(milliseconds: ms), _check);
  }
  void refresh() => _last = _now();
  void _check() {
    final quiet = _now() - _last;
    if (quiet < ms) {
      _t = Timer(Duration(milliseconds: ms - quiet), _check);
      return;
    }
    fire();
  }

  void cancel() => _t?.cancel();
}

int _now() => clock.now().millisecondsSinceEpoch;

// ------------------------------------------------------------- server --

class TurnServer {
  final ServerContext context;
  final _ev = EventEmitter();
  final List<ListenConfig> _listenConfig;
  final InterfaceLister _listInterfaces;
  final _listeners = <_Listener>[];
  final _idle = <String, _Idle>{};
  final _quotaIp = Expando<String>();
  final TlsOptions? _tls;

  // Stream connections, accepted or still in their handshake: torn down by
  // stop().
  final _streams = <void Function()>{};
  final _senders = <DatagramSender>[];
  final _dtlsConns = <String, _DtlsConn>{};
  final _dtlsPortRefs = <int, int>{};
  EcdsaCert? _dtlsShared;
  DatagramSender? _extDtls;
  DatagramSender? _extDtls6;
  var _wsSeq = 0;

  // Source ports of the UDP keys in the client table - a pre-filter for
  // hasClient(), which a shared-port demuxer calls for many packets.
  final _udpPortRefs = <int, int>{};
  final _udpKeyPort = <String, int>{};

  final RawDatagramSocket? _ext;
  final RawDatagramSocket? _ext6;
  StunAddress? _extLocal;
  StunAddress? _extLocal6;
  _SendFn? _extSend;
  _SendFn? _extSend6;

  TurnServer([ServerOptions options = const ServerOptions()])
      : context = ServerContext(options),
        _listenConfig = [...options.listen],
        _tls = options.tls,
        _listInterfaces = options.listInterfaces ?? systemInterfaces,
        _ext = options.socket,
        _ext6 = options.socket6 {
    // A typo in a peer range fails here, not by quietly allowing everything.
    compilePeerRanges(context.allowedPeers);
    compilePeerRanges(context.deniedPeers);
    // Long-term keys are MD5(username:realm:password) and the 401 challenge
    // carries the realm: without one every client loops on 401.
    if (context.authMech == 'long-term' &&
        context.realm == null &&
        context.realmCallback == null) {
      throw ArgumentError("auth.mechanism 'long-term' requires auth.realm (or "
          'a realmCallback): the realm is sent in the 401 challenge and is '
          'part of key derivation, key = MD5(username:realm:password).');
    }
    final e4 = _ext, e6 = _ext6;
    if (e4 != null) {
      _extLocal = StunAddress(ipText(e4.address), e4.port);
      _extSend = _sendVia(e4);
    }
    if (e6 != null) {
      _extLocal6 = StunAddress(ipText(e6.address), e6.port);
      _extSend6 = _sendVia(e6);
    }
    if (options.dtls != null && (e4 != null || e6 != null)) {
      // A broken certificate fails here, not at the first client.
      _dtlsShared = _dtlsCert(options.dtls!.cert, options.dtls!.key);
      if (_dtlsShared == null) {
        throw ArgumentError('shared-socket DTLS requires a P-256 cert and key '
            '(in ServerOptions.dtls or ServerOptions.tls)');
      }
      if (e4 != null) _senders.add(_extDtls = DatagramSender(e4));
      if (e6 != null) _senders.add(_extDtls6 = DatagramSender(e6));
    }
    _refreshIfaces();
  }

  void on(String event, Function listener) => _ev.on(event, listener);
  void once(String event, Function listener) => _ev.once(event, listener);
  void off(String event, Function listener) => _ev.off(event, listener);

  // ------------------------------------------------------- 5-tuple key --

  static String _udpKey(String srcIp, int srcPort, String dstIp, int dstPort) =>
      'udp:$srcIp:$srcPort:$dstIp:$dstPort';

  void _udpKeySet(String key, int port, TurnSocket value) {
    if (!context.clients.containsKey(key)) {
      _udpPortRefs[port] = (_udpPortRefs[port] ?? 0) + 1;
      _udpKeyPort[key] = port;
    }
    context.clients[key] = value;
  }

  void _udpKeyDelete(String key) {
    final port = _udpKeyPort.remove(key);
    if (context.clients.remove(key) != null && port != null) {
      final n = (_udpPortRefs[port] ?? 0) - 1;
      if (n > 0) {
        _udpPortRefs[port] = n;
      } else {
        _udpPortRefs.remove(port);
      }
    }
  }

  // ------------------------------------------------- own-address rules --

  // RFC 8656 §21.1.7: the relay must not become a path back into this
  // machine. Interface addresses are cached for 30 s (listing them is
  // asynchronous here; the cache is refreshed in the background).
  var _ifaceIps = <String>{};
  int? _ifaceIpsAt;
  Future<void>? _ifaceBusy;

  Future<void> _refreshIfaces() {
    final busy = _ifaceBusy;
    if (busy != null) return busy;
    final c = Completer<void>();
    _ifaceBusy = c.future;
    () async {
      try {
        final l = await _listInterfaces();
        _ifaceIps = {for (final x in l) x.address};
      } catch (_) {}
      _ifaceIpsAt = _now();
      _ifaceBusy = null;
      c.complete();
    }();
    return c.future;
  }

  Set<String> _ownIps() {
    final at = _ifaceIpsAt;
    if (at != null && _now() - at > 30000) _refreshIfaces();
    return _ifaceIps;
  }

  bool _isOwnAddress(String ip) =>
      ip == context.externalIp ||
      ip == context.relayIp ||
      _ownIps().contains(ip);

  PeerPolicy? _explicit;
  List<String>? _explicitFrom;
  bool? _explicitLoopback;

  bool _explicitlyAllowed(String ip) {
    if (_explicit == null ||
        !identical(_explicitFrom, context.allowedPeers) ||
        _explicitLoopback != context.allowLoopback) {
      _explicitFrom = context.allowedPeers;
      _explicitLoopback = context.allowLoopback;
      _explicit = PeerPolicy(
          allowLoopback: context.allowLoopback,
          allowedPeers: context.allowedPeers);
    }
    return _explicit!.isExplicitlyAllowed(ip);
  }

  bool _isListenerPort(int port) {
    for (final l in _listeners) {
      if (l.port == port) return true;
    }
    return false;
  }

  bool _isSelfService(String ip, int port) {
    if (ip.isEmpty || !_isOwnAddress(ip)) return false;
    // A peer the administrator allowed by name (allowedPeers, or loopback
    // under allowLoopback) is reachable, except this server's listeners.
    if (_explicitlyAllowed(ip)) return _isListenerPort(port);
    // Any port: behind a home router the announced address is the router,
    // and whatever else it forwards would be one relay away, from inside.
    return true;
  }

  // The same for an address alone (a permission names no port).
  bool _isSelfServiceIp(String ip) =>
      ip.isNotEmpty && _isOwnAddress(ip) && !_explicitlyAllowed(ip);

  RelaySettings _relayConfig() => RelaySettings(
      relayIp: context.relayIp,
      externalIp: context.externalIp,
      portRange: context.portRange,
      socketBufferSize: context.relaySocketBufferSize);

  LocalDeliver? _relayLocal(String ip, int port) =>
      context.relayLocal?.call(ip, port);

  // Entries not expired; expired ones (past [hold]) are deleted on the way.
  static int _liveCount<K, V>(Map<K, V> map, int Function(V) expiryOf,
      [int hold = 0]) {
    final now = _now();
    var n = 0;
    map.removeWhere((_, v) {
      final exp = expiryOf(v);
      if (exp > now) {
        n++;
        return false;
      }
      return exp + hold <= now;
    });
    return n;
  }

  // ---------------------------------------------------- client factory --

  TurnSocket _createClientSocket(
      StunAddress source,
      void Function(Uint8List) send,
      StunAddress? localAddress,
      String transport,
      ClientConfig? cfg) {
    final sock = TurnSocket(TurnSocketOptions(
      isServer: true,
      source: source,
      send: send,
      software: context.software,
      authMech: cfg?.authMech ?? context.authMech,
      realm: cfg != null ? cfg.realm : context.realm,
      credentials: cfg?.credentials ?? context.credentials,
      secret: cfg != null ? cfg.secret : context.secret,
      relayIp: context.relayIp,
      externalIp: context.externalIp,
      portRange: context.portRange,
      relayConfig: _relayConfig,
      nonceKey: context.nonceKey,
      isSelfService: _isSelfService,
      isSelfServiceIp: _isSelfServiceIp,
      relayLocal: _relayLocal,
      relayCallback: context.relayCallback,
      reservations: context.relayReservations,
      maxAllocateLifetime: context.maxAllocateLifetime,
      defaultAllocateLifetime: context.defaultAllocateLifetime,
      secureStun: context.secureStun,
      checkOriginConsistency: context.checkOriginConsistency,
      allowLoopback: context.allowLoopback,
      allowMulticast: context.allowMulticast,
      allowPrivatePeers: context.allowPrivatePeers,
      allowedPeers: context.allowedPeers,
      deniedPeers: context.deniedPeers,
      allowTcpRelay: context.allowTcpRelay,
      maxTcpConnectionsPerAllocation: context.maxTcpConnectionsPerAllocation,
      localAddress: localAddress,
      transportType: transport,
      hookTimeout: context.hookTimeout,
      listInterfaces: _listInterfaces,
    ));
    final session = sock.session;

    // Hooks: forwarded to the server's listeners; none approves.
    void forward(String name) {
      session.on(name, (Object info, HookCallback cb) {
        if (_ev.listenerCount(name) > 0) {
          _ev.emit(name, [info, cb]);
        } else {
          cb(true);
        }
      });
    }

    forward('authorize');
    forward('beforeBindingResponse');
    forward('beforeRefresh');
    forward('beforeConnect');
    session.on('authenticate',
        (String username, String? realm, void Function([Object?, Object?]) cb) {
      if (_ev.listenerCount('authenticate') > 0) {
        _ev.emit('authenticate', [username, realm, cb]);
      } else {
        cb(StateError('no handler'));
      }
    });
    session.on('authenticate_oauth',
        (Object? token, String? realm, void Function(Object?, [Object?]) cb) {
      if (_ev.listenerCount('authenticate_oauth') > 0) {
        _ev.emit('authenticate_oauth', [token, realm, cb]);
      } else {
        cb(StateError('no handler'));
      }
    });
    sock.on('beforeData', (RelayInfo info, HookCallback cb) {
      if (_ev.listenerCount('beforeData') > 0) {
        _ev.emit('beforeData', [info, cb]);
      } else {
        cb(true);
      }
    });

    sock.on('allocate', (Allocation alloc) {
      context.stats.totalAllocations++;
      context.stats.activeAllocations++;
      final u = alloc.username ?? '_anon';
      context.userAllocations[u] = (context.userAllocations[u] ?? 0) + 1;
      final sip = source.ip;
      context.ipAllocations[sip] = (context.ipAllocations[sip] ?? 0) + 1;
      _quotaIp[alloc] = sip;
      _ev.emit('allocate', [sock, alloc]);
    });

    sock.on('allocate:expired', (Allocation alloc) {
      context.stats.activeAllocations--;
      final u = alloc.username ?? '_anon';
      final n = context.userAllocations[u];
      if (n != null) {
        // Deleted at zero: REST usernames are unique per session, so zero
        // entries would grow the map forever.
        if (n <= 1) {
          context.userAllocations.remove(u);
        } else {
          context.userAllocations[u] = n - 1;
        }
      }
      final qip = _quotaIp[alloc];
      final m = qip == null ? null : context.ipAllocations[qip];
      if (m != null) {
        if (m <= 1) {
          context.ipAllocations.remove(qip);
        } else {
          context.ipAllocations[qip!] = m - 1;
        }
      }
      _ev.emit('allocate:expired', [sock, alloc]);
    });

    // A client's own trouble is 'clientError', never the server's 'error'.
    sock.on('error', (Object err) => _clientError(err, transport, source));

    session.on('peer:blocked', (PeerBlocked info) {
      if (_ev.listenerCount('peer:blocked') > 0) {
        _ev.emit('peer:blocked', [info]);
      }
    });
    session.on('auth:failure', (AuthFailure info) {
      context.stats.authFailures++;
      _ev.emit('auth:failure', [sock, info]);
    });
    sock.on('onRelayed', (RelayInfo info) {
      context.stats.packetsRelayed++;
      context.stats.bytesRelayed += info.size;
      _ev.emit('onRelayed', [sock, info]);
    });

    // Built-in limits, read at each check so setConfiguration applies to
    // clients already connected.
    session.on('quota', (String? username, HookCallback cb) {
      if (context.userQuota > 0 &&
          (context.userAllocations[username ?? '_anon'] ?? 0) >=
              context.userQuota) {
        cb(false, 486); // Allocation Quota Reached
        return;
      }
      if (_ev.listenerCount('quota') > 0) {
        _ev.emit('quota', [username, cb]);
      } else {
        cb(true);
      }
    });

    session.on('beforeAllocate', (AllocateInfo info, HookCallback cb) {
      if (context.totalQuota > 0 &&
          context.stats.activeAllocations >= context.totalQuota) {
        cb(false, 486);
        return;
      }
      if (context.ipQuota > 0 &&
          (context.ipAllocations[source.ip] ?? 0) >= context.ipQuota) {
        cb(false, 486);
        return;
      }
      if (_ev.listenerCount('beforeAllocate') > 0) {
        _ev.emit('beforeAllocate', [info, cb]);
      } else {
        cb(true);
      }
    });

    session.on('beforeRelay', (RelayInfo info, HookCallback cb) {
      if (context.maxDataSize > 0 && info.size > context.maxDataSize) {
        cb(false);
        return;
      }
      if (_ev.listenerCount('beforeRelay') > 0) {
        _ev.emit('beforeRelay', [info, cb]);
      } else {
        cb(true);
      }
    });

    // The caps count what is live now - not every key ever added, and not a
    // refresh of an existing permission as a new one - and everything one
    // CreatePermission would add, not one peer at a time.
    session.on('beforePermission', (PermissionInfo info, HookCallback cb) {
      final alloc = session.getAllocation();
      if (context.maxPermissionsPerAllocation > 0 && alloc != null) {
        final now = _now();
        final adds = <String>{
          for (final p in info.peers)
            if (!((alloc.permissions[p.ip] ?? 0) > now)) p.ip
        };
        if (adds.isNotEmpty &&
            _liveCount(alloc.permissions, (int e) => e) + adds.length >
                context.maxPermissionsPerAllocation) {
          cb(false, 508);
          return;
        }
      }
      if (_ev.listenerCount('beforePermission') > 0) {
        _ev.emit('beforePermission', [info, cb]);
      } else {
        cb(true);
      }
    });

    session.on('beforeChannelBind', (ChannelBindInfo info, HookCallback cb) {
      final alloc = session.getAllocation();
      if (context.maxChannelsPerAllocation > 0 && alloc != null) {
        final cur = alloc.channels[info.channel];
        if (!(cur != null && cur.expiresAt > _now()) &&
            _liveCount(alloc.channels, (ChannelBinding ch) => ch.expiresAt,
                    300000) >=
                context.maxChannelsPerAllocation) {
          cb(false, 508);
          return;
        }
      }
      if (_ev.listenerCount('beforeChannelBind') > 0) {
        _ev.emit('beforeChannelBind', [info, cb]);
      } else {
        cb(true);
      }
    });

    context.stats.totalConnections++;
    context.stats.activeConnections++;
    sock.on('close', () => context.stats.activeConnections--);
    _ev.emit('connection', [sock]);
    return sock;
  }

  void _clientError(Object err, String? transport, StunAddress? source) {
    if (_ev.listenerCount('clientError') == 0) return;
    _ev.emit('clientError', [err, ClientErrorInfo(transport, source)]);
  }

  // Without an allocation a client gets unallocatedTimeout; with one it is
  // kept while the allocation lives, and dropped idleTimeout after.
  _Idle? _setupIdleTimeout(String key, [int? ms]) {
    final first = context.unallocatedTimeout != 0
        ? context.unallocatedTimeout
        : context.idleTimeout;
    if (context.idleTimeout == 0 && context.unallocatedTimeout == 0) {
      return null;
    }
    return _Idle(ms != null && ms != 0 ? ms : first, () {
      final client = context.clients[key];
      if (client == null) return;
      if (client.getAllocation() != null) {
        final next = _setupIdleTimeout(
            key, context.idleTimeout != 0 ? context.idleTimeout : first);
        if (next != null) _idle[key] = next;
        return;
      }
      client.close();
      _udpKeyDelete(key);
    });
  }

  // ----------------------------------------------------------- hooks --

  // No listener approves at once; a listener answers now or later; no answer
  // within hookTimeout is a no.
  void _checkHook(String name, Object info, void Function(bool) done) {
    if (_ev.listenerCount(name) == 0) {
      done(true);
      return;
    }
    var settled = false;
    Timer? timer;
    void settle(bool allowed, [int? _, String? __]) {
      if (settled) return;
      settled = true;
      timer?.cancel();
      done(allowed);
    }

    _ev.emit(name, [info, settle]);
    if (!settled) {
      timer = Timer(
          Duration(milliseconds: context.hookTimeout), () => settle(false));
    }
  }

  // -------------------------------------------------------- admission --

  // Whether, and as whom, a new client is served - before its socket
  // exists: 'accept', then realmCallback (which may answer later, after a
  // database lookup: the reason to have a callback at all).
  void _admitClient(
      StunAddress source, String transport, void Function(ClientConfig?) done) {
    _checkHook('accept', AcceptInfo(source, transport), (ok) {
      if (!ok) {
        done(null);
        return;
      }
      _resolveClientConfig(source, transport, done);
    });
  }

  void _resolveClientConfig(
      StunAddress source, String transport, void Function(ClientConfig?) done) {
    final cfg = ClientConfig(
        context.realm, context.authMech, context.credentials, context.secret);
    final rcb = context.realmCallback;
    if (rcb == null) {
      done(cfg);
      return;
    }
    var settled = false;
    Timer? timer;
    void settle(Object? result, bool failed) {
      if (settled) return;
      settled = true;
      timer?.cancel();
      if (failed) {
        done(null);
        return;
      }
      if (result is String) {
        cfg.realm = result;
      } else if (result is RealmResult) {
        if (result.realm != null) cfg.realm = result.realm;
        if (result.mechanism != null) cfg.authMech = result.mechanism!;
        if (result.credentials != null) cfg.credentials = result.credentials!;
        if (result.secret != null) cfg.secret = result.secret;
      }
      // Long-term credentials are keyed on the realm.
      if (cfg.authMech == 'long-term' && cfg.realm == null) {
        done(null);
        return;
      }
      done(cfg);
    }

    try {
      rcb(RealmRequest(source.ip, source.port, transport),
          (result) => settle(result, false));
    } catch (e) {
      settle(null, true);
      _ev.emit('error', [e]);
      return;
    }
    if (!settled) {
      timer = Timer(Duration(milliseconds: context.hookTimeout),
          () => settle(null, true));
    }
  }

  // -------------------------------------------------- UDP processing --

  // A plain Binding request answered with no state kept. Not one carrying a
  // comprehension-required attribute (an ICE check's USERNAME, or one that
  // needs a 420): false, the caller takes the usual path. true when the
  // datagram was taken here (answered or dropped).
  bool _statelessBinding(
      Uint8List msg, InternetAddress addr, StunAddress src, _SendFn send) {
    final req = decodeMessage(msg);
    if (req == null ||
        req.cls != StunClass.request ||
        req.method != StunMethod.binding) {
      return true;
    }
    for (final a in req.attributes) {
      if (a.type < 0x8000) return false;
    }
    // Dropped, as Session does.
    if (!checkFingerprint(req.raw, req)) return true;
    _checkHook('accept', AcceptInfo(src, 'udp'), (ok) {
      if (!ok || context.destroyed) return;
      _checkHook('beforeBindingResponse', BindingInfo(src, 'udp'), (ok2) {
        if (!ok2 || context.destroyed) return;
        // XOR-MAPPED-ADDRESS (and SOFTWARE) only: the answer to an
        // unauthenticated datagram is what a reflection attack would get.
        final out = encodeMessage(
            method: StunMethod.binding,
            cls: StunClass.success,
            transactionId: req.transactionId,
            attributes: [
              StunAttribute(StunAttr.xorMappedAddress, src),
              if (context.software != null)
                StunAttribute(StunAttr.software, context.software),
            ]);
        send(out.buf, addr, src.port, (err) => _clientError(err, 'udp', src));
      });
    });
    return true;
  }

  // The first, unauthenticated request of a TURN client answered with the
  // 401 challenge, no client kept: the nonce is bound to the source and
  // signed with the server's key, so the client made when the authenticated
  // request arrives accepts it. A spoofed flood no longer costs a client
  // each. true when the datagram was taken here.
  //
  // A client that admission puts under another mechanism (realmCallback) is
  // not challenged but [serve]d. Upstream returned without a word: every
  // request of such a tenant - all unauthenticated - came here, so over UDP
  // it was never answered at all.
  bool _statelessChallenge(Uint8List msg, InternetAddress addr, StunAddress src,
      _SendFn send, void Function(ClientConfig) serve) {
    if (context.authMech != 'long-term' && context.realmCallback == null) {
      return false;
    }
    final req = decodeMessage(msg);
    if (req == null ||
        req.cls != StunClass.request ||
        req.method == StunMethod.binding) {
      return false;
    }
    if (req.integrityOffset != null || req.integritySha256Offset != null) {
      return false; // authenticated: the usual path
    }
    for (final a in req.attributes) {
      // 420 is the Session's to send.
      if (a.type < 0x8000 && !hasAttributeCodec(a.type)) return false;
    }
    if (!checkFingerprint(req.raw, req)) return true;
    _admitClient(src, 'udp', (cfg) {
      if (cfg == null || context.destroyed || context.draining) return;
      if (cfg.authMech != 'long-term') {
        serve(cfg);
        return;
      }
      final out = encodeMessage(
          method: req.method,
          cls: StunClass.error,
          transactionId: req.transactionId,
          attributes: [
            const StunAttribute(StunAttr.errorCode, 401),
            StunAttribute(StunAttr.realm, cfg.realm),
            StunAttribute(StunAttr.nonce,
                makeNonce(context.nonceKey, '${src.ip}:${src.port}')),
            StunAttribute(StunAttr.passwordAlgorithms,
                [PasswordAlgorithm(PasswordAlgorithmId.md5)]),
            if (context.software != null)
              StunAttribute(StunAttr.software, context.software),
          ]);
      send(out.buf, addr, src.port, (err) => _clientError(err, 'udp', src));
    });
    return true;
  }

  void _processUdpPacket(Uint8List msg, InternetAddress addr, String ip,
      int port, _SendFn send, StunAddress? local) {
    if (context.destroyed || local == null) return;
    final key = _udpKey(ip, port, local.ip, local.port);
    final client = context.clients[key];
    if (client != null) {
      _idle[key]?.refresh();
      client.feed(msg);
      return;
    }
    final src = StunAddress(ip, port);
    if (context.draining) return;
    // Only a STUN request opens a client. Anything else from an unknown
    // 5-tuple - ChannelData, an indication, noise, a forged flood - would
    // cost a client and a maxConnections slot for nothing.
    if (msg.length < 20 ||
        !isStun(msg) ||
        (msg[0] & 0x01) != 0 ||
        (msg[1] & 0x10) != 0 ||
        msg[4] != 0x21 ||
        msg[5] != 0x12 ||
        msg[6] != 0xA4 ||
        msg[7] != 0x42) {
      return;
    }

    void createClient(ClientConfig cfg) {
      // Another datagram may have won the race.
      if (context.clients.containsKey(key)) return;
      void sendErr(Object err) => _clientError(err, 'udp', src);
      final c = _createClientSocket(
          src, (buf) => send(buf, addr, port, sendErr), local, 'udp', cfg);
      _udpKeySet(key, port, c);
      final idle = _setupIdleTimeout(key);
      if (idle != null) _idle[key] = idle;
      c.on('close', () {
        _idle.remove(key)?.cancel();
        _udpKeyDelete(key);
      });
      c.feed(msg);
    }

    bool full() =>
        context.maxConnections > 0 &&
        context.stats.activeConnections >= context.maxConnections;

    // A plain Binding request (what a browser sends to a stun: URL) is
    // answered without a client - each one used to hold a client for
    // unallocatedTimeout, so a forged flood held gigabytes.
    if (msg[0] == 0x00 &&
        msg[1] == 0x01 &&
        !context.secureStun &&
        _statelessBinding(msg, addr, src, send)) {
      return;
    }
    if (_statelessChallenge(msg, addr, src, send, (cfg) {
      if (!full()) createClient(cfg);
    })) {
      return;
    }
    if (full()) return;
    if (context.pendingAccepts.contains(key)) return;
    context.pendingAccepts.add(key);

    _admitClient(src, 'udp', (cfg) {
      context.pendingAccepts.remove(key);
      if (cfg == null) return;
      // The server may have stopped or started draining under a deferred
      // hook.
      if (context.destroyed || context.draining) return;
      createClient(cfg);
    });
  }

  _SendFn _sendVia(RawDatagramSocket sock) {
    final out = DatagramSender(sock);
    _senders.add(out);
    return (Uint8List b, InternetAddress addr, int port,
            [void Function(Object err)? onErr]) =>
        out.send(
            b,
            addr,
            port,
            onErr ??
                (e) => _clientError(e, 'udp', StunAddress(ipText(addr), port)));
  }

  // ----------------------------------------------------- UDP listener --

  Future<void> _startUdp(ListenConfig config) async {
    final port = config.port ?? 3478;
    final address = config.address ?? '0.0.0.0';
    RawDatagramSocket udp;
    try {
      final size = checkedSocketBufferSize(
          config.socketBufferSize, 'listen[].socketBufferSize');
      udp = await RawDatagramSocket.bind(address, port,
          reuseAddress: config.reuseAddr);
      applySocketBufferSize(udp, size);
    } catch (e) {
      _ev.emit('error', [ListenError('udp', address, port, e)]);
      return;
    }
    if (context.destroyed) {
      udp.close();
      return;
    }
    final local = StunAddress(ipText(udp.address), udp.port);
    final send = _sendVia(udp);
    udp.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = udp.receive()) != null) {
        _processUdpPacket(
            d!.data, d.address, ipText(d.address), d.port, send, local);
      }
    }, onError: (Object e) {
      if (_ev.listenerCount('error') > 0) {
        _ev.emit('error', [ListenError('udp', address, port, e)]);
      }
    });
    _listeners.add(_Listener('udp', local.ip, local.port, udp.close));
    _ev.emit('listening', [ListeningInfo('udp', local.ip, local.port)]);
  }

  // The unspecified address split into one socket per interface address, so
  // a reply leaves from the address the request came to (with one socket on
  // 0.0.0.0 the OS picks the source, and a multi-homed client gets answers
  // from an address it never wrote to). Not split: an explicit address,
  // port 0 (each socket would get a different port), or perAddress false.
  Future<List<String>> _datagramAddresses(ListenConfig config) async {
    final address = config.address ?? '0.0.0.0';
    if (config.perAddress == false || config.port == 0) return [address];
    final any6 = address == '::';
    if (address != '0.0.0.0' && !any6) return [address];
    final out = <String>[];
    for (final x in await _listInterfaces()) {
      if (!x.v4 && !any6) continue;
      // Link-local IPv6 needs a scope id to bind and is no use off-link.
      if (!x.v4 && x.address.toLowerCase().startsWith('fe80:')) continue;
      if (!out.contains(x.address)) out.add(x.address);
    }
    return out.isEmpty ? [address] : out;
  }

  Future<void> _startConfigs(List<ListenConfig> configs) async {
    final starts = <Future<void>>[];
    for (final lc in configs) {
      final transport = (lc.transport ?? 'udp').toLowerCase();
      if (transport == 'udp') {
        final addrs = await _datagramAddresses(lc);
        for (final a in addrs) {
          starts
              .add(_startUdp(addrs.length > 1 ? lc.copyWith(address: a) : lc));
        }
      } else if (transport == 'tcp') {
        starts.add(_startTcp(lc));
      } else if (transport == 'tls') {
        starts.add(_startTls(lc));
      } else if (transport == 'ws' || transport == 'wss') {
        starts.add(_startWs(lc, transport));
      } else if (transport == 'dtls') {
        final addrs = await _datagramAddresses(lc);
        for (final a in addrs) {
          starts
              .add(_startDtls(addrs.length > 1 ? lc.copyWith(address: a) : lc));
        }
      } else {
        _ev.emit('error', [ArgumentError('Unknown transport: $transport')]);
      }
    }
    await Future.wait(starts);
  }

  /// Start the endpoints given in [ServerOptions.listen].
  Future<void> start() async {
    await _refreshIfaces();
    await _startConfigs(_listenConfig);
  }

  /// Start [config] (a [ListenConfig] or a list of them; default UDP and
  /// TCP on 3478). Each call starts only the endpoints it adds. Completes
  /// once they are bound; a failure is an 'error' event (thrown with no
  /// listener, as Node's EventEmitter does).
  Future<void> listen([Object? config]) async {
    final list = config == null
        ? const [ListenConfig(port: 3478, transport: 'udp')]
        : config is ListenConfig
            ? [config]
            : (config as List).cast<ListenConfig>();
    final added = <ListenConfig>[];
    for (final lc in list) {
      if (lc.transport == null) {
        added
          ..add(lc.copyWith(transport: 'udp'))
          ..add(lc.copyWith(transport: 'tcp'));
      } else {
        added.add(lc);
      }
    }
    _listenConfig.addAll(added);
    await _refreshIfaces();
    await _startConfigs(added);
  }

  /// The bound address of each listener.
  List<ListeningInfo> get addresses =>
      [for (final l in _listeners) ListeningInfo(l.type, l.address, l.port)];

  /// Graceful shutdown: no new clients; stop once the existing ones are
  /// gone, or after [timeout].
  Future<void> drain([Duration timeout = const Duration(seconds: 30)]) {
    context.draining = true;
    final c = Completer<void>();
    late Timer interval, deadline;
    void finish() {
      interval.cancel();
      deadline.cancel();
      if (!c.isCompleted) c.complete(stop());
    }

    interval = Timer.periodic(const Duration(milliseconds: 500), (_) {
      if (context.clients.isEmpty) finish();
    });
    deadline = Timer(timeout, finish);
    return c.future;
  }

  Future<void> stop() async {
    context.destroyed = true;
    context.draining = false;
    for (final c in List.of(context.clients.values)) {
      try {
        c.close();
      } catch (_) {}
    }
    context.clients.clear();
    _udpPortRefs.clear();
    _udpKeyPort.clear();
    for (final i in _idle.values) {
      i.cancel();
    }
    _idle.clear();
    for (final r in context.relayReservations.values) {
      r.timer?.cancel();
      r.socket.close();
    }
    context.relayReservations.clear();
    for (final l in _listeners) {
      l.close();
    }
    _listeners.clear();
    for (final s in _senders) {
      s.close();
    }
    _senders.clear();
    for (final d in List.of(_streams)) {
      d();
    }
    _streams.clear();
    _ev.emit('close');
  }

  // ----------------------------------------------------- credentials --

  void addUser(String username, String password) {
    context.credentials[username] = password;
    for (final c in context.clients.values) {
      c.addUser(username, password);
    }
  }

  void removeUser(String username) {
    context.credentials.remove(username);
    for (final c in context.clients.values) {
      c.removeUser(username);
    }
  }

  // ------------------------------------------------- external socket --

  /// Feed a datagram that arrived on the external socket (options.socket or
  /// socket6) from ([address], [port]) - a demuxer's TURN share of a shared
  /// port (RFC 9443).
  void handlePacket(Uint8List msg, String address, int port) {
    if (context.destroyed) return;
    final v6 = address.contains(':');
    final local = v6 ? _extLocal6 : _extLocal;
    final send = v6 ? _extSend6 : _extSend;
    if (local == null || send == null) return;
    final addr = InternetAddress.tryParse(address);
    if (addr == null) return;
    // RFC 7983: a DTLS record's first byte is 20-63.
    final cert = _dtlsShared;
    if (cert != null && msg.isNotEmpty && msg[0] >= 20 && msg[0] <= 63) {
      _dtlsDatagram(msg, addr, port, local, (v6 ? _extDtls6 : _extDtls)!, cert);
      return;
    }
    _processUdpPacket(msg, addr, ipText(addr), port, send, local);
  }

  /// Is ([address], [port]) an active client on the external socket? A
  /// demuxer asks to tell TURN ChannelData (first byte 64-79) from a QUIC
  /// short header.
  bool hasClient(String address, int port) {
    if (context.destroyed) return false;
    final local = address.contains(':') ? _extLocal6 : _extLocal;
    if (local == null) return false;
    if (!_udpPortRefs.containsKey(port) && !_dtlsPortRefs.containsKey(port)) {
      return false;
    }
    final key = _udpKey(address, port, local.ip, local.port);
    return context.clients.containsKey(key) || _dtlsConns.containsKey(key);
  }

  // ------------------------------------------------------------- API --

  int getClientCount() => context.clients.length;
  Map<String, TurnSocket> getClients() => context.clients;
  ServerStats getStats() => context.stats.copy();
  bool isHealthy() => !context.destroyed && _listeners.isNotEmpty;
  bool isDraining() => context.draining;

  /// The settings now, in the shape setConfiguration takes. Secrets,
  /// callbacks and listen addresses are left out.
  Map<String, Object?> getConfiguration() => {
        'software': context.software,
        'relay': {
          'ip': context.relayIp,
          'externalIp': context.externalIp,
          'portRange': [context.portRange.$1, context.portRange.$2],
        },
        'auth': {'mechanism': context.authMech, 'realm': context.realm},
        'maxAllocateLifetime': context.maxAllocateLifetime,
        'defaultAllocateLifetime': context.defaultAllocateLifetime,
        'secureStun': context.secureStun,
        'checkOriginConsistency': context.checkOriginConsistency,
        'allowLoopback': context.allowLoopback,
        'allowMulticast': context.allowMulticast,
        'allowPrivatePeers': context.allowPrivatePeers,
        'allowedPeers':
            context.allowedPeers == null ? null : [...context.allowedPeers!],
        'deniedPeers':
            context.deniedPeers == null ? null : [...context.deniedPeers!],
        'allowTcpRelay': context.allowTcpRelay,
        'maxTcpConnectionsPerAllocation':
            context.maxTcpConnectionsPerAllocation,
        'ipQuota': context.ipQuota,
        'unallocatedTimeout': context.unallocatedTimeout,
        'handshakeTimeout': context.handshakeTimeout,
        'maxConnections': context.maxConnections,
        'userQuota': context.userQuota,
        'totalQuota': context.totalQuota,
        'maxDataSize': context.maxDataSize,
        'maxPermissionsPerAllocation': context.maxPermissionsPerAllocation,
        'maxChannelsPerAllocation': context.maxChannelsPerAllocation,
        'idleTimeout': context.idleTimeout,
        'hookTimeout': context.hookTimeout,
      };

  static const _liveNumbers = {
    'maxAllocateLifetime',
    'defaultAllocateLifetime',
    'hookTimeout',
    'maxConnections',
    'userQuota',
    'totalQuota',
    'maxDataSize',
    'idleTimeout',
    'maxPermissionsPerAllocation',
    'maxChannelsPerAllocation',
    'ipQuota',
    'unallocatedTimeout',
    'handshakeTimeout',
    'maxTcpConnectionsPerAllocation',
  };
  static const _liveBooleans = {
    'allowLoopback',
    'allowMulticast',
    'allowPrivatePeers',
    'allowTcpRelay',
  };
  static const _never = {
    'listen',
    'tls',
    'dtls',
    'sniCallback',
    'SNICallback',
    'realmCallback',
    'relayCallback',
    'createDTLSServer',
    'lemonTls',
  };

  /// Change settings on a running server, as
  /// RTCPeerConnection.setConfiguration does:
  ///
  /// - partial: only the settings given are touched;
  /// - a fixed setting may be passed with its current value (so a
  ///   get-modify-set round trip works); a different value throws
  ///   [InvalidModificationError];
  /// - a malformed value throws [ArgumentError];
  /// - all or nothing: everything is checked before anything applies.
  ///
  /// relay.*, the lifetimes, allowLoopback/Multicast and hookTimeout apply to
  /// clients from now on; the limits and timeouts at once, for everyone;
  /// relay.local at the next relayed datagram.
  void setConfiguration(Map<String, Object?> changes) {
    final apply = <void Function()>[];

    void fixed(String name, Object? current, Object? v) {
      if (v == current) return;
      throw InvalidModificationError('$name cannot change on a running server');
    }

    int num(String name, Object? v) {
      if (v is! int || v < 0) {
        throw ArgumentError('$name must be a non-negative number');
      }
      return v;
    }

    bool boolean(String name, Object? v) {
      if (v is! bool) throw ArgumentError('$name must be true or false');
      return v;
    }

    List<String>? peers(String name, Object? v) {
      if (v == null) return null;
      if (v is! List) throw ArgumentError('$name must be a list of ranges');
      final l = [for (final x in v) x.toString()];
      compilePeerRanges(l); // FormatException before anything applies
      return l;
    }

    for (final MapEntry(:key, value: v) in changes.entries) {
      if (key == 'relay') {
        if (v is! Map) throw ArgumentError('relay must be a map');
        for (final MapEntry(key: rk, value: rv) in v.entries) {
          switch (rk) {
            case 'externalIp':
              if (rv != null && isIP(rv as String?) == 0) {
                throw ArgumentError(
                    'relay.externalIp is not an IP address: $rv');
              }
              apply.add(() => context.externalIp = rv as String?);
            case 'ip':
              if (rv is! String || isIP(rv) == 0) {
                throw ArgumentError('relay.ip is not an IP address: $rv');
              }
              apply.add(() => context.relayIp = rv);
            case 'local':
              if (rv != null && rv is! RelayLocal) {
                throw ArgumentError('relay.local must be a function, or null');
              }
              apply.add(() => context.relayLocal = rv as RelayLocal?);
            case 'portRange':
              final (int, int) range;
              if (rv is List &&
                  rv.length == 2 &&
                  rv[0] is int &&
                  rv[1] is int) {
                range = (rv[0] as int, rv[1] as int);
              } else if (rv is (int, int)) {
                range = rv;
              } else {
                throw ArgumentError(
                    'relay.portRange must be [low, high] within 1-65535');
              }
              if (!(range.$1 >= 1 &&
                  range.$2 <= 65535 &&
                  range.$1 <= range.$2)) {
                throw ArgumentError(
                    'relay.portRange must be [low, high] within 1-65535');
              }
              apply.add(() => context.portRange = range);
            case 'socketBufferSize':
              final size = checkedSocketBufferSize(
                  rv, 'setConfiguration: relay.socketBufferSize');
              apply.add(() => context.relaySocketBufferSize = size);
            default:
              throw ArgumentError('unknown option relay.$rk');
          }
        }
      } else if (key == 'auth') {
        if (v is! Map) throw ArgumentError('auth must be a map');
        for (final MapEntry(key: ak, value: av) in v.entries) {
          switch (ak) {
            case 'mechanism':
              fixed('auth.mechanism', context.authMech, av);
            case 'realm':
              fixed('auth.realm', context.realm, av);
            case 'secret' || 'credentials':
              throw InvalidModificationError('auth.$ak cannot change on a '
                  'running server - use addUser / removeUser for users');
            default:
              throw ArgumentError('unknown option auth.$ak');
          }
        }
      } else if (key == 'allowedPeers') {
        final l = peers(key, v);
        apply.add(() => context.allowedPeers = l);
      } else if (key == 'deniedPeers') {
        final l = peers(key, v);
        apply.add(() => context.deniedPeers = l);
      } else if (_liveNumbers.contains(key)) {
        final n = num(key, v);
        apply.add(() => _setNumber(key, n));
      } else if (_liveBooleans.contains(key)) {
        final b = boolean(key, v);
        apply.add(() => _setBool(key, b));
      } else if (key == 'software') {
        fixed(key, context.software, v);
      } else if (key == 'secureStun') {
        fixed(key, context.secureStun, v);
      } else if (key == 'checkOriginConsistency') {
        fixed(key, context.checkOriginConsistency, v);
      } else if (_never.contains(key)) {
        throw InvalidModificationError(
            '$key cannot change on a running server');
      } else {
        throw ArgumentError('unknown option $key');
      }
    }
    for (final a in apply) {
      a();
    }
  }

  void _setNumber(String key, int v) {
    switch (key) {
      case 'maxAllocateLifetime':
        context.maxAllocateLifetime = v;
      case 'defaultAllocateLifetime':
        context.defaultAllocateLifetime = v;
      case 'hookTimeout':
        context.hookTimeout = v;
      case 'maxConnections':
        context.maxConnections = v;
      case 'userQuota':
        context.userQuota = v;
      case 'totalQuota':
        context.totalQuota = v;
      case 'maxDataSize':
        context.maxDataSize = v;
      case 'idleTimeout':
        context.idleTimeout = v;
      case 'maxPermissionsPerAllocation':
        context.maxPermissionsPerAllocation = v;
      case 'maxChannelsPerAllocation':
        context.maxChannelsPerAllocation = v;
      case 'ipQuota':
        context.ipQuota = v;
      case 'unallocatedTimeout':
        context.unallocatedTimeout = v;
      case 'handshakeTimeout':
        context.handshakeTimeout = v;
      case 'maxTcpConnectionsPerAllocation':
        context.maxTcpConnectionsPerAllocation = v;
    }
  }

  void _setBool(String key, bool v) {
    switch (key) {
      case 'allowLoopback':
        context.allowLoopback = v;
      case 'allowMulticast':
        context.allowMulticast = v;
      case 'allowPrivatePeers':
        context.allowPrivatePeers = v;
      case 'allowTcpRelay':
        context.allowTcpRelay = v;
    }
  }
}
