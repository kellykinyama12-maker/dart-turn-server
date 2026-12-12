// The socket layer (port of socket.js): one TurnSocket per client.
//
// Server side it owns what the Session can't - the allocation's relay port,
// peers' datagrams in and out of it, relay-to-relay delivery in memory, and
// the RFC 5780 answer from the secondary address. Client side it carries the
// Session's messages to the TURN server.
//
// Phase 3 carries UDP: the stream, DTLS and WebSocket transports and RFC 6062
// TCP relaying come in later phases.

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'events.dart';
import 'net_util.dart';
import 'session.dart';
import 'stream_io.dart';
import 'udp_buffers.dart';
import 'wire.dart';

// ------------------------------------------------------------- types --

/// relay.local's answer for a peer address the application owns: called
/// with the datagram, the relayed address it comes from, and `reply` - what
/// the peer answers enters the relay through it, as a datagram from the
/// peer. `reply` returns false once the allocation is gone.
typedef LocalDeliver = void Function(
    Uint8List data, StunAddress from, bool Function(Uint8List) reply);

/// relay.local: is (ip, port) the application's own? Its deliverer if so.
typedef RelayLocal = LocalDeliver? Function(String ip, int port);

/// The relay settings as they are now (Server reads them at each allocation).
class RelaySettings {
  final String? relayIp;
  final String? externalIp;
  final (int, int) portRange;
  final int socketBufferSize;
  const RelaySettings(
      {this.relayIp,
      this.externalIp,
      this.portRange = (49152, 65535),
      this.socketBufferSize = defaultSocketBufferSize});
}

/// relayCallback's question: where should this allocation's relay be?
class RelayRequest {
  final String? username;
  final StunAddress? source;
  final int? requestedFamily;
  RelayRequest(this.username, this.source, this.requestedFamily);
}

/// relayCallback's answer; any field null keeps the configured value.
class RelayOverride {
  final String? ip;
  final String? externalIp;
  final (int, int)? portRange;
  const RelayOverride({this.ip, this.externalIp, this.portRange});
}

typedef RelayCallback = void Function(
    RelayRequest info, void Function(RelayOverride? config) cb);

/// 'icmpError': a relay send failed (RFC 8656 §11.5). [peer] is null for an
/// error the socket reported with no datagram attached.
class IcmpErrorInfo {
  final int type, code;
  final StunAddress? peer;
  final Object error;
  IcmpErrorInfo(this.type, this.code, this.peer, this.error);
}

/// An EVEN-PORT reservation (RFC 5766 §14.9): the port held, and its expiry.
class Reservation {
  final RawDatagramSocket socket;
  final Timer? timer;
  Reservation(this.socket, this.timer);
}

// ---------------------------------------------------------- ICMP map --

String? _errnoName(int errno) {
  if (Platform.isWindows) {
    return const {
      10061: 'ECONNREFUSED',
      10065: 'EHOSTUNREACH',
      10051: 'ENETUNREACH',
      10040: 'EMSGSIZE',
    }[errno];
  }
  if (Platform.isMacOS || Platform.isIOS) {
    return const {
      61: 'ECONNREFUSED',
      65: 'EHOSTUNREACH',
      51: 'ENETUNREACH',
      40: 'EMSGSIZE',
    }[errno];
  }
  return const {
    111: 'ECONNREFUSED',
    113: 'EHOSTUNREACH',
    101: 'ENETUNREACH',
    90: 'EMSGSIZE',
  }[errno];
}

/// An errno name as ICMP (RFC 8656 §11.5): ICMPv4 Destination Unreachable
/// is type 3; ICMPv6 (RFC 4443) is type 1 with other codes, and Packet Too
/// Big type 2. Null for errors that aren't an ICMP condition.
IcmpValue? icmpForErrorCode(String? code, bool v6) => switch (code) {
      'ECONNREFUSED' => v6
          ? const IcmpValue(type: 1, code: 4)
          : const IcmpValue(type: 3, code: 3),
      'EHOSTUNREACH' => v6
          ? const IcmpValue(type: 1, code: 3)
          : const IcmpValue(type: 3, code: 1),
      'ENETUNREACH' => v6
          ? const IcmpValue(type: 1, code: 0)
          : const IcmpValue(type: 3, code: 0),
      'EMSGSIZE' => v6
          ? const IcmpValue(type: 2, code: 0)
          : const IcmpValue(type: 3, code: 4),
      _ => null,
    };

IcmpValue? _icmpFor(Object err, [String? peerIp]) {
  final errno = err is SocketException ? err.osError?.errorCode : null;
  if (errno == null) return null;
  return icmpForErrorCode(
      _errnoName(errno), peerIp != null && peerIp.contains(':'));
}

// ------------------------------------------------- process-wide state --
//
// Two clients relaying through the same server - the usual case when both
// are behind NATs that need TURN - means relay A sending to relay B's
// address: this server's own external IP. On the network that datagram
// leaves for the router and must be turned around there (NAT hairpinning),
// which home routers mostly don't do for UDP: the call never connects. So a
// datagram addressed to one of our own relays is handed to it directly,
// through the same handler a network datagram takes, from the sender's
// relayed address. Permissions, hooks and accounting apply as they would.

final _localRelays = <String, TurnSocket>{};
final _localRelayIps = <String, int>{};

void _addRelayIp(String ip) =>
    _localRelayIps[ip] = (_localRelayIps[ip] ?? 0) + 1;

void _removeRelayIp(String ip) {
  final n = _localRelayIps[ip];
  if (n == null) return;
  if (n <= 1) {
    _localRelayIps.remove(ip);
  } else {
    _localRelayIps[ip] = n - 1;
  }
}

/// Is [ip] an address one of this process's relays is announced on? Such a
/// peer is this server itself (the Session's peer-policy exemption).
bool isOwnRelayIp(String ip) =>
    _localRelayIps.isNotEmpty && _localRelayIps.containsKey(ip);

// In-process deliveries are asynchronous, as a datagram would be: one FIFO
// queue drained by one zero-delay timer, so order is kept.
var _deliverQueue = <void Function()>[];
var _deliverScheduled = false;

void _deliverLater(void Function() fn) {
  _deliverQueue.add(fn);
  if (!_deliverScheduled) {
    _deliverScheduled = true;
    Timer.run(_drainDeliveries);
  }
}

void _drainDeliveries() {
  _deliverScheduled = false;
  final q = _deliverQueue;
  _deliverQueue = [];
  for (final fn in q) {
    try {
      fn();
    } catch (e, st) {
      Zone.current.handleUncaughtError(e, st);
    }
  }
}

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

// Allocations announced with 'allocate' (so 'allocate:expired' pairs).
final _announced = Expando<bool>();

// ------------------------------------------------------- relay socket --

/// An allocation's UDP relay port. Datagrams from peers - and from relays
/// of this process, handed over in memory - go to [onMessage].
class _UdpRelay {
  final RawDatagramSocket sock;
  void Function(Uint8List data, String ip, int port)? onMessage;
  void Function(Object err)? onError;
  StreamSubscription<RawSocketEvent>? _sub;
  bool closed = false;

  _UdpRelay(this.sock) {
    _sub = sock.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while (!closed && (d = sock.receive()) != null) {
        onMessage?.call(d!.data, ipText(d.address), d.port);
      }
    }, onError: (Object e) => onError?.call(e));
  }

  int get port => sock.port;

  void deliver(Uint8List data, String ip, int port) =>
      onMessage?.call(data, ip, port);

  void send(Uint8List data, StunAddress peer, void Function(Object) onErr) {
    final addr = InternetAddress.tryParse(peer.ip);
    if (addr == null) return;
    try {
      sock.send(data, addr, peer.port);
    } catch (e) {
      onErr(e);
    }
  }

  void close() {
    if (closed) return;
    closed = true;
    _sub?.cancel();
    sock.close();
  }
}

class _Bound {
  final RawDatagramSocket sock;
  final StunAddress address;
  final Uint8List? token;
  _Bound(this.sock, this.address, this.token);
}

// ------------------------------------------------------------ options --

class TurnSocketOptions {
  final bool isServer;

  /// An existing Session to wrap (else one is made from these options).
  final Session? session;

  // Session settings.
  final String? software;
  final String authMech;
  final String? realm;
  final Map<String, String>? credentials;
  final String? secret;
  final String? username;
  final String? password;
  final int? rto;
  final int tcpTimeout;
  final StunAddress? source;
  final StunAddress? localAddress;
  final String? transportType;
  final int hookTimeout;
  final List<int>? nonceKey;
  final String? relayIp;
  final String? externalIp;
  final (int, int) portRange;
  final int maxAllocateLifetime;
  final int defaultAllocateLifetime;
  final bool secureStun;
  final bool checkOriginConsistency;
  final bool allowLoopback;
  final bool allowMulticast;
  final bool allowPrivatePeers;
  final bool Function(String ip)? isSelfServiceIp;
  final List<String>? allowedPeers;
  final List<String>? deniedPeers;
  final bool allowTcpRelay;
  final int maxTcpConnectionsPerAllocation;

  /// Default: on, except over TLS, DTLS and wss (RFC 8489 §7).
  final bool? useFingerprint;
  final StunAddress? secondaryAddress;

  // Server side.
  /// Send to the client (the Server's transport).
  final void Function(Uint8List buf)? send;

  /// The relay settings now; read at each allocation.
  final RelaySettings Function()? relayConfig;

  /// Is (ip, port) this server itself - a listener, or any port of an
  /// address of this machine? Never relayed to over the network.
  final bool Function(String ip, int port)? isSelfService;
  final RelayLocal? relayLocal;
  final RelayCallback? relayCallback;

  /// EVEN-PORT reservations, shared by every client of a Server: the token
  /// is claimed from a different 5-tuple. A standalone socket owns its own.
  final Map<String, Reservation>? reservations;

  /// Answer a CHANGE-REQUEST from the secondary address (RFC 5780).
  final void Function(Uint8List buf, ChangeRequest change)? secondarySend;

  /// Buffers of the UDP sockets this socket binds; see udp_buffers.dart.
  final Object? socketBufferSize;
  final InterfaceLister? listInterfaces;

  // Client side.
  final String? server;

  /// tls / wss: trusted roots (PEM text, bytes or a path) instead of the
  /// system's; and whether the server's certificate is checked at all.
  final Object? ca;
  final bool rejectUnauthorized;

  /// tls: ALPN protocols to offer (RFC 7443: stun.turn).
  final List<String>? alpnProtocols;

  /// ws / wss: the path (default /), or the whole URL.
  final String? wsPath;
  final String? wsUrl;
  final int port;

  const TurnSocketOptions({
    this.isServer = false,
    this.session,
    this.software,
    this.authMech = 'none',
    this.realm,
    this.credentials,
    this.secret,
    this.username,
    this.password,
    this.rto,
    this.tcpTimeout = 39500,
    this.source,
    this.localAddress,
    this.transportType,
    this.hookTimeout = 5000,
    this.nonceKey,
    this.relayIp,
    this.externalIp,
    this.portRange = (49152, 65535),
    this.maxAllocateLifetime = 3600,
    this.defaultAllocateLifetime = 600,
    this.secureStun = false,
    this.checkOriginConsistency = false,
    this.allowLoopback = false,
    this.allowMulticast = false,
    this.allowPrivatePeers = false,
    this.isSelfServiceIp,
    this.allowedPeers,
    this.deniedPeers,
    this.allowTcpRelay = false,
    this.maxTcpConnectionsPerAllocation = 8,
    this.useFingerprint,
    this.secondaryAddress,
    this.send,
    this.relayConfig,
    this.isSelfService,
    this.relayLocal,
    this.relayCallback,
    this.reservations,
    this.secondarySend,
    this.socketBufferSize,
    this.listInterfaces,
    this.server,
    this.ca,
    this.rejectUnauthorized = true,
    this.alpnProtocols,
    this.wsPath,
    this.wsUrl,
    this.port = 3478,
  });
}

// ------------------------------------------------------------- socket --

class TurnSocket {
  final TurnSocketOptions options;
  final Session session;
  final _ev = EventEmitter();
  final _rand = Random();
  final int _socketBufferSize;
  final Map<String, Reservation> _reservations;
  final bool _ownsReservations;

  bool _destroyed = false;
  _UdpRelay? _relay;
  StunAddress? _relayAddress;
  bool _relayIsTcp = false;
  Map<String, (_UdpRelay, bool Function(Uint8List))>? _localReplies;

  // Client side.
  final String _transportType;
  RawDatagramSocket? _udp;
  Socket? _stream;
  StreamWriter? _writer;
  WebSocket? _ws;
  InternetAddress? _serverAddr;

  TurnSocket([this.options = const TurnSocketOptions()])
      : session = options.session ?? _makeSession(options),
        _socketBufferSize = checkedSocketBufferSize(options.socketBufferSize),
        _reservations = options.reservations ?? {},
        _ownsReservations = options.reservations == null,
        _transportType = options.transportType ?? 'udp' {
    _wire();
  }

  static Session _makeSession(TurnSocketOptions o) => Session(SessionOptions(
        isServer: o.isServer,
        software: o.software,
        authMech: o.authMech,
        realm: o.realm,
        credentials: o.credentials,
        secret: o.secret,
        username: o.username,
        password: o.password,
        rto: o.rto,
        tcpTimeout: o.tcpTimeout,
        source: o.source,
        localAddress: o.localAddress,
        transportType: o.transportType,
        hookTimeout: o.hookTimeout,
        nonceKey: o.nonceKey,
        relayIp: o.relayIp,
        externalIp: o.externalIp,
        portRange: o.portRange,
        maxAllocateLifetime: o.maxAllocateLifetime,
        defaultAllocateLifetime: o.defaultAllocateLifetime,
        secureStun: o.secureStun,
        checkOriginConsistency: o.checkOriginConsistency,
        allowLoopback: o.allowLoopback,
        allowMulticast: o.allowMulticast,
        allowPrivatePeers: o.allowPrivatePeers,
        isOwnRelayIp: isOwnRelayIp,
        isSelfServiceIp: o.isSelfServiceIp,
        allowedPeers: o.allowedPeers,
        deniedPeers: o.deniedPeers,
        allowTcpRelay: o.allowTcpRelay,
        maxTcpConnectionsPerAllocation: o.maxTcpConnectionsPerAllocation,
        secondaryAddress: o.secondaryAddress,
        useFingerprint: o.useFingerprint ??
            (o.transportType != 'tls' &&
                o.transportType != 'dtls' &&
                o.transportType != 'wss'),
      ));

  bool get isServer => session.isServer;
  bool get destroyed => _destroyed;

  void on(String event, Function listener) => _ev.on(event, listener);
  void once(String event, Function listener) => _ev.once(event, listener);
  void off(String event, Function listener) => _ev.off(event, listener);
  int listenerCount(String event) => _ev.listenerCount(event);

  // ------------------------------------------------------------ wiring --

  void _wire() {
    session.on('message', (Uint8List buf) {
      if (_destroyed) return;
      final send = options.send;
      if (send != null) {
        send(buf);
      } else if (!isServer) {
        _sendToServer(buf);
      }
    });

    session.on('allocate', (Allocation alloc) {
      if (!isServer) return;
      // The relay port binds asynchronously: confirm or reject later.
      alloc.defer();
      _onAllocate(alloc);
    });

    session.on('allocate:expired', (Allocation alloc) {
      _releaseRelay();
      // An allocation that failed, or was dropped before its relay port was
      // bound, was never announced: no 'allocate:expired' either, or every
      // quota counter would go below zero.
      if (_announced[alloc] != true) return;
      _announced[alloc] = false;
      _ev.emit('allocate:expired', [alloc]);
    });

    // Client sent a Send indication: relay to the peer.
    session.on('relay', (StunAddress peer, Uint8List data) {
      if (_relay == null || _destroyed) return;
      _sendFromRelay(peer, data);
      _relayed('outbound', peer, data.length, null);
    });

    session.on('data', (StunAddress peer, Uint8List data, int? channel) {
      if (!isServer) {
        _ev.emit('data', [peer, data, channel]);
        return;
      }
      // ChannelData from the client: relay to the peer.
      if (_relay == null || _destroyed) return;
      _sendFromRelay(peer, data);
      _relayed('outbound', peer, data.length, channel);
    });

    // RFC 5780: a Binding with CHANGE-REQUEST, answered from the secondary
    // address.
    session.on('change_request',
        (StunMessage msg, ChangeRequest change, List<StunAttribute> attrs) {
      final s = options.secondarySend;
      if (s == null) return;
      s(
          encodeMessage(
                  method: StunMethod.binding,
                  cls: StunClass.success,
                  transactionId: msg.transactionId,
                  attributes: attrs)
              .buf,
          change);
    });

    session.on('error', (Object err) => _ev.emit('error', [err]));

    // Client side.
    session.on('success', (StunMessage m) => _ev.emit('success', [m]));
    session.on('error_response',
        (StunMessage m, Object? err) => _ev.emit('error_response', [m, err]));
    session.on('timeout', () => _ev.emit('timeout'));
    session.on('redirect', (Object info) => _ev.emit('redirect', [info]));
    session.on('integrity_violation', () => _ev.emit('integrity_violation'));
    for (final name in const [
      'binding',
      'allocate',
      'refresh',
      'create_permission',
      'channel_bind',
      'connect',
      'connection_bind',
    ]) {
      session.on(
          '$name:success', (StunMessage m) => _ev.emit('$name:success', [m]));
      session.on('$name:error',
          (StunMessage m, Object? err) => _ev.emit('$name:error', [m, err]));
    }
    session.on('connection_attempt', (StunAddress peer, int id) {
      if (!isServer) _ev.emit('connectionAttempt', [peer, id]);
    });
    session.on('icmp', (StunAddress peer, IcmpValue icmp) {
      if (!isServer) _ev.emit('icmp', [peer, icmp]);
    });
  }

  // ------------------------------------------------- server: allocation --

  Future<void> _onAllocate(Allocation alloc) async {
    _Bound? bound;
    Object? err;
    try {
      bound = await _allocateRelayPort(alloc);
    } catch (e) {
      err = e;
    }
    // The client may have gone, or the allocation been dropped, while the
    // bind was in flight: nobody owns the port any more.
    final stale = _destroyed || !identical(session.getAllocation(), alloc);
    if (bound == null) {
      if (!stale) alloc.reject(err);
      return;
    }
    if (stale) {
      bound.sock.close();
      return;
    }
    try {
      alloc.confirm(bound.address, reservationToken: bound.token);
    } catch (e) {
      // A throw here (an address that can't be encoded, say) fails this one
      // allocation, not the process.
      bound.sock.close();
      _ev.emit('error', [e]);
      session.dropAllocation(alloc);
      return;
    }
    final relay = _UdpRelay(bound.sock)
      ..onMessage = _onPeerDatagram
      ..onError = _onRelayError;
    _relay = relay;
    _relayAddress = bound.address;
    _relayIsTcp = alloc.transport == StunTransport.tcp;
    if (!_relayIsTcp) _localRelays[_relayKey(bound.address)] = this;
    _addRelayIp(bound.address.ip);
    _announced[alloc] = true;
    _ev.emit('allocate', [alloc]);
  }

  static String _relayKey(StunAddress a) => '${a.ip}:${a.port}';

  void _releaseRelay() {
    final relay = _relay;
    if (relay == null) return;
    final addr = _relayAddress;
    if (addr != null) {
      if (identical(_localRelays[_relayKey(addr)], this)) {
        _localRelays.remove(_relayKey(addr));
      }
      _removeRelayIp(addr.ip);
    }
    relay.close();
    _relay = null;
    _relayIsTcp = false;
    _relayAddress = null;
    _localReplies = null;
  }

  Future<_Bound> _allocateRelayPort(Allocation alloc) async {
    // Read at each allocation, so setConfiguration({relay}) - the public
    // address discovered after boot, say - reaches clients already here.
    final live = options.relayConfig?.call();
    final relayIpOpt = live != null ? live.relayIp : options.relayIp;
    final externalIpOpt = live != null ? live.externalIp : options.externalIp;
    final range = live != null ? live.portRange : options.portRange;
    final bufferSize = live != null ? live.socketBufferSize : _socketBufferSize;
    var relayIp = relayIpOpt ?? '0.0.0.0';
    var externalIp = externalIpOpt ?? relayIp;

    // Resolve an unspecified address to a reachable one of its own family.
    if (externalIp == '0.0.0.0' || externalIp == '::') {
      final want6 = externalIp == '::';
      final la = session.context.localAddress;
      if (la != null &&
          la.ip != '0.0.0.0' &&
          la.ip != '::' &&
          !la.ip.startsWith('127.') &&
          la.ip != '::1' &&
          isIPv6(la.ip) == want6) {
        externalIp = la.ip;
      } else {
        String? found;
        final ifs = await (options.listInterfaces ?? systemInterfaces)();
        for (final x in ifs) {
          if (x.internal || x.v4 == want6) continue;
          if (want6 && x.address.toLowerCase().startsWith('fe80:')) continue;
          found = x.address;
          break;
        }
        // None: loopback (localhost testing).
        externalIp = found ?? (want6 ? '::1' : '127.0.0.1');
      }
    }
    var (minPort, maxPort) = range;

    // relayCallback: the relay for this allocation (multi-IP, geo-routing).
    final rc = options.relayCallback;
    if (rc != null) {
      final c = Completer<RelayOverride?>();
      rc(
          RelayRequest(
              alloc.username, session.context.source, alloc.requestedFamily),
          (cfg) {
        if (!c.isCompleted) c.complete(cfg);
      });
      final cfg = await c.future;
      if (cfg != null) {
        if (cfg.ip != null) relayIp = cfg.ip!;
        if (cfg.externalIp != null) externalIp = cfg.externalIp!;
        if (cfg.portRange != null) (minPort, maxPort) = cfg.portRange!;
      }
    }

    // RFC 6156 §4.2 / RFC 8656 §7.2: a relay needs an address of the family
    // asked for, to bind and to announce - 440 otherwise (every bind failed,
    // and the client got 508).
    final want6 = alloc.requestedFamily == StunFamily.ipv6;
    if (want6 && !(isIPv6(relayIp) && isIPv6(externalIp))) {
      throw const StunCodeException(
          440, 'Address family not supported (no IPv6 relay address)');
    }
    if (!want6 && !(isIPv4(relayIp) && isIPv4(externalIp))) {
      throw const StunCodeException(
          440, 'Address family not supported (no IPv4 relay address)');
    }

    if (alloc.transport == StunTransport.tcp) {
      throw UnsupportedError('RFC 6062 TCP relay: phase 5');
    }

    // RESERVATION-TOKEN: the port reserved by an earlier EVEN-PORT.
    final token = alloc.reservationToken;
    if (token != null) {
      final entry = _reservations.remove(_hex(token));
      if (entry == null) throw StateError('Invalid reservation token');
      entry.timer?.cancel();
      return _Bound(
          entry.socket, StunAddress(externalIp, entry.socket.port), null);
    }

    // EVEN-PORT: an even port; with its R bit, port+1 reserved as well.
    final needEven = alloc.evenPort != null;
    final needReserve = alloc.evenPort?.reserve ?? false;

    // Every port of the range is a candidate, walked from a random start.
    final first = needEven ? minPort + (minPort % 2) : minPort;
    final last = needReserve ? maxPort - 1 : maxPort;
    final step = needEven ? 2 : 1;
    final count = last >= first ? (last - first) ~/ step + 1 : 0;
    final start = count > 0 ? _rand.nextInt(count) : 0;
    final maxAttempts = min(count, 2000);

    for (var attempts = 0; attempts < maxAttempts; attempts++) {
      final port = first + ((start + attempts) % count) * step;
      RawDatagramSocket sock;
      try {
        sock = await RawDatagramSocket.bind(relayIp, port, reuseAddress: false);
      } catch (_) {
        continue; // port busy, try another
      }
      applySocketBufferSize(sock, bufferSize);
      if (!needReserve) {
        return _Bound(sock, StunAddress(externalIp, sock.port), null);
      }

      RawDatagramSocket reserved;
      try {
        reserved = await RawDatagramSocket.bind(relayIp, port + 1,
            reuseAddress: false);
      } catch (_) {
        sock.close(); // can't reserve N+1: another even port
        continue;
      }
      // RFC 5766 §14.9: held at least 30 s, then released.
      final t = randomBytes(8);
      final hex = _hex(t);
      final ttl = Timer(const Duration(seconds: 30), () {
        final e = _reservations.remove(hex);
        e?.socket.close();
      });
      _reservations[hex] = Reservation(reserved, ttl);
      return _Bound(sock, StunAddress(externalIp, sock.port), t);
    }
    throw StateError('No available relay port in range');
  }

  // ---------------------------------------------- server: relaying data --

  bool _checkHookSync(String name, Object info) {
    if (_ev.listenerCount(name) == 0) return true;
    var allowed = true;
    _ev.emit(name, [
      info,
      (bool result, [int? _, String? __]) => allowed = result,
    ]);
    return allowed;
  }

  void _relayed(String direction, StunAddress peer, int size, int? channel) {
    if (_ev.listenerCount('onRelayed') == 0) return;
    _ev.emit('onRelayed', [
      RelayInfo(session.getAllocation()?.username, session.context.source, peer,
          channel, size, direction)
    ]);
  }

  // A datagram from a peer (or a relay of ours, or relay.local's reply).
  void _onPeerDatagram(Uint8List data, String ip, int port) {
    if (_destroyed) return;
    if (!session.hasPermission(ip)) return;
    StunAddress? from;
    // beforeData: peer → client. Synchronous - this is the hot path.
    if (_ev.listenerCount('beforeData') > 0 &&
        !_checkHookSync(
            'beforeData',
            RelayInfo(session.getAllocation()?.username, session.context.source,
                from = StunAddress(ip, port), null, data.length, 'inbound'))) {
      return;
    }
    session.context.bytesIn += data.length;
    session.context.packetsIn++;
    final channel = session.getChannelByPeer(ip, port);
    if (channel != null) {
      session.sendChannelData(channel, data);
    } else {
      session.sendData(from ??= StunAddress(ip, port), data);
    }
    _relayed('inbound', from ?? StunAddress(ip, port), data.length, channel);
  }

  // Errors the socket reports carry no peer, so no RFC 8656 §11.5
  // indication can be built: surfaced for observability.
  void _onRelayError(Object err) {
    if (_destroyed) return;
    final icmp = _icmpFor(err) ?? const IcmpValue(type: 3, code: 3);
    _ev.emit('icmpError', [IcmpErrorInfo(icmp.type, icmp.code, null, err)]);
  }

  // A relay send failed for a known peer: RFC 8656 §11.5, a Data indication
  // with XOR-PEER-ADDRESS and ICMP. Anything else is an 'error'.
  void _reportRelaySendError(StunAddress peer, Object err) {
    final icmp = _icmpFor(err, peer.ip);
    if (icmp != null) {
      try {
        session.sendIcmpError(peer, icmp);
      } catch (_) {}
      _ev.emit('icmpError', [IcmpErrorInfo(icmp.type, icmp.code, peer, err)]);
    } else {
      _ev.emit('error', [err]);
    }
  }

  // Out of this relay to a peer: in memory when the peer is a relay of this
  // process, or the application's own (relay.local); otherwise the network.
  void _sendFromRelay(StunAddress peer, Uint8List out) {
    if (_relayIsTcp) return;
    final me = _relayAddress;
    final target = _localRelays.isNotEmpty
        ? _localRelays['${peer.ip}:${peer.port}']
        : null;
    if (target != null &&
        !identical(target, this) &&
        target._relay != null &&
        !target._destroyed &&
        me != null) {
      final copy = Uint8List.fromList(out);
      _deliverLater(() {
        final r = target._relay;
        if (r == null || target._destroyed) return;
        r.deliver(copy, me.ip, me.port);
      });
      return;
    }
    final local = options.relayLocal;
    final deliver =
        local != null && me != null ? local(peer.ip, peer.port) : null;
    if (deliver != null) {
      final data = Uint8List.fromList(out);
      final back = _replyFor(peer);
      _deliverLater(() {
        if (_destroyed || _relay == null) return;
        deliver(data, StunAddress(me!.ip, me.port), back);
      });
      return;
    }
    // A peer the policy blocks, allowed only because it is a relay address
    // of ours, is reached in memory above or not at all - on the network that
    // address could be some other service of this machine.
    if (session.isPolicyBlocked(peer.ip)) return;
    // Nor this server's own listeners or relay ports through the network.
    final self = options.isSelfService;
    if (self != null && self(peer.ip, peer.port)) return;
    _relay!.send(out, peer, (err) => _reportRelaySendError(peer, err));
  }

  // reply(buf) for a peer reached through relay.local: its answer enters
  // this relay as a datagram from that peer; false once the relay is gone.
  bool Function(Uint8List) _replyFor(StunAddress peer) {
    final key = '${peer.ip}:${peer.port}';
    final relay = _relay!;
    final r = _localReplies?[key];
    if (r != null && identical(r.$1, relay)) return r.$2;
    bool fn(Uint8List buf) {
      if (_destroyed || !identical(_relay, relay)) return false;
      final copy = Uint8List.fromList(buf);
      _deliverLater(() {
        if (_destroyed || !identical(_relay, relay)) return;
        relay.deliver(copy, peer.ip, peer.port);
      });
      return true;
    }

    (_localReplies ??= {})[key] = (relay, fn);
    return fn;
  }

  // ------------------------------------------------------ client side --

  /// Client: open the transport to the TURN server - udp, tcp, tls, ws or
  /// wss. Throws if it can't be opened.
  Future<void> connect() async {
    if (isServer) return;
    final host = options.server ?? '127.0.0.1';
    switch (_transportType) {
      case 'udp':
        await _connectUdp(host);
      case 'tcp':
        _attachStream(await Socket.connect(host, options.port));
      case 'tls':
        _attachStream(await SecureSocket.connect(host, options.port,
            context: _clientContext(),
            onBadCertificate: options.rejectUnauthorized ? null : (_) => true,
            supportedProtocols: options.alpnProtocols));
      case 'ws' || 'wss':
        await _connectWs(host);
      default:
        throw UnsupportedError('transport $_transportType');
    }
    if (_destroyed) return;
    _ev.emit('connect');
  }

  SecurityContext? _clientContext() {
    final ca = loadPem(options.ca);
    if (ca == null) return null;
    return SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(ca);
  }

  Future<void> _connectUdp(String host) async {
    final v6 = host.contains(':');
    _serverAddr = InternetAddress.tryParse(host) ??
        (await InternetAddress.lookup(host,
                type: v6 ? InternetAddressType.IPv6 : InternetAddressType.IPv4))
            .first;
    final udp = await RawDatagramSocket.bind(
        _serverAddr!.type == InternetAddressType.IPv6
            ? InternetAddress.anyIPv6
            : InternetAddress.anyIPv4,
        0);
    applySocketBufferSize(udp, _socketBufferSize);
    if (_destroyed) {
      udp.close();
      return;
    }
    _udp = udp;
    udp.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while (!_destroyed && (d = udp.receive()) != null) {
        session.message(d!.data);
      }
    }, onError: (Object err) => _ev.emit('error', [err]), onDone: close);
  }

  // TCP / TLS: STUN is self-delimiting on a stream (RFC 8489 §6.2.2) - no
  // length prefix - and ChannelData is padded to 4 (RFC 8656 §12.5).
  void _attachStream(Socket s) {
    if (_destroyed) {
      s.destroy();
      return;
    }
    // Every request and ChannelData frame is a small write: with Nagle on,
    // each would wait for the previous one's ACK.
    try {
      s.setOption(SocketOption.tcpNoDelay, true);
    } catch (_) {}
    _stream = s;
    _writer = StreamWriter(s, onError: (e) => _ev.emit('error', [e]));
    final framer = StreamFramer(resync: true);
    s.listen((chunk) {
      if (!_destroyed) framer.add(chunk, session.message);
    }, onError: (Object e) {
      if (!_destroyed) _ev.emit('error', [e]);
    }, onDone: close);
  }

  Future<void> _connectWs(String host) async {
    final scheme = _transportType;
    final hostPart = host.contains(':') ? '[$host]' : host;
    final url = options.wsUrl ??
        '$scheme://$hostPart:${options.port}${options.wsPath ?? '/'}';
    final http = HttpClient(context: _clientContext());
    if (!options.rejectUnauthorized) {
      http.badCertificateCallback = (_, __, ___) => true;
    }
    final ws = await WebSocket.connect(url, customClient: http);
    if (_destroyed) {
      ws.close();
      return;
    }
    _ws = ws;
    // The WebSocket delimits messages: each one is one frame.
    ws.listen((m) {
      if (_destroyed || m is! List<int>) return;
      session.message(m is Uint8List ? m : Uint8List.fromList(m));
    }, onError: (Object e) {
      if (!_destroyed) _ev.emit('error', [e]);
    }, onDone: close);
  }

  /// The client's local transport address (after [connect]; null over a
  /// WebSocket).
  StunAddress? get localAddress {
    final u = _udp;
    if (u != null) return StunAddress(ipText(u.address), u.port);
    final s = _stream;
    if (s != null) return StunAddress(ipText(s.address), s.port);
    return null;
  }

  String get transportType => _transportType;

  void _sendToServer(Uint8List buf) {
    if (_destroyed) return;
    final u = _udp, w = _writer, ws = _ws;
    if (u != null) {
      try {
        u.send(buf, _serverAddr!, options.port);
      } catch (e) {
        _ev.emit('error', [e]);
      }
    } else if (w != null) {
      w.add(padChannelDataForStream(buf));
    } else if (ws != null && ws.readyState == WebSocket.open) {
      ws.add(buf);
    }
  }
  // ------------------------------------------------------------- close --

  void close() {
    if (_destroyed) return;
    _destroyed = true;
    session.close();
    _releaseRelay();
    // Reservations are the Server's to sweep when shared (a token issued
    // here is claimed from another 5-tuple); each has its own 30 s TTL.
    if (_ownsReservations) {
      for (final r in _reservations.values) {
        r.timer?.cancel();
        r.socket.close();
      }
      _reservations.clear();
    }
    _udp?.close();
    _udp = null;
    // What is queued is written, then FIN.
    final s = _stream;
    _writer?.close().whenComplete(() => s?.destroy());
    _writer = null;
    _stream = null;
    _ws?.close(1000);
    _ws = null;
    _ev.emit('close');
  }

  // --------------------------------------------------------------- API --

  /// Server: bytes from the client.
  void feed(Uint8List data) {
    if (_destroyed) return;
    session.message(data);
  }

  Session getSession() => session;
  StunAddress? getRelayAddress() => _relayAddress;

  void addUser(String u, String p) => session.addUser(u, p);
  void removeUser(String u) => session.removeUser(u);
  void setContext(Map<String, Object?> o) => session.setContext(o);
  bool hasPermission(String ip) => session.hasPermission(ip);
  StunAddress? getPeerByChannel(int n) => session.getPeerByChannel(n);
  int? getChannelByPeer(String ip, int port) =>
      session.getChannelByPeer(ip, port);
  Allocation? getAllocation() => session.getAllocation();

  void binding(
          [List<StunAttribute> attrs = const [],
          void Function(Object?, Uint8List?)? cb]) =>
      session.binding(attrs, cb);
  void allocate(
          {int transport = StunTransport.udp,
          int? lifetime,
          bool dontFragment = false,
          Object? evenPort,
          Uint8List? reservationToken,
          int? requestedAddressFamily,
          void Function(Object?, Uint8List?)? cb}) =>
      session.allocate(
          transport: transport,
          lifetime: lifetime,
          dontFragment: dontFragment,
          evenPort: evenPort,
          reservationToken: reservationToken,
          requestedAddressFamily: requestedAddressFamily,
          cb: cb);
  void refresh([int? lifetime, void Function(Object?, Uint8List?)? cb]) =>
      session.refresh(lifetime, cb);
  void createPermission(Object peers,
          [void Function(Object?, Uint8List?)? cb]) =>
      session.createPermission(peers, cb);
  void channelBind(int channel, Object peer,
          [void Function(Object?, Uint8List?)? cb]) =>
      session.channelBind(channel, peer, cb);

  /// A Send indication to [peer].
  void send(Object peer, List<int> data) => session.send(peer, data);

  /// ChannelData on a bound [channel].
  void sendChannel(int channel, List<int> data) =>
      session.sendChannelData(channel, data);
}
