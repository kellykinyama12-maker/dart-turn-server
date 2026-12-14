// The agent's transports, behind small interfaces so that a shared socket, a
// TCP carrier, a TURN client or a test double can stand in for them: the UDP
// socket (dgram in the JavaScript), the TURN client (socket.js), DNS, and the
// mDNS / port-mapping sources.

part of 'agent.dart';

/// The address a socket is bound to (Node's `socket.address()`).
class IceSocketAddress {
  final String address;
  final int port;

  /// 'IPv4' or 'IPv6'.
  final String family;
  const IceSocketAddress(this.address, this.port, this.family);

  @override
  String toString() => '$family:$address:$port';
}

/// Where a packet came from (Node's dgram `rinfo`, plus the transport).
class IceRemoteInfo {
  final String address;
  final int port;

  /// 'IPv4' or 'IPv6'.
  final String family;

  /// 'udp', or 'tcp' for a packet from an RFC 6544 TCP carrier.
  final String protocol;
  final int size;
  IceRemoteInfo(this.address, this.port,
      {String? family, this.protocol = 'udp', this.size = 0})
      : family = family ?? addressFamilyOf(address);

  @override
  String toString() => '$protocol:$address:$port';
}

/// What the agent sends through: a bound UDP socket, a socket shared with
/// the caller (options.socket / socket6), or a TCP carrier (tcpSocket) -
/// anything with an address and a send.
abstract class IceSocket {
  /// The bound address; throws when the socket is not (or no longer) bound.
  IceSocketAddress address();

  /// Send [data] to ([ip], [port]); [onError] gets a send that failed.
  void send(Uint8List data, int port, String ip,
      [void Function(Object error)? onError]);

  void close();
}

/// Delivers a datagram that arrived on a socket the agent bound.
typedef IcePacketHandler = void Function(Uint8List data, IceRemoteInfo rinfo);

/// Binds a UDP socket on ([ip], port 0) for a host candidate, delivering
/// what arrives to [onMessage] and socket errors to [onError]. Throws when
/// the bind fails.
typedef IceSocketBinder = Future<IceSocket> Function(
    String ip,
    String family,
    IcePacketHandler onMessage,
    void Function(Object error) onError,
    int socketBufferSize);

/// A [RawDatagramSocket] as an [IceSocket]. Every send goes through a
/// [DatagramSender] (Windows refuses back-to-back sends). With [onMessage]
/// it reads the socket; without, the owner reads it and feeds the agent
/// through IceAgent.handlePacket (a shared socket).
class UdpIceSocket implements IceSocket {
  final RawDatagramSocket raw;
  final DatagramSender _out;
  StreamSubscription<RawSocketEvent>? _sub;
  bool _closed = false;

  UdpIceSocket(this.raw,
      {IcePacketHandler? onMessage, void Function(Object error)? onError})
      : _out = DatagramSender(raw) {
    if (onMessage != null) {
      _sub = raw.listen((e) {
        if (e != RawSocketEvent.read) return;
        Datagram? d;
        while ((d = raw.receive()) != null) {
          onMessage(
              d!.data,
              IceRemoteInfo(unmapIPv4(ipText(d.address)), d.port,
                  size: d.data.length));
        }
      }, onError: (Object e) => onError?.call(e));
    }
  }

  @override
  IceSocketAddress address() {
    if (_closed) throw StateError('socket closed');
    final a = raw.address;
    return IceSocketAddress(ipText(a), raw.port,
        a.type == InternetAddressType.IPv6 ? 'IPv6' : 'IPv4');
  }

  @override
  void send(Uint8List data, int port, String ip,
      [void Function(Object error)? onError]) {
    if (_closed) return;
    var target = InternetAddress.tryParse(ip);
    if (target == null) {
      onError?.call(ArgumentError('not an IP address: $ip'));
      return;
    }
    // An IPv6 socket reaches an IPv4 peer through its mapped form.
    if (raw.address.type == InternetAddressType.IPv6 &&
        target.type == InternetAddressType.IPv4) {
      target = InternetAddress('::ffff:$ip');
    }
    _out.send(data, target, port, onError);
  }

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    _out.close();
    _sub?.cancel();
    raw.close();
  }
}

/// The default [IceSocketBinder]: a [RawDatagramSocket] with the agent's
/// buffer size (udp_buffers).
Future<IceSocket> bindUdpIceSocket(
    String ip,
    String family,
    IcePacketHandler onMessage,
    void Function(Object error) onError,
    int socketBufferSize) async {
  final raw = await RawDatagramSocket.bind(ip, 0, reuseAddress: true);
  applySocketBufferSize(raw, socketBufferSize);
  return UdpIceSocket(raw, onMessage: onMessage, onError: onError);
}

/// DNS: the address of [host], of [family] (0 any, 4, 6); null when it does
/// not resolve.
typedef IceHostResolver = Future<String?> Function(String host, int family);

Future<String?> systemResolveHost(String host, int family) async {
  try {
    final type = family == 4
        ? InternetAddressType.IPv4
        : family == 6
            ? InternetAddressType.IPv6
            : InternetAddressType.any;
    final list = await InternetAddress.lookup(host, type: type);
    return list.isEmpty ? null : ipText(list.first);
  } catch (_) {
    return null;
  }
}

/* ============================ TURN client ============================ */

/// A TURN server from the configuration, as the agent gathers from it.
class IceTurnServerConfig {
  /// The URI as configured.
  final String uri;
  final StunUri parsed;
  final String username;
  final String credential;
  final IceServer server;
  const IceTurnServerConfig(
      this.uri, this.parsed, this.username, this.credential, this.server);
}

/// The TURN client a relay candidate rides on (socket.js in the JavaScript).
abstract class IceTurnClient {
  /// Open the transport to the server; throws if it cannot be opened.
  Future<void> connect();

  /// Allocate; completes with the relayed address or throws.
  Future<StunAddress> allocate({int lifetime = 600});

  /// Data relayed from a peer (Data indication or ChannelData).
  set onData(void Function(String ip, int port, Uint8List data)? cb);

  /// CreatePermission for [ip]; [cb] once it is sent (socket.js semantics).
  void createPermission(String ip, int port, void Function(Object? err) cb);

  int? getChannelByPeer(String ip, int port);

  /// A Send indication to the peer.
  void send(String ip, int port, Uint8List data);
  void sendChannel(int channel, Uint8List data);
  void close();
}

typedef IceTurnClientFactory = IceTurnClient Function(
    IceTurnServerConfig server);

/// [IceTurnClient] over this package's [TurnSocket].
class TurnSocketIceClient implements IceTurnClient {
  final TurnSocket socket;
  void Function(String ip, int port, Uint8List data)? _onData;
  Completer<StunAddress>? _alloc;

  TurnSocketIceClient(this.socket) {
    // Wired once, here: 'data' listeners must not stack when
    // allocate:success fires more than once (seen with coturn) - that
    // delivered every packet twice.
    socket.on('data', (StunAddress peer, Uint8List data, int? _) {
      _onData?.call(peer.ip, peer.port, data);
    });
    socket.on('allocate:success', (StunMessage m) {
      final c = _alloc;
      if (c == null || c.isCompleted) return;
      final r = m.getAttribute(StunAttr.xorRelayedAddress);
      if (r is StunAddress) {
        c.complete(r);
      } else {
        c.completeError(StateError('No XOR-RELAYED-ADDRESS'));
      }
    });
    socket.on('allocate:error', (StunMessage _, Object? err) {
      final c = _alloc;
      if (c != null && !c.isCompleted) {
        c.completeError(err ?? StateError('TURN allocate failed'));
      }
    });
    // Kept for the socket's life: an 'error' with no listener throws.
    socket.on('error', (Object err) {
      final c = _alloc;
      if (c != null && !c.isCompleted) c.completeError(err);
    });
  }

  /// The default factory: the JavaScript's mapping of the URI's transport
  /// to the client's (turns: -> tls, ?transport=udp on turns: -> dtls).
  factory TurnSocketIceClient.forServer(IceTurnServerConfig s) {
    final p = s.parsed;
    final String transportType;
    if (p.transport == 'ws' || p.transport == 'wss') {
      transportType = p.transport;
    } else if (p.transport == 'dtls') {
      transportType = 'dtls';
    } else if (p.secure) {
      transportType = 'tls';
    } else {
      transportType = p.transport.isEmpty ? 'udp' : p.transport;
    }
    final srv = s.server;
    final hasCreds = s.username.isNotEmpty && s.credential.isNotEmpty;
    return TurnSocketIceClient(TurnSocket(TurnSocketOptions(
      server: p.host,
      port: p.port != 0 ? p.port : (p.secure ? 5349 : 3478),
      transportType: transportType,
      username: s.username.isEmpty ? null : s.username,
      password: s.credential.isEmpty ? null : s.credential,
      authMech: hasCreds ? 'long-term' : 'none',
      rto: 500,
      ca: srv.ca,
      rejectUnauthorized: srv.rejectUnauthorized ?? true,
      alpnProtocols: srv.alpnProtocols,
      serverFingerprint: srv.serverFingerprint,
      wsPath: srv.wsPath,
      wsUrl: srv.wsUrl,
    )));
  }

  @override
  Future<void> connect() => socket.connect();

  @override
  Future<StunAddress> allocate({int lifetime = 600}) {
    final c = _alloc = Completer<StunAddress>();
    socket.allocate(lifetime: lifetime);
    return c.future;
  }

  @override
  set onData(void Function(String ip, int port, Uint8List data)? cb) =>
      _onData = cb;

  @override
  void createPermission(String ip, int port, void Function(Object? err) cb) =>
      socket.createPermission([StunAddress(ip, port)], (err, _) => cb(err));

  @override
  int? getChannelByPeer(String ip, int port) =>
      socket.getChannelByPeer(ip, port);

  @override
  void send(String ip, int port, Uint8List data) =>
      socket.send(StunAddress(ip, port), data);

  @override
  void sendChannel(int channel, Uint8List data) =>
      socket.sendChannel(channel, data);

  @override
  void close() => socket.close();
}

/* ============================== mDNS ============================== */

/// The process-wide mDNS responder the agent acquires (ice_mdns.js's
/// handle): resolves ".local" names and conceals our host addresses.
abstract class IceMdnsHandle {
  /// [cb] gets the single address of [name], or an error.
  void resolve(String name, void Function(Object? err, String? ip) cb);

  /// [cb] gets the UUID ".local" name registered for [ip].
  void register(String ip, void Function(Object? err, String? name) cb);

  /// Goodbye for the name registered for [ip].
  void unregister(String ip);

  /// Drop this agent's hold on the shared responder.
  void release();
}

/// Acquires the shared mDNS handle (refcounted by the provider).
typedef IceMdnsAcquire = void Function(
    void Function(Object? err, IceMdnsHandle? handle) cb);

/// options.mdns (draft-ietf-mmusic-mdns-ice-candidates). Absent: no mDNS -
/// inbound ".local" candidates are dropped.
class IceMdnsOptions {
  /// Resolve inbound ".local" candidates.
  final bool resolve;

  /// Conceal our host candidates behind UUID ".local" names (privacy
  /// clients). Ignored in lite mode.
  final bool register;

  /// Where the handle comes from; replaces mdns.dart's [acquireMdns]
  /// altogether. Otherwise [instance], [factory], [timeout] and [unicast] go
  /// to it.
  final IceMdnsAcquire? acquire;
  final MdnsBackend? instance;
  final MdnsBackendFactory? factory;
  final Duration? timeout;
  final bool unicast;

  const IceMdnsOptions(
      {this.resolve = true,
      this.register = false,
      this.acquire,
      this.instance,
      this.factory,
      this.timeout,
      this.unicast = false});

  /// [acquire], or mdns.dart's shared responder behind an [IceMdnsHandle].
  IceMdnsAcquire get acquirer =>
      acquire ??
      (cb) => acquireMdns(
              instance: instance,
              factory: factory,
              timeout: timeout,
              unicast: unicast)
          .then((h) => cb(null, _MdnsHandleAdapter(h)),
              onError: (Object e) => cb(e, null));
}

class _MdnsHandleAdapter implements IceMdnsHandle {
  final MdnsHandle _h;
  _MdnsHandleAdapter(this._h);

  @override
  void resolve(String name, void Function(Object? err, String? ip) cb) => _h
      .resolve(name)
      .then((ip) => cb(null, ip), onError: (Object e) => cb(e, null));

  @override
  void register(String ip, void Function(Object? err, String? name) cb) => _h
      .register(ip)
      .then((n) => cb(null, n), onError: (Object e) => cb(e, null));

  @override
  void unregister(String ip) => _h.unregister(ip);

  @override
  void release() => _h.release();
}

/* ========================== Port mapping ========================== */

/// The process-wide port mapper the agent acquires (ice_portmap.js; by
/// default portmap.dart's [acquirePortMapper]). Failures are
/// [PortMapException]s: EPORTMAPCGNAT / EPORTMAPRELEASED kill the source for
/// every base and are reported once.
abstract class IcePortMapHandle {
  /// Forward external traffic to the local [port] ('IPv4' / 'IPv6' [family]).
  void mapPort(int port, String family,
      void Function(Object? err, PortMapping? mapping) cb);
  void unmapPort(int port, String family);
  void release();
}

typedef IcePortMapAcquire = void Function(
    void Function(Object? err, IcePortMapHandle? handle) cb);

/// options.portMapping (UPnP-IGD / NAT-PMP / PCP assisted gathering): each
/// host base is mapped on the gateway and the external address advertised
/// as an srflx candidate. Ignored in lite mode and under 'relay'. The
/// fields go to [acquirePortMapper]; [acquire] replaces it altogether.
class IcePortMappingOptions {
  final IcePortMapAcquire? acquire;
  final PortMapper? instance;
  final PortMapper? instance6;
  final PortMapperFactory? factory;
  final String description;
  final int lifetime;
  final Duration timeout;
  final PortMapperOptions? mapperOptions;

  const IcePortMappingOptions({
    this.acquire,
    this.instance,
    this.instance6,
    this.factory,
    this.description = 'webrtc ice',
    this.lifetime = 3600,
    this.timeout = const Duration(seconds: 3),
    this.mapperOptions,
  });

  /// [acquire], or portmap.dart's shared mappers behind an
  /// [IcePortMapHandle].
  IcePortMapAcquire get acquirer =>
      acquire ??
      (cb) => acquirePortMapper(
              instance: instance,
              instance6: instance6,
              factory: factory,
              description: description,
              lifetime: lifetime,
              timeout: timeout,
              mapperOptions: mapperOptions)
          .then((h) => cb(null, _PortMapHandleAdapter(h)),
              onError: (Object e) => cb(e, null));
}

class _PortMapHandleAdapter implements IcePortMapHandle {
  final PortMapHandle h;
  _PortMapHandleAdapter(this.h);

  @override
  void mapPort(int port, String family,
          void Function(Object? err, PortMapping? mapping) cb) =>
      h
          .mapPort(port, family)
          .then((m) => cb(null, m), onError: (Object e) => cb(e, null));

  @override
  void unmapPort(int port, String family) =>
      unawaited(h.unmapPort(port, family).catchError((Object _) {}));

  @override
  void release() => unawaited(h.release().catchError((Object _) {}));
}
