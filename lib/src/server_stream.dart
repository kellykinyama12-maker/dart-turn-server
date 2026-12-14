// TURN over byte streams and WebSockets (the stream half of server.js):
// TCP and TLS listeners, WebSocket (ws / wss) listeners, and the entry
// points for connections accepted elsewhere - handleTcpConnection,
// handleSecureConnection, handleStream and handleWebSocket.

part of 'server.dart';

/// Bytes queued on a stream client's connection past which relayed media
/// is dropped rather than queued (about 0.25 s of 8 Mbit/s). STUN responses
/// are always written.
const streamRelayHighWater = 256 * 1024;

const _defaultAlpn = ['stun.turn', 'stun.nat-discovery'];

/// The frames held per WebSocket while 'accept' decides.
const _wsPendingMax = 32;

// RFC 6062 data connections: bytes queued one way before reading the other
// way pauses, and how long a gentle close may take.
const _pipeHighWater = 256 * 1024;
const _pipeCloseDeadline = Duration(seconds: 5);

StunAddress _remoteOf(Socket s) {
  try {
    return StunAddress(unmapIPv4(ipText(s.remoteAddress)), s.remotePort);
  } catch (_) {
    // Already reset: the address is gone.
    return StunAddress('', 0);
  }
}

StunAddress? _localOf(Socket s) {
  try {
    return StunAddress(unmapIPv4(ipText(s.address)), s.port);
  } catch (_) {
    return null;
  }
}

// dart:io quirk: a failed key or certificate load leaves a BoringSSL error
// that makes the next, valid, load fail once - so one bad config would break
// the next listener. Built twice if the first attempt fails.
SecurityContext? _contextFromPem(Object? cert, Object? key,
    {List<String>? alpn}) {
  final c = loadPem(cert), k = loadPem(key);
  if (c == null || k == null) return null;
  SecurityContext build() {
    final ctx = SecurityContext(withTrustedRoots: false)
      ..useCertificateChainBytes(c)
      ..usePrivateKeyBytes(k);
    // The server's ALPN lives on the context: secureServer's
    // supportedProtocols is ignored server-side. No overlap with what the
    // client offers is no ALPN, not a failed handshake.
    if (alpn != null) ctx.setAlpnProtocols(alpn, true);
    return ctx;
  }

  try {
    return build();
  } on TlsException {
    return build();
  }
}

/// The ServerSocket an [HttpServer] reads its connections from, fed with
/// sockets the server already admitted (and for wss, decrypted).
class _SocketFeed extends Stream<Socket> implements ServerSocket {
  final RawServerSocket _inner;
  final _c = StreamController<Socket>();
  _SocketFeed(this._inner);

  void add(Socket s) => _c.isClosed ? s.destroy() : _c.add(s);

  @override
  StreamSubscription<Socket> listen(void Function(Socket)? onData,
          {Function? onError, void Function()? onDone, bool? cancelOnError}) =>
      _c.stream.listen(onData,
          onError: onError, onDone: onDone, cancelOnError: cancelOnError);

  @override
  int get port => _inner.port;
  @override
  InternetAddress get address => _inner.address;
  @override
  Future<ServerSocket> close() async {
    await _c.close();
    return this;
  }
}

StunAddress _rawRemote(RawSocket s) {
  try {
    return StunAddress(unmapIPv4(ipText(s.remoteAddress)), s.remotePort);
  } catch (_) {
    return StunAddress('', 0);
  }
}

StunAddress _rawLocal(RawSocket s) {
  try {
    return StunAddress(unmapIPv4(ipText(s.address)), s.port);
  } catch (_) {
    return StunAddress('0.0.0.0', 0);
  }
}

typedef _Tls = (
  SecurityContext?,
  SecurityContext? Function(TlsConnectionInfo)?
);

extension StreamTransports on TurnServer {
  bool _full([int extra = 0]) =>
      context.maxConnections > 0 &&
      context.stats.activeConnections + extra >= context.maxConnections;

  /// TURN over TCP on a socket accepted elsewhere, treated exactly as one
  /// this server's TCP listener accepted. Don't listen to [socket] yourself:
  /// a caller that reads first (to share a port, telling HTTPS from STUN by
  /// the first byte) hands the rest over with [handleStream] and [withHead].
  void handleTcpConnection(Socket socket) => _handleSocket(socket, 'tcp');

  /// TURN over TLS on a [SecureSocket] whose handshake was done elsewhere (a
  /// server sharing its HTTPS port, by ALPN stun.turn).
  void handleSecureConnection(Socket socket) => _handleSocket(socket, 'tls');

  void _handleSocket(Socket socket, String transport) {
    try {
      socket.setOption(SocketOption.tcpNoDelay, true);
    } catch (_) {}
    handleStream(
        StreamConnection(socket, socket, _remoteOf(socket), socket.destroy,
            local: _localOf(socket)),
        transport: transport);
  }

  /// Any byte stream carrying STUN/TURN as over TCP (RFC 8489 §6.2.2).
  void handleStream(StreamConnection conn, {String transport = 'tcp'}) {
    if (context.destroyed || context.draining || _full()) {
      conn.destroy();
      return;
    }
    final src = StunAddress(unmapIPv4(conn.remote.ip), conn.remote.port);
    // Every response carries XOR-MAPPED-ADDRESS: a client with no source
    // address (a socket already reset) can't be served.
    if (isIP(src.ip) == 0 || src.port <= 0) {
      _clientError(StateError('stream connection without a source address'),
          transport, src);
      conn.destroy();
      return;
    }

    TurnSocket? client;
    String? key;
    Timer? idle;
    var last = _now();
    var closed = false;
    late final StreamSubscription<List<int>> sub;
    final framer = StreamFramer();
    // RFC 6062 §5.4: after a ConnectionBind, a raw pipe to this peer socket.
    Socket? dataPeer;
    StreamWriter? peerWriter;
    StreamSubscription<Uint8List>? peerSub;
    void Function()? release;

    void teardown() {
      if (closed) return;
      closed = true;
      _streams.remove(teardown);
      idle?.cancel();
      sub.cancel();
      conn.destroy();
      peerSub?.cancel();
      dataPeer?.destroy();
      release?.call();
      final c = client;
      if (c != null) {
        c.close();
        if (identical(context.clients[key], c)) context.clients.remove(key);
      }
    }

    _streams.add(teardown);
    // Client → peer, with backpressure: a slow peer stops our reading.
    void toPeer(List<int> chunk) {
      final pw = peerWriter!;
      pw.add(chunk is Uint8List ? chunk : Uint8List.fromList(chunk));
      if (pw.pending > _pipeHighWater && !sub.isPaused) {
        sub.pause();
        pw.drained.then((_) {
          if (!closed) sub.resume();
        });
      }
    }

    sub = conn.input.listen(
        (chunk) {
          last = _now();
          final c = client;
          if (c == null || closed) return;
          if (peerWriter != null) {
            toPeer(chunk);
            return;
          }
          // Not STUN and not ChannelData: the stream is out of step - closed.
          if (!framer.add(chunk, c.feed)) {
            _clientError(StateError('bad STUN framing'), transport, src);
            teardown();
            return;
          }
          // That was the ConnectionBind: what follows it is the peer's.
          if (peerWriter != null) {
            final rest = framer.takePending();
            if (rest.isNotEmpty) toPeer(rest);
          }
        },
        onError: (Object e) => _clientError(e, transport, src),
        onDone: () {
          // §5.5: either side closing closes the other - gently, so what is
          // queued is written first, with a deadline.
          final pw = peerWriter;
          if (pw == null) {
            teardown();
            return;
          }
          pw
              .close()
              .timeout(_pipeCloseDeadline, onTimeout: () {})
              .whenComplete(teardown);
        });
    // Nothing is read until 'accept' decides: the kernel holds the bytes,
    // not our heap.
    sub.pause();

    _admitClient(src, transport, (cfg) {
      if (cfg == null || context.destroyed || context.draining) {
        teardown();
        return;
      }
      if (closed) return;
      final writer = StreamWriter(conn.output, onError: (e) {
        _clientError(e, transport, src);
        teardown();
      });
      final c = _createClientSocket(src, (buf) {
        if (closed) return;
        // Relayed media arrives from peers at their rate; a stream client
        // that can't keep up had it queued without limit, every packet
        // behind seconds of older ones. Past the mark it is dropped, as UDP
        // would.
        if (writer.pending > streamRelayHighWater && isRelayedData(buf)) {
          context.stats.relayDropped++;
          return;
        }
        // A byte stream: ChannelData padded to 4 (RFC 8656 §12.5).
        writer.add(padChannelDataForStream(buf));
      }, conn.local, transport, cfg);
      client = c;
      c.on('dataConnection', (Socket p, StunAddress peer, void Function() rel) {
        if (closed) {
          p.destroy();
          rel();
          return;
        }
        dataPeer = p;
        release = rel;
        // The idle reaper leaves a data connection alone.
        idle?.cancel();
        idle = null;
        framer.stop();
        peerWriter = StreamWriter(p, onError: (_) => teardown());
        // Peer → client, with what the peer sent before the bind (held in
        // the kernel until now).
        late final StreamSubscription<Uint8List> ps;
        ps = peerSub = p.listen(
            (chunk) {
              writer.add(chunk);
              if (writer.pending > _pipeHighWater && !ps.isPaused) {
                ps.pause();
                writer.drained.then((_) {
                  if (!closed) ps.resume();
                });
              }
            },
            onError: (_) => teardown(),
            onDone: () {
              writer
                  .close()
                  .timeout(_pipeCloseDeadline, onTimeout: () {})
                  .whenComplete(teardown);
            });
      });
      // With the local port: one source may reach two of our listeners of
      // the same transport, and the second would shadow the first.
      key = '$transport:${src.ip}:${src.port}:${conn.local?.port ?? 0}';
      context.clients[key!] = c;

      // Closed after unallocatedTimeout of quiet with no allocation - a
      // connection that never sent a byte held its slot forever.
      final limit = context.unallocatedTimeout != 0
          ? context.unallocatedTimeout
          : context.idleTimeout;
      if (limit > 0) {
        void check() {
          if (closed || dataPeer != null) return;
          final quiet = _now() - last;
          final allocated = c.getAllocation() != null;
          if (allocated || quiet < limit) {
            idle = Timer(
                Duration(milliseconds: allocated ? limit : limit - quiet),
                check);
            return;
          }
          teardown();
        }

        idle = Timer(Duration(milliseconds: limit), check);
      }
      sub.resume();
    });
  }

  /// Accept a WebSocket from a WebSocket server of the caller's: each binary
  /// message is one STUN/ChannelData frame.
  void handleWebSocket(WebSocket ws, StunAddress source) {
    if (context.destroyed || context.draining || _full()) {
      ws.close(1013);
      return;
    }
    final src = StunAddress(unmapIPv4(source.ip), source.port);
    // No retransmission over a reliable transport would re-deliver a frame
    // dropped while 'accept' decides - the client would stall until Ti. So
    // frames are held (capped: the source can't be spoofed after the TCP
    // handshake, and the cap bounds the heap).
    var held = <Uint8List>[];
    TurnSocket? client;
    String? key;
    var closed = false;

    void teardown() {
      if (closed) return;
      closed = true;
      _streams.remove(teardown);
      held = [];
      ws.close(1001);
      final c = client;
      if (c != null) {
        c.close();
        if (identical(context.clients[key], c)) context.clients.remove(key);
      }
    }

    _streams.add(teardown);
    ws.listen((m) {
      if (closed || m is! List<int>) return; // text frames carry no STUN
      final d = m is Uint8List ? m : Uint8List.fromList(m);
      final c = client;
      if (c == null) {
        if (held.length < _wsPendingMax) held.add(d);
        return;
      }
      c.feed(d);
    }, onError: (Object e) => _clientError(e, 'ws', src), onDone: teardown);

    _admitClient(src, 'ws', (cfg) {
      if (cfg == null || context.destroyed || context.draining) {
        teardown();
        return;
      }
      if (closed) return;
      final c = _createClientSocket(src, (buf) {
        if (!closed && ws.readyState == WebSocket.open) ws.add(buf);
      }, null, 'ws', cfg);
      client = c;
      key = 'ws:${src.ip}:${src.port}:${_wsSeq++}';
      context.clients[key!] = c;
      final h = held;
      held = [];
      for (final d in h) {
        c.feed(d);
      }
    });
  }

  // ------------------------------------------------------ listeners --

  Future<T?> _bind<T>(String transport, String address, int port,
      Future<T> Function() bind, Future<void> Function(T) close) async {
    try {
      final srv = await bind();
      if (context.destroyed) {
        await close(srv);
        return null;
      }
      return srv;
    } catch (e) {
      _ev.emit('error', [ListenError(transport, address, port, e)]);
      return null;
    }
  }

  void _listening(
      String transport, InternetAddress a, int port, void Function() close) {
    final ip = ipText(a);
    _listeners.add(_Listener(transport, ip, port, close));
    _ev.emit('listening', [ListeningInfo(transport, ip, port)]);
  }

  Future<void> _startTcp(ListenConfig config) async {
    final address = config.address ?? '0.0.0.0';
    final port = config.port ?? 3478;
    final srv = await _bind('tcp', address, port,
        () => ServerSocket.bind(address, port), (s) => s.close());
    if (srv == null) return;
    srv.listen(handleTcpConnection,
        onError: (Object e) =>
            _ev.emit('error', [ListenError('tcp', address, port, e)]));
    _listening('tcp', srv.address, srv.port, srv.close);
  }

  /// The TLS material for [config]: a fixed context and/or a per-connection
  /// chooser. Throws on a broken certificate or key; null when there's none.
  /// A context of the caller's carries its own ALPN.
  _Tls? _tlsFor(ListenConfig config, {List<String>? alpn}) {
    final contextFor = config.contextFor ?? _tls?.contextFor;
    final fixed = config.securityContext ??
        _contextFromPem(config.cert ?? _tls?.cert, config.key ?? _tls?.key,
            alpn: alpn) ??
        _tls?.securityContext;
    if (fixed == null && contextFor == null) return null;
    return (fixed, contextFor);
  }

  _Tls? _tlsOrError(ListenConfig config, String transport, String address,
      int port, List<String>? alpn) {
    try {
      final tls = _tlsFor(config, alpn: alpn);
      if (tls != null) return tls;
      _ev.emit('error', [
        ListenError(
            transport,
            address,
            port,
            ArgumentError('$transport transport requires cert and key (in '
                'the listen config or ServerOptions.tls), or a contextFor'))
      ]);
    } catch (e) {
      _ev.emit('error', [ListenError(transport, address, port, e)]);
    }
    return null;
  }

  Future<void> _startTls(ListenConfig config) async {
    final address = config.address ?? '0.0.0.0';
    final port = config.port ?? 5349;
    final tls = _tlsOrError(
        config, 'tls', address, port, config.alpnProtocols ?? _defaultAlpn);
    if (tls == null) return;
    final srv = await _bind('tls', address, port,
        () => RawServerSocket.bind(address, port), (s) => s.close());
    if (srv == null) return;
    srv.listen(
        (raw) => _handshake(raw, 'tls', tls, (s, remote, local) {
              handleStream(
                  StreamConnection(s, s, remote, s.destroy, local: local),
                  transport: 'tls');
            }),
        onError: (Object e) =>
            _ev.emit('error', [ListenError('tls', address, port, e)]));
    _listening('tls', srv.address, srv.port, srv.close);
  }

  // A connection in its handshake counts against maxConnections and has
  // handshakeTimeout to finish: one that opened TCP and never sent a
  // ClientHello held a socket forever. For wss ([upgrade]) the deadline
  // covers the HTTP Upgrade too: [onSecure] gets a settle to call once
  // the connection is through.
  void _handshake(RawSocket raw, String transport, _Tls? tls,
      void Function(Socket s, StunAddress remote, StunAddress local) onSecure,
      {void Function(Socket s, void Function() settle)? upgrade}) {
    if (context.destroyed ||
        context.draining ||
        _full(context.pendingHandshakes)) {
      raw.close();
      return;
    }
    final remote = _rawRemote(raw);
    final local = _rawLocal(raw);
    final info = TlsConnectionInfo(transport, local, remote);
    context.pendingHandshakes++;
    var settled = false;
    late final Timer timer;
    void kill() => raw.close();

    void settle() {
      if (settled) return;
      settled = true;
      timer.cancel();
      context.pendingHandshakes--;
      _streams.remove(kill);
    }

    void fail(Object e) {
      if (settled) return;
      settle();
      if (tls != null && _ev.listenerCount('tlsClientError') > 0) {
        _ev.emit('tlsClientError', [e, info]);
      }
      _clientError(e, transport, remote);
      raw.close();
    }

    _streams.add(kill);
    timer = Timer(
        Duration(milliseconds: context.handshakeTimeout),
        () => fail(TimeoutException(
            tls != null ? 'TLS handshake timeout' : 'handshake timeout')));

    void secured(RawSocket r) {
      if (settled && upgrade == null) {
        r.close();
        return;
      }
      final s = socketFromRaw(r);
      try {
        s.setOption(SocketOption.tcpNoDelay, true);
      } catch (_) {}
      if (upgrade != null) {
        if (settled) {
          s.destroy();
          return;
        }
        upgrade(s, settle);
        return;
      }
      settle();
      onSecure(s, remote, local);
    }

    if (tls == null) {
      secured(raw);
      return;
    }
    SecurityContext? ctx;
    try {
      ctx = tls.$2?.call(info) ?? tls.$1;
    } catch (e) {
      fail(e);
      return;
    }
    if (ctx == null) {
      fail(StateError('no certificate for this connection'));
      return;
    }
    RawSecureSocket.secureServer(raw, ctx).then((r) {
      if (settled) {
        r.close();
        return;
      }
      secured(r);
    }, onError: fail);
  }

  // ws / wss on a listener of our own: dart:io's HttpServer does the
  // Upgrade. Connections are admitted (and for wss decrypted) here first, so
  // they count against maxConnections and have handshakeTimeout - TLS and
  // the Upgrade together - to become a WebSocket.
  Future<void> _startWs(ListenConfig config, String transport) async {
    final address = config.address ?? '0.0.0.0';
    final port = config.port ?? 3478;
    _Tls? tls;
    if (transport == 'wss') {
      // Never a cleartext fallback.
      tls = _tlsOrError(config, transport, address, port, null);
      if (tls == null) return;
    }
    final srv = await _bind(transport, address, port,
        () => RawServerSocket.bind(address, port), (s) => s.close());
    if (srv == null) return;
    final feed = _SocketFeed(srv);
    final http = HttpServer.listenOn(feed);
    // Connections through TLS, waiting for their Upgrade: settled by the
    // request (by remote address), or by the deadline.
    final upgrading = <String, void Function()>{};
    String keyOf(StunAddress a) => '${a.ip}|${a.port}';

    srv.listen(
        (raw) => _handshake(raw, transport, tls, (_, __, ___) {},
                upgrade: (s, settle) {
              final k = keyOf(_rawRemote(raw));
              upgrading[k] = settle;
              s.done.whenComplete(() => upgrading.remove(k));
              feed.add(s);
            }),
        onError: (Object e) =>
            _ev.emit('error', [ListenError(transport, address, port, e)]));

    http.listen((req) async {
      final ci = req.connectionInfo;
      final remote = ci == null
          ? StunAddress('', 0)
          : StunAddress(unmapIPv4(ipText(ci.remoteAddress)), ci.remotePort);
      // Through its handshake: active from here, or nothing at all.
      upgrading.remove(keyOf(remote))?.call();
      final wrongPath = config.path != null && req.uri.path != config.path;
      if (wrongPath || !WebSocketTransformer.isUpgradeRequest(req)) {
        req.response
          ..statusCode =
              wrongPath ? HttpStatus.notFound : HttpStatus.upgradeRequired
          ..persistentConnection = false;
        await req.response.close();
        return;
      }
      final WebSocket ws;
      try {
        ws = await WebSocketTransformer.upgrade(req);
      } catch (e) {
        _clientError(e, 'ws', remote);
        return;
      }
      handleWebSocket(ws, remote);
    });

    _listening(transport, srv.address, srv.port, () {
      http.close(force: true);
      srv.close();
    });
  }
}
