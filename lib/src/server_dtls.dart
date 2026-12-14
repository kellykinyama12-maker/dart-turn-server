// TURN over DTLS (RFC 7350): a dtls listener of its own, and DTLS on the
// external shared socket (RFC 7983: first byte 20-63). DTLS itself is
// dart-webrtc's: one DtlsSession per 5-tuple, fed datagrams and sending
// through us, so both paths are one.

part of 'server.dart';

/// Shared-socket DTLS: with this set, DTLS records arriving through
/// [TurnServer.handlePacket] are served as TURN over DTLS.
class DtlsOptions {
  /// A P-256 certificate and key (PEM text, bytes or a path); else
  /// ServerOptions.tls's.
  final Object? cert;
  final Object? key;
  const DtlsOptions({this.cert, this.key});
}

/// Bytes of a PEM given as text, bytes or a file path, as text.
String? _pemText(Object? v) {
  final b = loadPem(v);
  return b == null ? null : String.fromCharCodes(b);
}

/// One DTLS association: its session, and the TURN client once the
/// handshake is done.
class _DtlsConn {
  final DtlsSession session;
  final String key;
  TurnSocket? client;
  Timer? timer;
  bool handshaking = true;
  bool closed = false;
  Future<void> feeding = Future.value();
  int last = _now();
  _DtlsConn(this.session, this.key);
}

extension DtlsTransport on TurnServer {
  EcdsaCert? _dtlsCert(Object? cert, Object? key) {
    final c = _pemText(cert ?? _tls?.cert), k = _pemText(key ?? _tls?.key);
    if (c == null || k == null) return null;
    return EcdsaCert.fromPem(certPem: c, keyPem: k);
  }

  Future<void> _startDtls(ListenConfig config) async {
    final address = config.address ?? '0.0.0.0';
    final port = config.port ?? 5349;
    EcdsaCert? cert;
    try {
      cert = _dtlsCert(config.cert, config.key);
    } catch (e) {
      _ev.emit('error', [ListenError('dtls', address, port, e)]);
      return;
    }
    if (cert == null) {
      _ev.emit('error', [
        ListenError(
            'dtls',
            address,
            port,
            ArgumentError('dtls transport requires a P-256 cert and key (in '
                'the listen config or ServerOptions.tls)'))
      ]);
      return;
    }
    final udp = await _bind('dtls', address, port,
        () => RawDatagramSocket.bind(address, port), (s) async => s.close());
    if (udp == null) return;
    final local = StunAddress(ipText(udp.address), udp.port);
    final out = DatagramSender(udp);
    _senders.add(out);
    final c = cert;
    udp.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = udp.receive()) != null) {
        _dtlsDatagram(d!.data, d.address, d.port, local, out, c);
      }
    },
        onError: (Object e) =>
            _ev.emit('error', [ListenError('dtls', address, port, e)]));
    _listening('dtls', udp.address, udp.port, udp.close);
  }

  // A datagram for a DTLS association: an existing one, or - after
  // admission - a new one. Nothing but a ClientHello's record starts one.
  void _dtlsDatagram(Uint8List msg, InternetAddress addr, int port,
      StunAddress local, DatagramSender out, EcdsaCert cert) {
    if (context.destroyed) return;
    final ip = unmapIPv4(ipText(addr));
    final key = TurnServer._udpKey(ip, port, local.ip, local.port);
    final existing = _dtlsConns[key];
    if (existing != null) {
      _feedDtls(existing, msg);
      return;
    }
    // A handshake record (22), epoch 0: anything else from an unknown
    // 5-tuple costs nothing.
    if (msg.length < 13 || msg[0] != 22 || msg[3] != 0 || msg[4] != 0) return;
    if (context.draining || _full(context.pendingHandshakes)) return;
    // A decision in flight: dropped, not queued - the first datagram's
    // source is still spoofable; DTLS retransmits its ClientHello.
    if (context.pendingAccepts.contains(key)) return;
    context.pendingAccepts.add(key);
    final src = StunAddress(ip, port);
    _admitClient(src, 'dtls', (cfg) {
      context.pendingAccepts.remove(key);
      if (cfg == null || context.destroyed || context.draining) return;
      if (_dtlsConns.containsKey(key)) return;
      final conn = _newDtlsConn(key, src, addr, local, out, cert, cfg);
      _feedDtls(conn, msg);
    });
  }

  _DtlsConn _newDtlsConn(String key, StunAddress src, InternetAddress addr,
      StunAddress local, DatagramSender out, EcdsaCert cert, ClientConfig cfg) {
    final session = DtlsSession(
        serverCert: cert,
        sendRaw: (b) =>
            out.send(b, addr, src.port, (e) => _clientError(e, 'dtls', src)));
    final conn = _DtlsConn(session, key);
    _dtlsConns[key] = conn;
    _dtlsPortRef(src.port, 1);
    context.pendingHandshakes++;

    void close() {
      if (conn.closed) return;
      conn.closed = true;
      _streams.remove(close);
      conn.timer?.cancel();
      if (conn.handshaking) {
        conn.handshaking = false;
        context.pendingHandshakes--;
      }
      if (identical(_dtlsConns[key], conn)) {
        _dtlsConns.remove(key);
        _dtlsPortRef(src.port, -1);
      }
      final c = conn.client;
      if (c != null) {
        c.close();
        if (identical(context.clients[key], c)) _udpKeyDelete(key);
      }
    }

    _streams.add(close);
    // The handshake has handshakeTimeout; after it, the client is dropped
    // after the UDP idle rules (no allocation: unallocatedTimeout).
    conn.timer = Timer(Duration(milliseconds: context.handshakeTimeout), () {
      if (!conn.handshaking) return;
      _clientError(TimeoutException('DTLS handshake timeout'), 'dtls', src);
      close();
    });
    session.onError = (e, _) {
      _clientError(e, 'dtls', src);
      close();
    };
    session.onConnected = () {
      if (conn.closed || conn.client != null) return;
      conn.handshaking = false;
      context.pendingHandshakes--;
      conn.timer?.cancel();
      final client = _createClientSocket(src, (buf) {
        if (!conn.closed) session.sendApplicationData(buf);
      }, local, 'dtls', cfg);
      conn.client = client;
      _udpKeySet(key, src.port, client);
      client.on('close', close);
      _armDtlsIdle(conn, close);
    };
    session.onApplicationData = (data) {
      conn.last = _now();
      conn.client?.feed(data);
    };
    return conn;
  }

  void _armDtlsIdle(_DtlsConn conn, void Function() close) {
    final first = context.unallocatedTimeout != 0
        ? context.unallocatedTimeout
        : context.idleTimeout;
    if (first == 0) return;
    void check() {
      if (conn.closed) return;
      final allocated = conn.client?.getAllocation() != null;
      final limit =
          allocated && context.idleTimeout != 0 ? context.idleTimeout : first;
      final quiet = _now() - conn.last;
      if (allocated || quiet < limit) {
        conn.timer = Timer(
            Duration(milliseconds: allocated ? limit : limit - quiet), check);
        return;
      }
      close();
    }

    conn.timer = Timer(Duration(milliseconds: first), check);
  }

  // One datagram at a time: the session's processing is asynchronous.
  void _feedDtls(_DtlsConn conn, Uint8List msg) {
    conn.last = _now();
    final copy = Uint8List.fromList(msg);
    conn.feeding = conn.feeding.then((_) {
      if (conn.closed) return null;
      return conn.session.handleDatagram(copy);
    });
  }

  void _dtlsPortRef(int port, int delta) {
    final n = (_dtlsPortRefs[port] ?? 0) + delta;
    if (n > 0) {
      _dtlsPortRefs[port] = n;
    } else {
      _dtlsPortRefs.remove(port);
    }
  }
}
