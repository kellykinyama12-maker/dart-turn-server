// NAT-PMP (RFC 6886) and PCP (RFC 6887) MAP client over UDP to the gateway's
// port 5351: the native backend behind ice/portmap.dart, standing in for npm
// port-mapper's Mapper.
//
// start() probes with a PCP ANNOUNCE; a NAT-PMP gateway answers that with a
// version-0 "unsupported version" and we fall back to NAT-PMP, whose external
// address request also tells us the external address (RFC 6887 Appendix A).
// Mappings are renewed at half their granted lifetime and deleted (lifetime
// 0) on unmap and close.
//
// Deviations from port-mapper: no UPnP IGD (SSDP + SOAP); the description is
// not sent (neither protocol carries one); no epoch tracking or multicast
// restart announcements (224.0.0.1:5350); no RAND jitter in the PCP
// retransmission schedule; a failed renewal lets the mapping lapse.

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../net_util.dart';
import '../udp_buffers.dart';
import 'portmap.dart';

const portMapServerPort = 5351;

/* ====================== Address kind ====================== */

/// 'public', 'cgnat' (100.64/10), 'private' (RFC 1918, link-local, ULA),
/// 'loopback', 'unspecified' or 'invalid'.
String addressKind(String ip) {
  final a = InternetAddress.tryParse(ip);
  if (a == null) return 'invalid';
  var b = a.rawAddress;
  if (a.type == InternetAddressType.IPv6) {
    if (_isV4Mapped(b)) {
      b = b.sublist(12);
    } else {
      if (b.every((x) => x == 0)) return 'unspecified';
      if (a.isLoopback) return 'loopback';
      if (b[0] & 0xfe == 0xfc) return 'private';
      if (b[0] == 0xfe && b[1] & 0xc0 == 0x80) return 'private';
      return 'public';
    }
  }
  if (b.every((x) => x == 0)) return 'unspecified';
  if (b[0] == 127) return 'loopback';
  if (b[0] == 10 ||
      (b[0] == 172 && b[1] & 0xf0 == 16) ||
      (b[0] == 192 && b[1] == 168) ||
      (b[0] == 169 && b[1] == 254)) {
    return 'private';
  }
  if (b[0] == 100 && b[1] & 0xc0 == 64) return 'cgnat';
  return 'public';
}

bool _isV4Mapped(List<int> b) {
  for (var i = 0; i < 10; i++) {
    if (b[i] != 0) return false;
  }
  return b[10] == 0xff && b[11] == 0xff;
}

/// The first-hop guess: x.y.z.1 of the first private IPv4 interface, with
/// that interface's address as ours. Null if there is none.
(InternetAddress gateway, InternetAddress client)? guessGateway(
    List<NetIf> interfaces) {
  for (final i in interfaces) {
    if (!i.v4 || i.internal) continue;
    final a = InternetAddress.tryParse(i.address);
    if (a == null) continue;
    final b = a.rawAddress;
    if (b[0] == 169 && b[1] == 254) continue;
    if (addressKind(i.address) != 'private' || b[3] == 1) continue;
    return (InternetAddress('${b[0]}.${b[1]}.${b[2]}.1'), a);
  }
  return null;
}

/* ====================== NAT-PMP codec (RFC 6886) ====================== */

/// External address request (§3.2): version 0, opcode 0.
Uint8List natPmpExternalAddressRequest() => Uint8List.fromList([0, 0]);

/// Map request (§3.3); lifetime 0 with external port 0 deletes.
Uint8List natPmpMapRequest({
  required String protocol,
  required int internalPort,
  required int externalPort,
  required int lifetime,
}) {
  final b = ByteData(12)
    ..setUint8(1, protocol == 'tcp' ? 2 : 1)
    ..setUint16(4, internalPort)
    ..setUint16(6, externalPort)
    ..setUint32(8, lifetime);
  return b.buffer.asUint8List();
}

class NatPmpResponse {
  final int opcode;
  final int resultCode;
  final int epoch;
  final String? externalIp;
  final int? internalPort;
  final int? externalPort;
  final int? lifetime;
  const NatPmpResponse(this.opcode, this.resultCode, this.epoch,
      {this.externalIp, this.internalPort, this.externalPort, this.lifetime});
}

/// A version-0 response, or null if [d] is not one.
NatPmpResponse? parseNatPmpResponse(Uint8List d) {
  if (d.length < 8 || d[0] != 0) return null;
  final b = ByteData.sublistView(d);
  final op = d[1];
  final rc = b.getUint16(2);
  final epoch = b.getUint32(4);
  if (op == 128 && d.length >= 12) {
    return NatPmpResponse(op, rc, epoch,
        externalIp: d.sublist(8, 12).join('.'));
  }
  if ((op == 129 || op == 130) && d.length >= 16) {
    return NatPmpResponse(op, rc, epoch,
        internalPort: b.getUint16(8),
        externalPort: b.getUint16(10),
        lifetime: b.getUint32(12));
  }
  // Short replies only carry an error (e.g. unsupported version, §3.5).
  if (rc == 0) return null;
  return NatPmpResponse(op, rc, epoch);
}

const _natPmpResults = {
  1: 'Unsupported Version',
  2: 'Not Authorized/Refused',
  3: 'Network Failure',
  4: 'Out of resources',
  5: 'Unsupported opcode',
};

/* ====================== PCP codec (RFC 6887) ====================== */

const pcpVersion = 2;
const pcpOpAnnounce = 0;
const pcpOpMap = 1;

List<int> _addr16(InternetAddress a) => a.type == InternetAddressType.IPv4
    ? [...List.filled(10, 0), 0xff, 0xff, ...a.rawAddress]
    : a.rawAddress;

String _addrFrom16(List<int> b) => _isV4Mapped(b)
    ? b.sublist(12).join('.')
    : ipText(InternetAddress.fromRawAddress(Uint8List.fromList(b)));

int _ipProto(String protocol) => protocol == 'tcp' ? 6 : 17;

void _pcpHeader(
    Uint8List out, int opcode, int lifetime, InternetAddress client) {
  final b = ByteData.sublistView(out);
  out[0] = pcpVersion;
  out[1] = opcode;
  b.setUint32(4, lifetime);
  out.setRange(8, 24, _addr16(client));
}

/// ANNOUNCE (§14.1): a request header with lifetime 0, no payload.
Uint8List pcpAnnounceRequest(InternetAddress client) {
  final out = Uint8List(24);
  _pcpHeader(out, pcpOpAnnounce, 0, client);
  return out;
}

/// MAP request (§11.1). [externalIp] is the suggestion; default the
/// family's all-zeros address. Lifetime 0 deletes.
Uint8List pcpMapRequest({
  required List<int> nonce,
  required String protocol,
  required int internalPort,
  required int externalPort,
  required int lifetime,
  required InternetAddress client,
  InternetAddress? externalIp,
}) {
  final out = Uint8List(60);
  _pcpHeader(out, pcpOpMap, lifetime, client);
  out.setRange(24, 36, nonce);
  out[36] = _ipProto(protocol);
  ByteData.sublistView(out)
    ..setUint16(40, internalPort)
    ..setUint16(42, externalPort);
  final ext = externalIp ??
      (client.type == InternetAddressType.IPv4
          ? InternetAddress('0.0.0.0')
          : InternetAddress('::'));
  out.setRange(44, 60, _addr16(ext));
  return out;
}

class PcpResponse {
  final int opcode;
  final int resultCode;
  final int lifetime;
  final int epoch;
  final List<int>? nonce;
  final int? protocol;
  final int? internalPort;
  final int? externalPort;
  final String? externalIp;
  const PcpResponse(this.opcode, this.resultCode, this.lifetime, this.epoch,
      {this.nonce,
      this.protocol,
      this.internalPort,
      this.externalPort,
      this.externalIp});
}

/// A version-2 response (R bit set), or null if [d] is not one.
PcpResponse? parsePcpResponse(Uint8List d) {
  if (d.length < 24 || d[0] != pcpVersion || d[1] & 0x80 == 0) return null;
  final b = ByteData.sublistView(d);
  final op = d[1] & 0x7f;
  final rc = d[3];
  final lifetime = b.getUint32(4);
  final epoch = b.getUint32(8);
  if (op == pcpOpMap && d.length >= 60) {
    return PcpResponse(op, rc, lifetime, epoch,
        nonce: d.sublist(24, 36),
        protocol: d[36],
        internalPort: b.getUint16(40),
        externalPort: b.getUint16(42),
        externalIp: _addrFrom16(d.sublist(44, 60)));
  }
  return PcpResponse(op, rc, lifetime, epoch);
}

const _pcpResults = {
  1: 'UNSUPP_VERSION',
  2: 'NOT_AUTHORIZED',
  3: 'MALFORMED_REQUEST',
  4: 'UNSUPP_OPCODE',
  5: 'UNSUPP_OPTION',
  6: 'MALFORMED_OPTION',
  7: 'NETWORK_FAILURE',
  8: 'NO_RESOURCES',
  9: 'UNSUPP_PROTOCOL',
  10: 'USER_EX_QUOTA',
  11: 'CANNOT_PROVIDE_EXTERNAL',
  12: 'ADDRESS_MISMATCH',
  13: 'EXCESSIVE_REMOTE_PEERS',
};

PortMapException _gatewayError(String via, int rc) => PortMapException(
    'EPORTMAPGATEWAY',
    via == 'pcp'
        ? 'PCP: ${_pcpResults[rc] ?? 'result'} ($rc)'
        : 'NAT-PMP: ${_natPmpResults[rc] ?? 'result'} ($rc)',
    resultCode: rc);

bool _sameList(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/* ====================== The mapper ====================== */

class _Tx {
  final Object? owner;
  final done = Completer<Object>();
  Timer? timer;
  int sent = 0;
  _Tx(this.owner);

  void finish(Object r) {
    timer?.cancel();
    if (!done.isCompleted) done.complete(r);
  }

  void fail(Object e) {
    timer?.cancel();
    if (!done.isCompleted) done.completeError(e);
  }
}

class _Mapping {
  final String protocol;
  final int internalPort;
  final int requestedLifetime;
  String externalIp;
  int externalPort;
  int lifetime;
  Timer? renew;
  _Mapping(this.protocol, this.internalPort, this.requestedLifetime,
      this.externalIp, this.externalPort, this.lifetime);
}

class _MapOp implements PortMapOperation {
  final NativePortMapper _mapper;
  final PortMapRequest request;
  final _done = Completer<PortMapperMapping>();
  bool cancelled = false;
  bool hadMapping = false;
  String? key;

  _MapOp(this._mapper, this.request);

  @override
  Future<PortMapperMapping> get result => _done.future;

  @override
  void cancel([String? reason]) {
    if (_done.isCompleted) return;
    cancelled = true;
    _mapper._cancelMap(this);
    _done.completeError(
        PortMapException('EPORTMAPCANCELLED', reason ?? 'cancelled'));
  }
}

/// NAT-PMP / PCP [PortMapper].
///
/// [gatewayPort], [natPmpInitialTimeout] (RFC 6886: 250 ms, doubling, 9
/// sends) and [pcpInitialTimeout] (RFC 6887 IRT: 3 s, doubling up to MRT
/// 1024 s, no count limit) are injectable for tests. A map request
/// retransmits on that schedule until answered or cancelled; start() and
/// unmap() are bounded by negotiateTimeout.
class NativePortMapper implements PortMapper {
  final String family;
  final int gatewayPort;
  final Duration natPmpInitialTimeout;
  final Duration pcpInitialTimeout;
  final Duration negotiateTimeout;
  final List<String> protocols;
  final InterfaceLister _interfaces;
  final Random _random;
  final InternetAddress? _gatewayOpt;
  final InternetAddress? _clientOpt;

  InternetAddress? _gw;
  InternetAddress? _client;
  RawDatagramSocket? _socket;
  DatagramSender? _sender;
  Future<GatewayInfo>? _started;
  String? _via;
  String? _externalIp;
  bool _closed = false;
  final _tx = <String, _Tx>{};
  final _mappings = <String, _Mapping>{};
  final _nonces = <String, List<int>>{};

  NativePortMapper(
    PortMapperOptions options, {
    this.gatewayPort = portMapServerPort,
    this.natPmpInitialTimeout = const Duration(milliseconds: 250),
    this.pcpInitialTimeout = const Duration(seconds: 3),
    InterfaceLister? interfaces,
    Random? random,
  })  : family = options.family == 'ipv6' ? 'ipv6' : 'ipv4',
        negotiateTimeout =
            options.negotiateTimeout ?? const Duration(seconds: 10),
        protocols = [
          for (final p in options.protocols ?? const ['pcp', 'natpmp'])
            if (p == 'pcp' || (p == 'natpmp' && options.family != 'ipv6')) p
        ],
        _interfaces = interfaces ?? systemInterfaces,
        _random = random ?? Random.secure(),
        _gatewayOpt = options.gateway == null
            ? null
            : InternetAddress.tryParse(options.gateway!),
        _clientOpt = options.clientAddress == null
            ? null
            : InternetAddress.tryParse(options.clientAddress!) {
    final type =
        family == 'ipv6' ? InternetAddressType.IPv6 : InternetAddressType.IPv4;
    if (options.gateway != null && _gatewayOpt?.type != type) {
      throw PortMapException('EPORTMAPNOGATEWAY',
          'gateway ${options.gateway} is not an $family address');
    }
    if (family == 'ipv6' && _gatewayOpt == null) {
      throw PortMapException('EPORTMAPNOGATEWAY',
          'IPv6 port mapping needs an explicit gateway (no first-hop guess)');
    }
    if (protocols.isEmpty) {
      throw PortMapException(
          'EPORTMAPNOGATEWAY', 'no usable protocol for $family');
    }
  }

  /// 'pcp' or 'natpmp' once started.
  String? get via => _via;

  /// Mappings currently held (and renewed).
  int get mappingCount => _mappings.length;

  @override
  Future<GatewayInfo> start() {
    if (_closed) return Future.error(_closedError());
    var s = _started;
    if (s == null) {
      s = _started = _negotiate();
      s.ignore();
    }
    return s;
  }

  Future<GatewayInfo> _negotiate() async {
    try {
      return await _probe().timeout(negotiateTimeout);
    } on TimeoutException {
      _tx.remove('pcp:announce')?.fail(_closedError());
      _tx.remove('natpmp:external')?.fail(_closedError());
      throw PortMapException(
          'EPORTMAPNOGATEWAY',
          'no PCP/NAT-PMP answer from ${_gw?.address ?? 'gateway'}:'
              '$gatewayPort within ${negotiateTimeout.inMilliseconds}ms');
    }
  }

  Future<void> _open() async {
    var gw = _gatewayOpt;
    var client = _clientOpt;
    if (gw != null && gw.isLoopback) {
      client ??= gw;
    } else if (gw == null || client == null) {
      final ifs = await _interfaces();
      if (gw == null) {
        final guess = guessGateway(ifs);
        if (guess == null) {
          throw PortMapException('EPORTMAPNOGATEWAY',
              'no gateway: no private IPv4 interface to guess one from');
        }
        gw = guess.$1;
        client ??= guess.$2;
      }
      client ??= _pickClient(ifs, gw);
    }
    final socket = await RawDatagramSocket.bind(
        family == 'ipv6' ? InternetAddress.anyIPv6 : InternetAddress.anyIPv4,
        0);
    if (_closed) {
      socket.close();
      throw _closedError();
    }
    _gw = gw;
    _client = client;
    _socket = socket;
    _sender = DatagramSender(socket);
    socket.listen((ev) {
      if (ev != RawSocketEvent.read) return;
      Datagram? dg;
      while ((dg = socket.receive()) != null) {
        _onPacket(dg!);
      }
    }, onError: (_) {});
  }

  InternetAddress _pickClient(List<NetIf> ifs, InternetAddress gw) {
    final g = gw.rawAddress;
    InternetAddress? first;
    for (final i in ifs) {
      if (i.internal || i.v4 != (family == 'ipv4')) continue;
      final a = InternetAddress.tryParse(i.address);
      if (a == null) continue;
      first ??= a;
      final b = a.rawAddress;
      if (i.v4 && b[0] == g[0] && b[1] == g[1] && b[2] == g[2]) return a;
    }
    return first ??
        (family == 'ipv6' ? InternetAddress.anyIPv6 : InternetAddress.anyIPv4);
  }

  Future<GatewayInfo> _probe() async {
    await _open();
    final gwText = ipText(_gw!);
    if (protocols.first == 'pcp') {
      final r = await _transact(
          'pcp:announce', pcpAnnounceRequest(_client!), pcpInitialTimeout, 0);
      if (r is PcpResponse) {
        if (r.resultCode != 0) throw _gatewayError('pcp', r.resultCode);
        _via = 'pcp';
        return GatewayInfo(via: 'pcp', gateway: gwText);
      }
      // A version-0 reply: a NAT-PMP gateway (RFC 6887 Appendix A).
      if (!protocols.contains('natpmp')) {
        throw PortMapException(
            'EPORTMAPGATEWAY', 'gateway $gwText speaks NAT-PMP, not PCP',
            resultCode: (r as NatPmpResponse).resultCode);
      }
    }
    final r = await _transact('natpmp:external', natPmpExternalAddressRequest(),
        natPmpInitialTimeout, 9);
    if (r is! NatPmpResponse || r.opcode != 128) {
      throw PortMapException(
          'EPORTMAPGATEWAY', 'gateway $gwText does not speak NAT-PMP');
    }
    if (r.resultCode != 0) throw _gatewayError('natpmp', r.resultCode);
    _via = 'natpmp';
    _externalIp = r.externalIp;
    return GatewayInfo(
        via: 'natpmp',
        externalIp: r.externalIp,
        addressKind: addressKind(r.externalIp!),
        gateway: gwText);
  }

  /// Send [packet] until answered: [irt], doubling up to 1024 s; at most
  /// [maxSends] sends (0: no limit).
  Future<Object> _transact(
      String key, Uint8List packet, Duration irt, int maxSends,
      [Object? owner]) {
    _tx.remove(key)?.fail(
        PortMapException('EPORTMAPCANCELLED', 'superseded by a new request'));
    final tx = _Tx(owner);
    _tx[key] = tx;
    var rt = irt;
    void send() {
      if (tx.done.isCompleted) return;
      if (maxSends > 0 && tx.sent >= maxSends) {
        if (identical(_tx[key], tx)) _tx.remove(key);
        tx.fail(PortMapException(
            'EPORTMAPTIMEOUT', 'no answer after ${tx.sent} attempts'));
        return;
      }
      tx.sent++;
      _sender?.send(packet, _gw!, gatewayPort);
      tx.timer = Timer(rt, send);
      rt = rt * 2;
      if (rt > const Duration(seconds: 1024)) {
        rt = const Duration(seconds: 1024);
      }
    }

    send();
    return tx.done.future;
  }

  void _onPacket(Datagram dg) {
    if (dg.port != gatewayPort || dg.address != _gw) return;
    final d = dg.data;
    String? key;
    Object? r;
    if (d.isNotEmpty && d[0] == 0) {
      final n = parseNatPmpResponse(d);
      if (n == null) return;
      r = n;
      if (_tx.containsKey('pcp:announce')) {
        key = 'pcp:announce';
      } else if (n.opcode == 128) {
        key = 'natpmp:external';
      } else if (n.internalPort != null) {
        key = 'natpmp:${n.opcode == 130 ? 'tcp' : 'udp'}:${n.internalPort}';
      }
    } else {
      final p = parsePcpResponse(d);
      if (p == null) return;
      r = p;
      if (p.opcode == pcpOpAnnounce) {
        key = 'pcp:announce';
      } else if (p.opcode == pcpOpMap) {
        if (p.nonce != null) {
          final k = '${p.protocol == 6 ? 'tcp' : 'udp'}:${p.internalPort}';
          final nonce = _nonces[k];
          if (nonce == null || !_sameList(nonce, p.nonce!)) return;
          key = 'pcp:$k';
        } else {
          // An error reply without the opcode payload: the oldest MAP.
          for (final k in _tx.keys) {
            if (k.startsWith('pcp:') && k != 'pcp:announce') {
              key = k;
              break;
            }
          }
        }
      }
    }
    if (key == null) return;
    _tx.remove(key)?.finish(r);
  }

  Uint8List _mapPacket(String k, String protocol, int internalPort,
      int externalPort, int lifetime, String? externalIp) {
    if (_via == 'pcp') {
      return pcpMapRequest(
          nonce: _nonces[k]!,
          protocol: protocol,
          internalPort: internalPort,
          externalPort: externalPort,
          lifetime: lifetime,
          client: _client!,
          externalIp:
              externalIp == null ? null : InternetAddress.tryParse(externalIp));
    }
    return natPmpMapRequest(
        protocol: protocol,
        internalPort: internalPort,
        externalPort: externalPort,
        lifetime: lifetime);
  }

  /// One MAP exchange; returns (externalIp, externalPort, lifetime).
  Future<(String, int, int)> _request(String k, String protocol,
      int internalPort, int externalPort, int lifetime, String? externalIp,
      [Object? owner]) async {
    final via = _via!;
    final packet = _mapPacket(
        k, protocol, internalPort, externalPort, lifetime, externalIp);
    final r = await _transact(
        '$via:$k',
        packet,
        via == 'pcp' ? pcpInitialTimeout : natPmpInitialTimeout,
        via == 'pcp' ? 0 : 9,
        owner);
    if (r is PcpResponse) {
      if (r.resultCode != 0) throw _gatewayError('pcp', r.resultCode);
      return (r.externalIp ?? '', r.externalPort ?? 0, r.lifetime);
    }
    final n = r as NatPmpResponse;
    if (n.resultCode != 0) throw _gatewayError('natpmp', n.resultCode);
    return (_externalIp ?? '', n.externalPort ?? 0, n.lifetime ?? 0);
  }

  @override
  PortMapOperation map(PortMapRequest request) {
    final op = _MapOp(this, request);
    _runMap(op);
    return op;
  }

  Future<void> _runMap(_MapOp op) async {
    try {
      final m = await _doMap(op);
      if (!op._done.isCompleted) op._done.complete(m);
    } catch (e) {
      if (!op._done.isCompleted) op._done.completeError(e);
    }
  }

  Future<PortMapperMapping> _doMap(_MapOp op) async {
    if (_closed) throw _closedError();
    await start();
    if (_closed) throw _closedError();
    final req = op.request;
    if (op.cancelled) throw PortMapException('EPORTMAPCANCELLED', 'cancelled');
    final k = '${req.protocol}:${req.internalPort}';
    final existing = _mappings[k];
    op.key = k;
    op.hadMapping = existing != null;
    _nonces[k] ??= List.generate(12, (_) => _random.nextInt(256));
    final (ip, port, lifetime) = await _request(
        k,
        req.protocol,
        req.internalPort,
        existing?.externalPort ?? req.externalPort,
        req.lifetime,
        existing?.externalIp,
        op);
    if (op.cancelled) {
      if (!op.hadMapping) _sendDelete(k, req.protocol, req.internalPort);
      throw PortMapException('EPORTMAPCANCELLED', 'cancelled');
    }
    final m = _record(
        k, req.protocol, req.internalPort, req.lifetime, ip, port, lifetime);
    return PortMapperMapping(
      externalIp: m.externalIp,
      externalPort: m.externalPort,
      internalPort: m.internalPort,
      protocol: m.protocol,
      lifetime: m.lifetime,
      via: _via!,
      addressKind: addressKind(m.externalIp),
    );
  }

  _Mapping _record(String k, String protocol, int internalPort,
      int requestedLifetime, String ip, int port, int lifetime) {
    final m = _mappings[k] ??
        _Mapping(protocol, internalPort, requestedLifetime, ip, port, lifetime);
    _mappings[k] = m;
    m
      ..externalIp = ip
      ..externalPort = port
      ..lifetime = lifetime;
    m.renew?.cancel();
    if (lifetime > 0) {
      m.renew = Timer(Duration(milliseconds: lifetime * 500), () => _renew(m));
    }
    return m;
  }

  Future<void> _renew(_Mapping m) async {
    final k = '${m.protocol}:${m.internalPort}';
    if (_closed || !identical(_mappings[k], m)) return;
    final remaining = Duration(milliseconds: m.lifetime * 500);
    try {
      final (ip, port, lifetime) = await _request(k, m.protocol, m.internalPort,
              m.externalPort, m.requestedLifetime, m.externalIp)
          .timeout(remaining);
      if (_closed || !identical(_mappings[k], m)) return;
      _record(k, m.protocol, m.internalPort, m.requestedLifetime, ip, port,
          lifetime);
    } catch (_) {
      if (!identical(_mappings[k], m)) return;
      _tx.remove('$_via:$k')?.fail(_closedError());
      _mappings.remove(k);
      _nonces.remove(k);
    }
  }

  void _cancelMap(_MapOp op) {
    final k = op.key;
    if (k == null) return;
    final tx = _tx['$_via:$k'];
    if (tx == null || !identical(tx.owner, op)) return;
    _tx.remove('$_via:$k');
    tx.fail(PortMapException('EPORTMAPCANCELLED', 'cancelled'));
    // The gateway may have acted on a request whose answer we now drop.
    if (!op.hadMapping) {
      _sendDelete(k, op.request.protocol, op.request.internalPort);
    }
  }

  void _sendDelete(String k, String protocol, int internalPort) {
    if (_via == null || _nonces[k] == null) return;
    _sender?.send(
        _mapPacket(k, protocol, internalPort, 0, 0, null), _gw!, gatewayPort);
    if (!_mappings.containsKey(k)) _nonces.remove(k);
  }

  @override
  Future<void> unmap(int internalPort, {String protocol = 'udp'}) {
    if (_closed) return Future.error(_closedError());
    return _delete('$protocol:$internalPort', protocol, internalPort);
  }

  Future<void> _delete(String k, String protocol, int internalPort) async {
    final m = _mappings.remove(k);
    m?.renew?.cancel();
    final via = _via;
    final inFlight = via == null ? null : _tx.remove('$via:$k');
    inFlight
        ?.fail(PortMapException('EPORTMAPCANCELLED', 'unmapped while mapping'));
    if (via == null || (m == null && inFlight == null)) return;
    try {
      await _request(k, protocol, internalPort, 0, 0, null)
          .timeout(negotiateTimeout);
    } on TimeoutException {
      _tx.remove('$via:$k')?.fail(_closedError());
      throw PortMapException('EPORTMAPTIMEOUT',
          'no answer to the delete within ${negotiateTimeout.inMilliseconds}ms');
    } finally {
      if (!_mappings.containsKey(k)) _nonces.remove(k);
    }
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    final keys = <String>{
      ..._mappings.keys,
      for (final k in _tx.keys)
        if (k.startsWith('$_via:') && k.split(':').length == 3)
          k.substring('$_via:'.length),
    };
    await Future.wait([
      for (final k in keys)
        _delete(k, k.split(':')[0], int.parse(k.split(':')[1]))
            .catchError((_) {}),
    ]);
    for (final tx in _tx.values.toList()) {
      tx.fail(_closedError());
    }
    _tx.clear();
    _sender?.close();
    _socket?.close();
  }

  PortMapException _closedError() =>
      PortMapException('EPORTMAPCLOSED', 'port mapper closed');
}
