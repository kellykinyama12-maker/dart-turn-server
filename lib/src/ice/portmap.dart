// Port of src/ice_portmap.js: the port-mapping <-> ICE bridge. Asks the
// gateway to forward a port to one of our bound host sockets so the agent can
// advertise external address:port as a server-reflexive candidate (RFC 8445
// §5.1.1 allows candidates obtained "through other means"). A mapping is a
// real forwarding rule - inbound traffic from any peer reaches the socket -
// where a STUN srflx behind a symmetric NAT is per-destination.
//
// One mapper per address family per process, refcounted: gateway discovery
// costs seconds, so it happens once, not per agent; start() is joinable so
// late agents just join. release() by the last holder closes the mappers
// created here; injected instances are never closed.
//
// Policy enforced here (not in the agent, not in the backend):
//   - CGNAT / double-NAT gate: an external address that is not public cannot
//     be reached from the internet - the family is marked dead for the
//     process and every request fails fast with one clear error.
//   - Gathering budget: mapPort() gives up after `timeout` and cancels the
//     backend request - NAT-PMP retransmission alone can run two minutes.
//   - checkLocalPort is off: the agent maps sockets it just bound.
//
// Deviations from the JS:
//   - The backend is not npm port-mapper (UPnP IGD, NAT-PMP, PCP) but
//     NativePortMapper (portmap_backend.dart): NAT-PMP and PCP, no UPnP IGD.
//     `module` becomes `factory`; nothing is imported lazily, so there is no
//     "optional dependency missing" error.
//   - The budget starts when mapPort() is called, so it covers negotiation
//     as documented (the JS started it after negotiation).
//   - A dead family fails fast without asking the mapper again (the JS
//     relied on start() replaying its failure).
//   - A mapping that lands after release() is removed and reported as a
//     state error (the JS handed it out and leaked it).
//   - unmapPort() removes only this handle's own mappings.

import 'dart:async';

import 'portmap_backend.dart';

/// An error with a stable [code]: EPORTMAPCGNAT, EPORTMAPBUDGET,
/// EPORTMAPRELEASED from the adapter; EPORTMAPNOGATEWAY, EPORTMAPGATEWAY
/// (with [resultCode]), EPORTMAPTIMEOUT, EPORTMAPCANCELLED, EPORTMAPCLOSED
/// from the backend.
class PortMapException implements Exception {
  final String code;
  final String message;

  /// The gateway's NAT-PMP / PCP result code, for EPORTMAPGATEWAY.
  final int? resultCode;

  PortMapException(this.code, this.message, {this.resultCode});

  @override
  String toString() => 'PortMapException($code): $message';
}

/// What start() learned: the gateway's external address where the protocol
/// tells it (NAT-PMP does, PCP does not until a mapping exists).
class GatewayInfo {
  final String? externalIp;

  /// 'public', 'cgnat', 'private', 'loopback', 'unspecified'; null - unknown.
  final String? addressKind;

  /// 'pcp' | 'natpmp' | 'upnp'.
  final String via;
  final String? gateway;

  const GatewayInfo(
      {required this.via, this.externalIp, this.addressKind, this.gateway});
}

class PortMapRequest {
  final int internalPort;

  /// A preference; the gateway may substitute.
  final int externalPort;
  final String protocol;

  /// Seconds.
  final int lifetime;
  final String description;
  final bool checkLocalPort;

  const PortMapRequest({
    required this.internalPort,
    required this.externalPort,
    this.protocol = 'udp',
    this.lifetime = 3600,
    this.description = '',
    this.checkLocalPort = true,
  });
}

/// A mapping as the backend reports it.
class PortMapperMapping {
  final String externalIp;
  final int externalPort;
  final int internalPort;
  final String protocol;

  /// Granted lease, seconds.
  final int lifetime;
  final String via;
  final String? addressKind;

  const PortMapperMapping({
    required this.externalIp,
    required this.externalPort,
    required this.internalPort,
    required this.lifetime,
    required this.via,
    this.protocol = 'udp',
    this.addressKind,
  });
}

/// An in-flight map request.
abstract class PortMapOperation {
  Future<PortMapperMapping> get result;
  void cancel([String? reason]);
}

/// The backend contract (npm port-mapper's Mapper).
abstract class PortMapper {
  /// Negotiate with the gateway. Joinable: concurrent and later calls get
  /// the same outcome.
  Future<GatewayInfo> start();

  PortMapOperation map(PortMapRequest request);

  /// Remove a mapping; a port that is not mapped is a no-op.
  Future<void> unmap(int internalPort, {String protocol = 'udp'});

  /// Unmap whatever is left, then shut down.
  Future<void> close();
}

/// Options for a created mapper (port-mapper's createMapper options).
class PortMapperOptions {
  /// 'ipv4' | 'ipv6'.
  final String? family;
  final String? description;
  final Duration? negotiateTimeout;

  /// UPnP SSDP search time; unused by the NAT-PMP / PCP backend.
  final Duration? searchTimeout;

  /// Gateway address (text). Default: a first-hop guess for IPv4.
  final String? gateway;

  /// Our address toward the gateway, for PCP's client-address field.
  final String? clientAddress;

  /// Subset of 'pcp', 'natpmp' in order of preference.
  final List<String>? protocols;

  const PortMapperOptions({
    this.family,
    this.description,
    this.negotiateTimeout,
    this.searchTimeout,
    this.gateway,
    this.clientAddress,
    this.protocols,
  });

  PortMapperOptions copyWith({
    String? family,
    String? description,
    Duration? negotiateTimeout,
    Duration? searchTimeout,
  }) =>
      PortMapperOptions(
        family: family ?? this.family,
        description: description ?? this.description,
        negotiateTimeout: negotiateTimeout ?? this.negotiateTimeout,
        searchTimeout: searchTimeout ?? this.searchTimeout,
        gateway: gateway,
        clientAddress: clientAddress,
        protocols: protocols,
      );
}

typedef PortMapperFactory = PortMapper Function(PortMapperOptions options);

/// A successful mapping, as handed to the agent.
class PortMapping {
  final String externalIp;
  final int externalPort;
  final String via;
  final int lifetime;

  const PortMapping({
    required this.externalIp,
    required this.externalPort,
    required this.via,
    required this.lifetime,
  });
}

/* ====================== Shared state ====================== */

class _FamilyEntry {
  final PortMapper mapper;
  final bool owned;
  Object? dead;
  _FamilyEntry(this.mapper, {required this.owned});
}

int _refs = 0;
final _families = <String, _FamilyEntry?>{'ipv4': null, 'ipv6': null};

/// Handles currently holding the shared mappers.
int get portMapRefs => _refs;

/// Forget all shared state without closing anything. For tests.
void debugResetPortMapState() {
  _refs = 0;
  _families['ipv4'] = null;
  _families['ipv6'] = null;
}

/* ====================== acquire / release ====================== */

class _Options {
  final PortMapper? instance;
  final PortMapper? instance6;
  final PortMapperFactory? factory;
  final String description;
  final PortMapperOptions? mapperOptions;
  _Options(this.instance, this.instance6, this.factory, this.description,
      this.mapperOptions);
}

/// Take a hold on the process-wide mappers.
///
/// [instance] / [instance6] are injected mappers, never closed here.
/// [factory] creates the mapper otherwise (default [NativePortMapper]).
/// [description] is shown in router UIs (UPnP only). [lifetime] is the lease
/// in seconds, auto-renewed by the backend. [timeout] is the per-mapping
/// budget - it covers waiting for negotiation and the map exchange.
/// [mapperOptions] go to the factory; negotiateTimeout and searchTimeout
/// default to 3 s / 2 s there - the library defaults (10 s / 3 s) suit "open
/// a port for my app", not a gathering phase a human is waiting on.
Future<PortMapHandle> acquirePortMapper({
  PortMapper? instance,
  PortMapper? instance6,
  PortMapperFactory? factory,
  String description = 'webrtc ice',
  int lifetime = 3600,
  Duration timeout = const Duration(seconds: 3),
  PortMapperOptions? mapperOptions,
}) async {
  final desc = description.isNotEmpty ? description : 'webrtc ice';
  final handle = PortMapHandle._(
    _Options(instance, instance6, factory, desc, mapperOptions),
    lifetime > 0 ? lifetime : 3600,
    timeout > Duration.zero ? timeout : const Duration(seconds: 3),
  );
  _refs++;
  return handle;
}

class PortMapHandle {
  final _Options _o;
  final int _lifetime;
  final Duration _timeout;
  bool _released = false;

  // What THIS handle mapped, so release() never unmaps a sibling agent's.
  final _own = <(String, int)>[];

  PortMapHandle._(this._o, this._lifetime, this._timeout);

  /// Map [internalPort]/udp on the gateway for [family] ('IPv4' | 'IPv6').
  /// Fails with EPORTMAPCGNAT (external address not public - the family is
  /// dead for the process), EPORTMAPBUDGET (budget elapsed),
  /// EPORTMAPRELEASED, or the backend's error.
  Future<PortMapping> mapPort(int internalPort, [String family = 'IPv4']) {
    if (_released) return Future.error(_stateError());
    final famKey = family == 'IPv6' ? 'ipv6' : 'ipv4';
    final done = Completer<PortMapping>();
    var settled = false;
    PortMapOperation? op;

    final timer = Timer(_timeout, () {
      if (settled) return;
      settled = true;
      try {
        op?.cancel('ICE gathering budget elapsed');
      } catch (_) {}
      done.completeError(PortMapException(
          'EPORTMAPBUDGET',
          'port-mapping abandoned after ${_timeout.inMilliseconds}ms budget '
              '(gateway slow or silent; NAT-PMP retransmission alone can run '
              'minutes)'));
    });

    void fail(Object e) {
      if (settled) return;
      settled = true;
      timer.cancel();
      done.completeError(e);
    }

    void mapped(PortMapper mapper, PortMapperMapping m) {
      if (settled) {
        // Budget already fired. Nobody will advertise a mapping that landed
        // anyway; an unowned forwarding rule must not outlive its purpose.
        _quietUnmap(mapper, internalPort);
        return;
      }
      settled = true;
      timer.cancel();
      if (_released) {
        _quietUnmap(mapper, internalPort);
        done.completeError(_stateError());
        return;
      }
      // Belt-and-braces: negotiation vets the gateway, but the mapping's own
      // address wins if they disagree (multi-WAN, address change).
      final kind = m.addressKind;
      if (kind != null && kind != 'public') {
        _quietUnmap(mapper, internalPort);
        done.completeError(cgnatError(m.externalIp, kind));
        return;
      }
      _own.add((famKey, internalPort));
      done.complete(PortMapping(
        externalIp: m.externalIp,
        externalPort: m.externalPort,
        via: m.via,
        lifetime: m.lifetime,
      ));
    }

    void ready(_FamilyEntry? entry, Object? err) {
      if (settled) return;
      if (_released) return fail(_stateError());
      if (err != null) return fail(err);
      final dead = entry!.dead;
      if (dead != null) return fail(dead);
      final mapper = entry.mapper;
      try {
        op = mapper.map(PortMapRequest(
          internalPort: internalPort,
          externalPort: internalPort,
          protocol: 'udp',
          lifetime: _lifetime,
          description: _o.description,
          checkLocalPort: false, // we bound this socket ourselves
        ));
      } catch (e) {
        return fail(e);
      }
      op!.result.then((m) => mapped(mapper, m), onError: fail);
    }

    _withFamily(famKey, _o)
        .then((e) => ready(e, null), onError: (Object e) => ready(null, e));
    return done.future;
  }

  /// Remove one of this handle's mappings (idempotent).
  Future<void> unmapPort(int internalPort, [String family = 'IPv4']) async {
    final famKey = family == 'IPv6' ? 'ipv6' : 'ipv4';
    final before = _own.length;
    _own.removeWhere((m) => m.$1 == famKey && m.$2 == internalPort);
    if (_own.length == before) return;
    final entry = _families[famKey];
    if (entry == null) return;
    await _quiet(() => entry.mapper.unmap(internalPort, protocol: 'udp'));
  }

  /// Drop this hold; the last one out closes the mappers created here.
  Future<void> release() async {
    if (_released) return;
    _released = true;
    final pending = <Future<void>>[];

    // Our own mappings go regardless of refcount - the candidates that
    // justified them die with the agent.
    for (final (fam, port) in _own) {
      final entry = _families[fam];
      if (entry != null) {
        pending.add(_quiet(() => entry.mapper.unmap(port, protocol: 'udp')));
      }
    }
    _own.clear();

    _refs--;
    if (_refs <= 0) {
      for (final fam in const ['ipv4', 'ipv6']) {
        final e = _families[fam];
        _families[fam] = null;
        if (e != null && e.owned) pending.add(_quiet(e.mapper.close));
      }
    }
    await Future.wait(pending);
  }
}

void _quietUnmap(PortMapper mapper, int port) {
  _quiet(() => mapper.unmap(port, protocol: 'udp'));
}

Future<void> _quiet(Future<void> Function() f) async {
  try {
    await f();
  } catch (_) {}
}

/* ====================== Per-family mapper ====================== */

Future<_FamilyEntry> _withFamily(String famKey, _Options o) async {
  var entry = _families[famKey];
  if (entry != null) {
    final dead = entry.dead;
    if (dead != null) throw dead;
    // start() joins in-flight negotiation and replays a settled one.
    return _afterStart(entry, entry.mapper.start());
  }

  final injected = famKey == 'ipv6' ? o.instance6 : o.instance;
  if (injected != null) {
    entry = _families[famKey] = _FamilyEntry(injected, owned: false);
    return _afterStart(entry, injected.start());
  }

  final create = o.factory ?? NativePortMapper.new;
  final options = o.mapperOptions ?? const PortMapperOptions();
  final mapper = create(PortMapperOptions(
    negotiateTimeout:
        options.negotiateTimeout ?? const Duration(milliseconds: 3000),
    searchTimeout: options.searchTimeout ?? const Duration(milliseconds: 2000),
    gateway: options.gateway,
    clientAddress: options.clientAddress,
    protocols: options.protocols,
    family: famKey,
    description: o.description,
  )); // throws typically when this host has no interface in the family
  entry = _families[famKey] = _FamilyEntry(mapper, owned: true);
  return _afterStart(entry, mapper.start());
}

Future<_FamilyEntry> _afterStart(
    _FamilyEntry entry, Future<GatewayInfo> started) async {
  final GatewayInfo info;
  try {
    info = await started;
  } catch (e) {
    // No gateway etc. - the source is unusable this session. Cache the
    // verdict so later requests fail fast instead of paying the negotiation
    // timeout again and again.
    entry.dead = e;
    rethrow;
  }
  final kind = info.addressKind;
  if (kind != null && kind != 'public') {
    final e = cgnatError(info.externalIp, kind);
    entry.dead = e;
    throw e;
  }
  return entry;
}

PortMapException cgnatError(String? ip, String kind) => PortMapException(
    'EPORTMAPCGNAT',
    'gateway external address $ip is $kind, not public — a port mapping '
        'there cannot be reached from the internet '
        '${kind == 'cgnat' ? '(carrier-grade NAT; ask the ISP for a public '
            'address, or rely on STUN/TURN)' : '(double NAT upstream)'}');

PortMapException _stateError() =>
    PortMapException('EPORTMAPRELEASED', 'ice_portmap: handle released');
