// Port of src/ice_agent.js: ICE agent (RFC 8445) - interactive connectivity
// establishment. Full ICE and ICE-Lite, vanilla and trickle gathering,
// connectivity checks and nomination as Chrome (libwebrtc) runs them -
// switching to a better pair after connecting, liveness from the selected
// pair's checks - ICE restart, TURN permissions for relay, IPv4 + IPv6,
// peer-reflexive candidates, role conflict resolution.
//
// Usage:
//   final agent = IceAgent(IceAgentOptions(
//     iceServers: [IceServer(urls: ['stun:stun.l.google.com:19302'])],
//     mode: 'full', trickle: true, controlling: true));
//   agent.on('candidate', (IceAgentCandidate? c) {});   // null = end
//   agent.on('statechange', (String next, String prev) {});
//   agent.on('selectedpair', (IcePair pair, IcePair? prev) {});
//   agent.on('packet', (Uint8List buf, IceRemoteInfo rinfo, PacketKind k) {});
//   agent.setRemoteParameters(ufrag: u, pwd: p);
//   agent.addRemoteCandidate(cand);   // null = end-of-candidates
//   agent.gather();
//
// The set_context pattern drives every state transition reactively:
// setContext() applies fields (Phase 1), then re-derives what follows from
// them (Phase 2 cascades) and recurses.

library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:clock/clock.dart';

import '../events.dart';
import '../net_util.dart';
import '../socket.dart';
import '../udp_buffers.dart';
import '../wire.dart';
import 'candidate.dart';
import 'mdns.dart';
import 'portmap.dart';

part 'agent_io.dart';

/* ============================ Constants ============================ */

const _iceStates = [
  'new',
  'checking',
  'connected',
  'completed',
  'disconnected',
  'failed',
  'closed'
];
const _gatheringStates = ['new', 'gathering', 'complete'];

// Full ICE: connectivity checks the way libwebrtc runs them
// (p2p_constants.h, connection.cc, basic_ice_controller.cc). Every check is
// a NEW transaction - never a retransmission of the same bytes (that repeats
// the role it was sent with, the deadlock the 487 fix had to untangle); a
// response is accepted for up to 60 s.
const _pingWeakMs = 48; // while nothing works, or a pair's first 3 checks
const _pingStrongMs = 480; // the scheduler's pace once connected
const _pingStableWritableMs = 2500; // a working pair, RTT settled
const _pingUnstableWritableMs = 900; // a working pair otherwise
const _pingBackupMs = 25000; // working pairs that are not the selected one
const _minPingsAtWeak = 3;
const _checkReceivingMs = 250; // the scheduler wakes at least this often
const _receivingTimeoutMs = 2500; // nothing received this long: not receiving
const _receivingSwitchDelayMs = 1000; // a receiving difference counts after
const _unwritableTimeoutMs = 5000; // writable -> unreliable: this long ...
const _unwritableMinChecks = 5; // ... and this many unanswered checks
const _inactiveTimeoutMs = 15000; // unanswered this long: the pair is dead
const _responseTimeoutMs = 60000; // a late response is still accepted
const _defaultRttMs = 3000;
const _minRttMs = 100;
const _maxRttMs = 60000;
const _rttRatio = 3; // rtt = (3 rtt + sample) / 4
// RFC 8863 §4 PAC timer: the check transaction timeout - here the
// libwebrtc write timeout, not RFC 5389's 39.5 s.
const _pacTimeoutMs = 15000;
const _minRttImprovementMs = 10; // an RTT-only switch must gain this

// Lite liveness (passive): a full peer checks its selected pair every few
// seconds (Chrome 2.5 s, RFC 7675 consent 4-6 s), so silence is the signal:
// disconnected after 15 s, failed at 30 s (consent expiry).
const _liteDisconnectMs = 15000;
const _liteFailedMs = 30000;
const _liteLivenessTickMs = 5000;
// Lite: a pair is "receiving" while the peer's checks keep arriving on it.
const _liteReceivingMs = 2500;

const _gatherSrflxTimeoutMs = 5000;
const _gatherRelayTimeoutMs = 8000;

// TURN permission (RFC 5766 §8): 5 min, refreshed at 4.
const _turnPermissionLifetimeMs = 300000;
const _turnPermissionRefreshMs = 240000;

const _componentRtp = 1;
const _localPreferenceDefault = 65535;

// RFC 6544 §4.2: passive TCP local preference = 2^13 * 4 + 8191 = 40959,
// below a UDP host's 65535.
const _tcpPassiveLocalPreference = (4 << 13) + 8191;

/// The agent's timing constants (libwebrtc's, RFC 7675's), for reference.
abstract final class IceAgentTiming {
  static const pingWeakMs = _pingWeakMs;
  static const pingStrongMs = _pingStrongMs;
  static const pingStableWritableMs = _pingStableWritableMs;
  static const pingUnstableWritableMs = _pingUnstableWritableMs;
  static const pingBackupMs = _pingBackupMs;
  static const minPingsAtWeak = _minPingsAtWeak;
  static const checkReceivingMs = _checkReceivingMs;
  static const receivingTimeoutMs = _receivingTimeoutMs;
  static const receivingSwitchDelayMs = _receivingSwitchDelayMs;
  static const unwritableTimeoutMs = _unwritableTimeoutMs;
  static const unwritableMinChecks = _unwritableMinChecks;
  static const inactiveTimeoutMs = _inactiveTimeoutMs;
  static const responseTimeoutMs = _responseTimeoutMs;
  static const defaultRttMs = _defaultRttMs;
  static const minRttMs = _minRttMs;
  static const maxRttMs = _maxRttMs;
  static const pacTimeoutMs = _pacTimeoutMs;
  static const minRttImprovementMs = _minRttImprovementMs;
  static const liteDisconnectMs = _liteDisconnectMs;
  static const liteFailedMs = _liteFailedMs;
  static const liteLivenessTickMs = _liteLivenessTickMs;
  static const liteReceivingMs = _liteReceivingMs;
  static const gatherSrflxTimeoutMs = _gatherSrflxTimeoutMs;
  static const gatherRelayTimeoutMs = _gatherRelayTimeoutMs;
  static const turnPermissionLifetimeMs = _turnPermissionLifetimeMs;
  static const turnPermissionRefreshMs = _turnPermissionRefreshMs;
}

/* ======================== Debug (WEBRTC_DEBUG) ======================== */

final bool _iceDebug = () {
  final v = Platform.environment['WEBRTC_DEBUG'];
  return v == '1' || v == 'true';
}();

String _diagTs() => clock.now().toIso8601String().substring(11, 23);

// Every [ice-diag] line goes through here: quiet unless WEBRTC_DEBUG.
void _diagLog(String Function() msg) {
  if (_iceDebug) stderr.writeln('[ice-diag] ${_diagTs()} ${msg()}');
}

int? _envInt(String name) {
  final v = Platform.environment[name];
  return v == null ? null : int.tryParse(v);
}

/* ============================== Helpers ============================== */

int _now() => clock.now().millisecondsSinceEpoch;

// RFC 8445 §16.1: ufrag >= 4 ice-chars; 3 random bytes -> 4 base64 chars.
String _randomUfrag() => base64Encode(randomBytes(3)).replaceAll('=', '');

// RFC 8445 §16.1: pwd >= 128 bits = 22 ice-chars; '+' and '/' are ice-chars.
String _randomPwd() => base64Encode(randomBytes(16)).replaceAll('=', '');

String _txIdHex(List<int> t) =>
    [for (final b in t) b.toRadixString(16).padLeft(2, '0')].join();

final _fallbackUri = RegExp(
    r'^(stun|stuns|turn|turns):(?://)?([^:?/]+)(?::(\d+))?',
    caseSensitive: false);

/// wire.parseUri, with the JavaScript's fallback for 'scheme:host:port'
/// shapes it refuses (a trailing ':junk').
StunUri? parseIceServerUri(String? uri) {
  if (uri == null || uri.isEmpty) return null;
  final p = parseUri(uri);
  if (p != null) return p;
  final m = _fallbackUri.firstMatch(uri);
  if (m == null) return null;
  final scheme = m[1]!.toLowerCase();
  return StunUri(
      scheme,
      m[2]!.toLowerCase(),
      m[3] != null ? int.parse(m[3]!) : 3478,
      'udp',
      scheme.endsWith('s'),
      scheme == 'turn' || scheme == 'turns',
      false, const {});
}

/// Lexicographic comparison of 8-byte ICE tie-breakers: 1 if [a] > [b], -1
/// if smaller, 0 if equal (or either is missing).
int compareIceTieBreakers(List<int>? a, List<int>? b) {
  if (a == null || b == null) return 0;
  for (var i = 0; i < 8; i++) {
    final av = i < a.length ? a[i] : 0, bv = i < b.length ? b[i] : 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }
  return 0;
}

// Array.prototype.sort is stable; List.sort is not. Descending priority,
// ties in their current order.
void _sortByPriorityDesc<T>(List<T> l, int Function(T) prio) {
  final d = [for (var i = 0; i < l.length; i++) (l[i], i)];
  d.sort((a, b) {
    final pa = prio(a.$1), pb = prio(b.$1);
    if (pa != pb) return pb > pa ? 1 : -1;
    return a.$2.compareTo(b.$2);
  });
  for (var i = 0; i < d.length; i++) {
    l[i] = d[i].$1;
  }
}

/* =============================== Types =============================== */

/// One RTCIceServer: STUN or TURN URIs and the TURN credentials.
class IceServer {
  final List<String> urls;
  final String? username;
  final String? credential;

  /// TLS / DTLS / WebSocket options passed to the TURN client.
  final Object? ca;
  final bool? rejectUnauthorized;
  final List<String>? alpnProtocols;
  final String? serverFingerprint;
  final String? wsPath;
  final String? wsUrl;

  const IceServer(
      {required this.urls,
      this.username,
      this.credential,
      this.ca,
      this.rejectUnauthorized,
      this.alpnProtocols,
      this.serverFingerprint,
      this.wsPath,
      this.wsUrl});
}

/// An address to announce instead of a shared socket's bound one (NAT,
/// cloud, 0.0.0.0 binds). [port] / [tcpPort] default to the socket's.
class IceAnnouncedAddress {
  final String ip;
  final int? port;
  final int? tcpPort;
  const IceAnnouncedAddress(this.ip, {this.port, this.tcpPort});
}

/// ICE credentials (and whether that side is ICE-Lite).
class IceParameters {
  final String? ufrag;
  final String? pwd;
  final bool iceLite;
  const IceParameters({this.ufrag, this.pwd, this.iceLite = false});
}

/// The base of a local candidate: the address it sends from.
class IceCandidateBase {
  final String ip;
  final int port;
  final String family;
  const IceCandidateBase(this.ip, this.port, this.family);
}

/// A candidate as the agent holds it: the SDP fields plus its transport.
class IceAgentCandidate extends IceCandidate {
  IceCandidateBase? base;
  IceSocket? socket;
  IceTurnClient? turnClient;

  /// 'host:port' of the TURN server a relay candidate came from.
  String? turnKey;

  /// Its TURN server left the configuration (beginPhase): neither
  /// announced nor paired any more.
  bool retired;

  /// The ".local" name: ours (registered, announced instead of [ip]) or the
  /// peer's (resolved to [ip]).
  String? mdnsName;

  /// Port mapping: 'pcp', 'natpmp' or 'upnp'.
  String? via;

  IceAgentCandidate({
    required super.foundation,
    required super.component,
    required super.protocol,
    required super.priority,
    required super.ip,
    required super.port,
    required super.type,
    super.relatedAddress,
    super.relatedPort,
    super.tcpType,
    super.extensions,
    this.base,
    this.socket,
    this.turnClient,
    this.turnKey,
    this.retired = false,
    this.mdnsName,
    this.via,
  });

  /// A remote candidate from a parsed (or another agent's) one: the SDP
  /// fields only, protocol / type / tcptype lower-cased as the SDP parser
  /// would.
  factory IceAgentCandidate.from(IceCandidate c) => IceAgentCandidate(
      foundation: c.foundation,
      component: c.component,
      protocol: c.protocol.toLowerCase(),
      priority: c.priority,
      ip: c.ip,
      port: c.port,
      type: c.type.toLowerCase(),
      relatedAddress: c.relatedAddress,
      relatedPort: c.relatedPort,
      tcpType: c.tcpType?.toLowerCase(),
      extensions: c.extensions);

  IceAgentCandidate copyWith(
          {String? ip,
          String? relatedAddress,
          int? relatedPort,
          String? mdnsName}) =>
      IceAgentCandidate(
          foundation: foundation,
          component: component,
          protocol: protocol.toLowerCase(),
          priority: priority,
          ip: ip ?? this.ip,
          port: port,
          type: type.toLowerCase(),
          relatedAddress: relatedAddress ?? this.relatedAddress,
          relatedPort: relatedPort ?? this.relatedPort,
          tcpType: tcpType?.toLowerCase(),
          extensions: extensions,
          base: base,
          socket: socket,
          turnClient: turnClient,
          turnKey: turnKey,
          retired: retired,
          mdnsName: mdnsName ?? this.mdnsName,
          via: via);
}

/// A candidate pair and its check state (libwebrtc's Connection) and
/// W3C RTCIceCandidatePairStats counters.
class IcePair {
  final IceAgentCandidate local;
  final IceAgentCandidate remote;
  int priority;

  /// frozen | waiting | in-progress | succeeded | failed. Full checks every
  /// pair as soon as it exists; lite pairs go straight to succeeded.
  String state;
  bool valid = false;

  bool nominated = false;
  bool peerNominated = false; // the peer sent USE-CANDIDATE on it
  bool weNominated = false; // our USE-CANDIDATE on it was answered

  /// writable | unreliable | init | timeout.
  String writeState = 'init';
  bool receiving = false;
  int receivingChangedAt = 0;
  int lastReceivedAt = 0;
  int lastPingSent = 0;
  int lastResponseAt = 0;
  int pingsSent = 0;
  int unanswered = 0;
  int unansweredFirstAt = 0;
  int unansweredFifthAt = 0;
  double rttEstMs = _defaultRttMs.toDouble();
  int rttSamples = 0;
  bool pruned = false;
  bool errorFailed = false; // an unrecoverable STUN error
  bool? checkControlling; // the role the last check claimed

  double roundTripTime = 0; // seconds
  double totalRoundTripTime = 0;
  int rttMeasurements = 0;
  int requestsSent = 0;
  int responsesReceived = 0;
  int requestsReceived = 0;
  int responsesSent = 0;
  int consentRequestsSent = 0;
  int bytesSent = 0;
  int bytesReceived = 0;
  int packetsSent = 0;
  int packetsReceived = 0;
  int lastPacketSentTimestamp = 0;
  int lastPacketReceivedTimestamp = 0;

  // Lite selection: the peer's last authenticated check on this pair, and
  // its last USE-CANDIDATE.
  int requestReceivedAt = 0;
  int nominatedAt = 0;

  // send() caches.
  bool _permissionReady = false;
  int? _channel;
  IceSocket? _sock;

  IcePair(this.local, this.remote, this.priority, this.state);

  @override
  String toString() => 'IcePair(${local.ip}:${local.port} -> '
      '${remote.ip}:${remote.port} $writeState)';
}

/// A 'candidateerror' payload.
class IceCandidateError {
  /// config | srflx | relay | mdns | portmap.
  final String type;
  final String? server;
  final String? address;
  final String? base;
  final int? port;
  final Object error;
  const IceCandidateError(this.type, this.error,
      {this.server, this.address, this.base, this.port});

  @override
  String toString() => 'IceCandidateError($type, $server, $error)';
}

/// An outstanding STUN transaction of ours.
class IcePendingTransaction {
  /// check | gather-srflx.
  final String kind;
  final IcePair? pair;
  final int sentAt;
  final bool controlling;
  final bool useCandidate;
  final void Function(StunMessage msg, IceRemoteInfo rinfo, Object? err)
      callback;
  IcePendingTransaction(this.kind, this.callback,
      {this.pair,
      this.sentAt = 0,
      this.controlling = false,
      this.useCandidate = false});
}

class IceTurnPermission {
  final int expires;
  final Timer? timer;
  IceTurnPermission(this.expires, this.timer);
}

class IceMdnsState {
  final bool resolve;
  final bool register;
  final IceMdnsAcquire? acquire;
  IceMdnsHandle? handle;
  List<void Function(Object?, IceMdnsHandle?)>? acquiring;
  int pendingResolves = 0; // in-flight inbound resolutions: gates 'failed'
  List<String> registeredIps = []; // ours, unregistered at teardown
  IceMdnsState(this.resolve, this.register, this.acquire);
}

class IcePortmapState {
  final bool enabled;
  final IcePortMapAcquire? acquire;
  IcePortMapHandle? handle;
  List<void Function(Object?, IcePortMapHandle?)>? acquiring;
  List<(int, String)> mappedPorts = [];
  bool errorOnce = false; // dead gateway / CGNAT reported once
  IcePortmapState(this.enabled, this.acquire);
}

/// The agent's options.
class IceAgentOptions {
  final List<IceServer> iceServers;

  /// 'full' | 'lite'; default lite with a shared socket, else full.
  final String? mode;
  final bool trickle;

  /// Default: controlling in full mode, controlled in lite.
  final bool? controlling;

  /// 'all' | 'relay'.
  final String iceTransportPolicy;
  final bool includeLoopback;
  final bool ipv6;

  /// Kept for parity; the JavaScript never applies it (binds port 0).
  final (int, int) portRange;

  /// UDP buffers of the sockets the agent binds: null 4 MB, 0 / false the
  /// OS's.
  final Object? socketBufferSize;
  final int components;
  final String? ufrag;
  final String? pwd;

  /// Shared sockets (server-side ICE-Lite): the caller reads them and feeds
  /// the agent through handlePacket.
  final IceSocket? socket;
  final IceSocket? socket6;

  /// RFC 6544 passive TCP carriers (lite servers).
  final IceSocket? tcpSocket;
  final IceSocket? tcpSocket6;
  final List<IceAnnouncedAddress>? announcedAddresses;
  final IceMdnsOptions? mdns;
  final IcePortMappingOptions? portMapping;

  // Injection points.
  final InterfaceLister? listInterfaces;
  final IceSocketBinder? bindSocket;
  final IceHostResolver? resolveHost;
  final IceTurnClientFactory? turnClientFactory;

  /// Lite liveness (default: ICE_LITE_DISCONNECT_MS / ICE_LITE_FAILED_MS /
  /// ICE_LITE_LIVENESS_TICK_MS from the environment, else 15 s / 30 s / 5 s).
  final int? liteDisconnectMs;
  final int? liteFailedMs;
  final int? liteLivenessTickMs;

  const IceAgentOptions({
    this.iceServers = const [],
    this.mode,
    this.trickle = true,
    this.controlling,
    this.iceTransportPolicy = 'all',
    this.includeLoopback = false,
    this.ipv6 = true,
    this.portRange = (0, 0),
    this.socketBufferSize,
    this.components = 1,
    this.ufrag,
    this.pwd,
    this.socket,
    this.socket6,
    this.tcpSocket,
    this.tcpSocket6,
    this.announcedAddresses,
    this.mdns,
    this.portMapping,
    this.listInterfaces,
    this.bindSocket,
    this.resolveHost,
    this.turnClientFactory,
    this.liteDisconnectMs,
    this.liteFailedMs,
    this.liteLivenessTickMs,
  });
}

/// The agent's whole state; readable (and, for advanced use, writable)
/// through IceAgent.context.
class IceAgentContext {
  String mode;
  bool trickle;
  bool controlling;
  List<IceServer> iceServers;

  /// For the NEXT gathering phase.
  String iceTransportPolicy;

  /// The current phase's (RFC 9429 §3.5.3), latched by beginPhase.
  String phasePolicy;
  final bool includeLoopback;
  final bool ipv6;
  final (int, int) portRange;
  final int socketBufferSize;
  final int components;
  final Uint8List tieBreaker;

  final IceMdnsState mdns;
  int gatheringMdnsReg = 0;
  final IcePortmapState portmap;
  int gatheringPortmap = 0;

  String state = 'new';
  String gatheringState = 'new';
  bool closed = false;

  String? localUfrag;
  String? localPwd;
  String? remoteUfrag;
  String? remotePwd;
  bool remoteIceLite = false;

  List<IceAgentCandidate> localCandidates = [];
  List<IceAgentCandidate> remoteCandidates = [];
  bool remoteCandidatesEnded = false;

  List<IcePair> checkList = [];
  List<IcePair> validList = [];
  IcePair? selectedPair;

  Map<String, IceSocket> sockets = {};
  IceSocket? primarySocket;
  IceSocket? externalSocket;
  IceSocket? externalSocket6;
  final IceSocket? tcpSocket;
  final IceSocket? tcpSocket6;
  List<IceAnnouncedAddress>? announcedAddresses;

  Map<String, IceTurnClient> turnClients = {};
  Map<String, IceTurnPermission> turnPermissions = {};
  Map<String, IcePendingTransaction> pendingTransactions = {};

  // Full ICE check scheduler (bookkeeping, not cascade state).
  Timer? pingTimer;
  int pingDueAt = 0;
  int lastPingAt = 0;
  int lastTxSweepAt = 0;
  bool hasBeenWritable = false;

  // Lite liveness.
  Timer? liteLivenessTimer;
  bool liteLivenessActive = false;
  int lastRequestReceivedAt = 0;

  /// ICE restart: the old selected pair keeps carrying send() until the
  /// new session selects its own.
  IcePair? previousPair;

  bool gatheringHost = false;
  int gatheringSrflx = 0;
  int gatheringRelay = 0;
  bool endOfCandidatesEmitted = false;
  bool reopenAfterFailed = false;
  bool reEmitOnGather = false;
  bool phasePending = true;
  int pacStartedAt = 0;
  Timer? pacTimer;
  final Set<Timer> gatherTimers = {};

  IceAgentContext._({
    required this.mode,
    required this.trickle,
    required this.controlling,
    required this.iceServers,
    required this.iceTransportPolicy,
    required this.includeLoopback,
    required this.ipv6,
    required this.portRange,
    required this.socketBufferSize,
    required this.components,
    required this.tieBreaker,
    required this.mdns,
    required this.portmap,
    required this.localUfrag,
    required this.localPwd,
    required this.externalSocket,
    required this.externalSocket6,
    required this.tcpSocket,
    required this.tcpSocket6,
    required this.announcedAddresses,
  }) : phasePolicy = iceTransportPolicy;
}

/* ============================== IceAgent ============================== */

/// An ICE agent (RFC 8445). Events (EventEmitter, synchronous):
///  - 'candidate' (IceAgentCandidate? c) - null: end-of-candidates
///  - 'statechange' (String next, String prev)
///  - 'gatheringstatechange' (String next, String prev)
///  - 'selectedpair' (IcePair pair, IcePair? prev)
///  - 'packet' (Uint8List buf, IceRemoteInfo rinfo, PacketKind kind)
///  - 'rolechange' (String role)
///  - 'paircheck' (IcePair pair, bool ok)
///  - 'candidateerror' (IceCandidateError e)
///  - 'localparameters' (IceParameters p)
///  - 'restart' (IceParameters p)
///  - 'error' (Object err) - socket errors
class IceAgent {
  final IceAgentContext context;
  final _ev = EventEmitter();
  final InterfaceLister _listInterfaces;
  final IceSocketBinder _bindSocket;
  final IceHostResolver _resolver;
  final IceTurnClientFactory _turnFactory;
  final int _liteDisconnect;
  final int _liteFailed;
  final int _liteTick;

  factory IceAgent([IceAgentOptions options = const IceAgentOptions()]) {
    // A shared socket must be bound before it is handed over: errors surface
    // here rather than at the first send.
    for (final (s, name) in [
      (options.socket, 'socket'),
      (options.socket6, 'socket6')
    ]) {
      if (s == null) continue;
      try {
        s.address();
      } catch (_) {
        throw ArgumentError('options.$name must be bound before IceAgent()');
      }
    }
    final hasExternal = options.socket != null || options.socket6 != null;
    // Default 'lite' on a shared socket (server), else 'full' (client).
    final mode = options.mode == 'lite'
        ? 'lite'
        : options.mode == 'full'
            ? 'full'
            : (hasExternal ? 'lite' : 'full');
    // ICE-Lite MUST be controlled (RFC 8445 §6.1.1); full defaults to the
    // offerer's role.
    final controlling = options.controlling ?? (mode != 'lite');
    final m = options.mdns;
    final pm = options.portMapping;
    final ctx = IceAgentContext._(
      mode: mode,
      trickle: options.trickle,
      controlling: controlling,
      iceServers: List.of(options.iceServers),
      iceTransportPolicy: options.iceTransportPolicy,
      includeLoopback: options.includeLoopback,
      ipv6: options.ipv6,
      portRange: options.portRange,
      socketBufferSize: checkedSocketBufferSize(
          options.socketBufferSize, 'IceAgent: socketBufferSize'),
      components: options.components,
      tieBreaker: randomBytes(8),
      mdns: IceMdnsState(m != null && m.resolve,
          m != null && m.register && mode != 'lite', m?.acquirer),
      portmap: IcePortmapState(pm != null && mode != 'lite', pm?.acquirer),
      localUfrag:
          (options.ufrag?.isNotEmpty ?? false) ? options.ufrag : _randomUfrag(),
      localPwd: (options.pwd?.isNotEmpty ?? false) ? options.pwd : _randomPwd(),
      externalSocket: options.socket,
      externalSocket6: options.socket6,
      tcpSocket: options.tcpSocket,
      tcpSocket6: options.tcpSocket6,
      announcedAddresses: options.announcedAddresses,
    );
    return IceAgent._(
      ctx,
      options.listInterfaces ?? systemInterfaces,
      options.bindSocket ?? bindUdpIceSocket,
      options.resolveHost ?? systemResolveHost,
      options.turnClientFactory ?? TurnSocketIceClient.forServer,
      options.liteDisconnectMs ??
          _envInt('ICE_LITE_DISCONNECT_MS') ??
          _liteDisconnectMs,
      options.liteFailedMs ?? _envInt('ICE_LITE_FAILED_MS') ?? _liteFailedMs,
      options.liteLivenessTickMs ??
          _envInt('ICE_LITE_LIVENESS_TICK_MS') ??
          _liteLivenessTickMs,
    );
  }

  IceAgent._(
      this.context,
      this._listInterfaces,
      this._bindSocket,
      this._resolver,
      this._turnFactory,
      this._liteDisconnect,
      this._liteFailed,
      this._liteTick);

  /* ============================ set_context ============================ */
  //
  // Central reactive setter - all ICE state transitions flow through here.
  //  Phase 1: per-field updates with equality check + inline emit.
  //  Phase 2: reactive cascades - derive new state, collect it, recurse.
  // Notification fields always count as a change: add_local_candidate,
  // add_remote_candidate, pair_validated, pair_failed, pair_triggered,
  // pair_tick. Timer handles are bookkeeping, mutated imperatively.

  /// Apply [opts] (keys as in the JavaScript: 'controlling', 'localUfrag',
  /// 'remotePwd', 'state', 'add_remote_candidate', 'pair_tick', ...) and run
  /// the cascades.
  void setContext(Map<String, Object?> opts) {
    final c = context;
    // Once closed, only the terminal transition goes through.
    if (c.closed && opts['state'] != 'closed' && opts['closed'] != true) {
      return;
    }
    var hasChanged = false;

    /* ---------- Phase 1: per-field ---------- */

    if (opts.containsKey('mode')) {
      final m = opts['mode'];
      if (m != c.mode && (m == 'full' || m == 'lite')) {
        c.mode = m as String;
        hasChanged = true;
      }
    }

    if (opts.containsKey('trickle')) {
      final v = opts['trickle'];
      if (v != c.trickle) {
        c.trickle = v == true;
        hasChanged = true;
      }
    }

    if (opts.containsKey('controlling')) {
      final v = opts['controlling'];
      if (v != c.controlling) {
        _diagLog(() => 'ROLE SET via opts: ${c.controlling} -> ${v == true}');
        c.controlling = v == true;
        hasChanged = true;
        _recomputePairPriorities();
        _ev.emit('rolechange', [c.controlling ? 'controlling' : 'controlled']);
      }
    }

    if (opts.containsKey('announcedAddresses')) {
      final v = opts['announcedAddresses'] as List<IceAnnouncedAddress>?;
      if (!identical(v, c.announcedAddresses)) {
        c.announcedAddresses = v;
        hasChanged = true;
      }
    }

    var localCredsChanged = false;
    if (opts.containsKey('localUfrag')) {
      final v = opts['localUfrag'];
      if (v != c.localUfrag && v is String && v.isNotEmpty) {
        _diagLog(() => 'localUfrag set via opts: ${c.localUfrag} -> $v');
        c.localUfrag = v;
        hasChanged = true;
        localCredsChanged = true;
      }
    }
    if (opts.containsKey('localPwd')) {
      final v = opts['localPwd'];
      if (v != c.localPwd && v is String && v.isNotEmpty) {
        c.localPwd = v;
        hasChanged = true;
        localCredsChanged = true;
      }
    }
    // Routers indexing agents by ufrag must hear about credentials the SDP
    // layer set over the ones restart() generated.
    if (localCredsChanged) {
      _ev.emit('localparameters',
          [IceParameters(ufrag: c.localUfrag, pwd: c.localPwd)]);
    }

    if (opts.containsKey('remoteUfrag')) {
      final v = opts['remoteUfrag'];
      if (v != c.remoteUfrag && v is String && v.isNotEmpty) {
        c.remoteUfrag = v;
        hasChanged = true;
      }
    }
    if (opts.containsKey('remotePwd')) {
      final v = opts['remotePwd'];
      if (v != c.remotePwd && v is String && v.isNotEmpty) {
        c.remotePwd = v;
        hasChanged = true;
        // RFC 8863 §4: the PAC timer starts once the checks can start.
        if (c.pacStartedAt == 0) c.pacStartedAt = _now();
      }
    }

    if (opts.containsKey('remoteIceLite')) {
      final v = opts['remoteIceLite'] == true;
      if (v != c.remoteIceLite) {
        c.remoteIceLite = v;
        hasChanged = true;
        // A lite peer: we MUST be controlling (RFC 8445 §6.1.1).
        if (c.remoteIceLite && !c.controlling) {
          c.controlling = true;
          _recomputePairPriorities();
          _ev.emit('rolechange', ['controlling']);
        }
      }
    }

    if (opts.containsKey('state')) {
      final v = opts['state'];
      if (v != c.state && _iceStates.contains(v)) {
        final prev = c.state;
        c.state = v as String;
        hasChanged = true;
        _diagLog(() => 'ICE STATE $prev -> ${c.state}');
        _ev.emit('statechange', [c.state, prev]);
      }
    }

    if (opts.containsKey('gatheringState')) {
      final v = opts['gatheringState'];
      if (v != c.gatheringState && _gatheringStates.contains(v)) {
        final prev = c.gatheringState;
        c.gatheringState = v as String;
        hasChanged = true;
        _ev.emit('gatheringstatechange', [c.gatheringState, prev]);
      }
    }

    if (opts['closed'] == true && !c.closed) {
      c.closed = true;
      hasChanged = true;
    }

    if (opts.containsKey('add_local_candidate')) {
      final cand = opts['add_local_candidate'] as IceAgentCandidate?;
      if (cand != null &&
          _localUsable(cand) &&
          _findLocalCandidate(cand.ip, cand.port, cand.protocol) == null) {
        c.localCandidates.add(cand);
        hasChanged = true;
        // Trickle (RFC 8838): announce as found. Vanilla: batched until
        // gathering completes (cascade 2.1).
        if (c.trickle) _ev.emit('candidate', [_maskForSignaling(cand)]);
        _formPairsForNewLocal(cand);
      }
    }

    if (opts.containsKey('add_remote_candidate')) {
      final cand = opts['add_remote_candidate'] as IceAgentCandidate?;
      if (cand == null) {
        if (!c.remoteCandidatesEnded) {
          c.remoteCandidatesEnded = true;
          hasChanged = true;
        }
      } else if (isMdnsHost(cand.ip)) {
        // A ".local" name is never a literal address: resolved (or dropped)
        // before pair formation, so pair keys never hold hostnames.
        _handleMdnsRemoteCandidate(cand);
      } else if (_findRemoteCandidate(cand.ip, cand.port) == null) {
        c.remoteCandidates.add(cand);
        hasChanged = true;
        final pairsBefore = c.checkList.length;
        _formPairsForNewRemote(cand);
        // A candidate trickled in after 'failed' (the peer had not ended
        // its candidates, RFC 8838 §8): reopen for the new pairs, as Chrome
        // does - 'failed' used to latch, and a late path was never used.
        if (c.state == 'failed' &&
            c.mode != 'lite' &&
            c.checkList.length > pairsBefore) {
          c.reopenAfterFailed = true;
        }
      } else {
        // A SIGNALLED CANDIDATE OUTRANKS A DISCOVERED ONE: a peer-reflexive
        // entry learned from a check that beat the signalling adopts the
        // signalled type, foundation and priority, in place (pairs point at
        // it) - getRemoteCandidates omits prflx, and the peer's priority
        // must reach its pairs (RFC 8445 §6.1.2.3).
        final known = _findRemoteCandidate(cand.ip, cand.port)!;
        if (known.type == 'prflx' &&
            cand.type.isNotEmpty &&
            cand.type != 'prflx') {
          known.type = cand.type;
          known.foundation = cand.foundation;
          known.priority = cand.priority;
          if (cand.relatedAddress != null) {
            known.relatedAddress = cand.relatedAddress;
          }
          if (cand.relatedPort != null) known.relatedPort = cand.relatedPort;
          _recomputePairPriorities();
          hasChanged = true;
        }
      }
    }

    if (opts.containsKey('pair_validated')) {
      final p = opts['pair_validated'] as IcePair?;
      if (p != null) {
        hasChanged = true;
        if (!c.validList.contains(p)) c.validList.add(p);
        _ev.emit('paircheck', [p, true]);
      }
    }

    if (opts.containsKey('pair_failed')) {
      final p = opts['pair_failed'] as IcePair?;
      if (p != null) {
        hasChanged = true;
        _ev.emit('paircheck', [p, false]);
      }
    }

    if (opts['pair_triggered'] != null && opts['pair_triggered'] != false) {
      hasChanged = true;
    }
    if (opts['pair_tick'] == true) hasChanged = true;

    if (opts.containsKey('selectedPair')) {
      final v = opts['selectedPair'] as IcePair?;
      if (!identical(v, c.selectedPair)) {
        final prev = c.selectedPair;
        c.selectedPair = v;
        hasChanged = true;
        if (v != null) {
          final sock = _getSocketForLocalCandidate(v.local);
          if (sock != null && v.local.turnClient == null) {
            c.primarySocket = sock;
          }
          _ev.emit('selectedpair', [v, prev]);
        }
      }
    }

    if (opts.containsKey('primarySocket')) {
      final v = opts['primarySocket'] as IceSocket?;
      if (!identical(v, c.primarySocket)) {
        c.primarySocket = v;
        hasChanged = true;
      }
    }
    if (opts.containsKey('externalSocket')) {
      c.externalSocket = opts['externalSocket'] as IceSocket?;
      hasChanged = true;
    }
    if (opts.containsKey('externalSocket6')) {
      c.externalSocket6 = opts['externalSocket6'] as IceSocket?;
      hasChanged = true;
    }

    /* ---------- Phase 2: reactive cascades ---------- */

    if (!hasChanged) return;
    final next = <String, Object?>{};

    // 2.1 - Gathering complete: vanilla emits the batch in priority order,
    // both end with the null terminator.
    if (c.gatheringState == 'complete' && !c.endOfCandidatesEmitted) {
      c.endOfCandidatesEmitted = true;
      if (!c.trickle) {
        final batch = c.localCandidates.where(_localUsable).toList();
        _sortByPriorityDesc(batch, (x) => x.priority);
        for (final b in batch) {
          _ev.emit('candidate', [_maskForSignaling(b)]);
        }
      }
      _ev.emit('candidate', [null]);
    }

    // 2.0 - A remote candidate after 'failed' formed new pairs: leave
    // 'failed' so the scheduler starts again ('disconnected' if a path
    // once worked).
    if (c.reopenAfterFailed) {
      c.reopenAfterFailed = false;
      if (c.state == 'failed' && !c.closed) {
        setContext({'state': c.hasBeenWritable ? 'disconnected' : 'checking'});
        return;
      }
    }

    // 2.2 - Full: start the check scheduler once there are credentials and
    // a pair. It runs for the life of the session (keepalives ARE checks).
    if (c.mode != 'lite' &&
        c.pingTimer == null &&
        c.state != 'failed' &&
        c.remoteUfrag != null &&
        c.remotePwd != null &&
        c.checkList.isNotEmpty &&
        !c.closed) {
      _schedulePingTick(0);
    }

    // 2.5 - The selected pair.
    if (!c.closed) {
      var best = c.selectedPair;
      if (c.mode == 'lite' && best != null) {
        // LITE FOLLOWS THE PATH THE PEER IS USING: the controlling peer
        // moves with USE-CANDIDATE on another pair and the old one goes
        // quiet. Switch to a receiving pair nominated after the selected
        // one's last nomination; while the selected pair still receives,
        // only to a higher-priority one. The nomination-order guard keeps a
        // backup ping on an old pair from pulling us back.
        final now = _now();
        final sel = best;
        final selReceiving = (now - sel.requestReceivedAt) < _liteReceivingMs;
        for (final p in c.validList) {
          if (identical(p, sel) || !p.valid || !p.nominated) continue;
          if ((now - p.requestReceivedAt) >= _liteReceivingMs) continue;
          if (p.nominatedAt <= sel.nominatedAt) continue;
          if (selReceiving) {
            if (p.priority > best!.priority) best = p;
          } else if (identical(best, sel) ||
              p.nominatedAt > best!.nominatedAt) {
            best = p;
          }
        }
      } else if (c.mode == 'lite') {
        for (final p in c.validList) {
          if (!p.valid || !p.nominated) continue;
          if (best == null || p.priority > best.priority) best = p;
        }
      } else {
        best = _fullSelect(_now()) ?? c.selectedPair;
      }
      if (best != null && !identical(best, c.selectedPair)) {
        next['selectedPair'] = best;
        // Restart complete: the new pair takes over send().
        if (c.previousPair != null) {
          c.previousPair = null;
          _releaseRetiredRelays(best);
        }
      }
    }

    // 2.6 - The connection state.
    if (c.mode == 'lite') {
      // 'disconnected' is the liveness verdict (the pair stays selected);
      // overriding it here undid every set_context({state:'disconnected'}).
      if (c.selectedPair != null &&
          c.state != 'connected' &&
          c.state != 'disconnected' &&
          c.state != 'failed' &&
          c.state != 'closed') {
        next['state'] = 'connected';
      }
    } else if (!next.containsKey('state') &&
        !next.containsKey('selectedPair')) {
      // Not in the pass that selects a pair: 'connected' is the cue the SDP
      // layer starts DTLS on, synchronously - with no selected pair yet its
      // first flight was dropped and waited out a 1 s retransmission.
      final st = _computeFullState(c.selectedPair);
      if (st != null && st != c.state) next['state'] = st;
    }

    // 2.8b - Lite passive liveness. Gated on liteLivenessActive, not the
    // timer handle (null during a tick).
    if (c.selectedPair != null &&
        !c.liteLivenessActive &&
        c.mode == 'lite' &&
        !c.closed) {
      _initiateLiteLiveness();
    }

    // 2.9 - Terminal close.
    if (c.closed && c.state != 'closed') {
      _teardown();
      next['state'] = 'closed';
    }

    if (next.isNotEmpty) setContext(next);
  }

  /* ========================= Candidate lookup ========================= */

  // protocol: a UDP and a TCP candidate on one ip:port are two candidates.
  IceAgentCandidate? _findLocalCandidate(String ip, int port,
      [String? protocol]) {
    for (final c in context.localCandidates) {
      if (c.ip == ip &&
          c.port == port &&
          (protocol == null || c.protocol == protocol)) {
        return c;
      }
    }
    return null;
  }

  IceAgentCandidate? _findRemoteCandidate(String ip, int port,
      [String? protocol]) {
    for (final c in context.remoteCandidates) {
      if (c.ip == ip &&
          c.port == port &&
          (protocol == null || c.protocol == protocol)) {
        return c;
      }
    }
    return null;
  }

  void _recomputePairPriorities() {
    final c = context;
    for (final p in c.checkList) {
      p.priority = computePairPriority(
          c.controlling, p.local.priority, p.remote.priority);
    }
    _sortByPriorityDesc(c.checkList, (p) => p.priority);
    // A pair pruned under its old priority that now outranks the selected
    // one is worth checking again - pruning only drops dominated pairs.
    final sel = c.selectedPair;
    for (final p in c.checkList) {
      if (!p.pruned || (sel != null && p.priority <= sel.priority)) continue;
      p.pruned = false;
      if (p.writeState == 'timeout' && !p.errorFailed) p.writeState = 'init';
    }
  }

  void _formPairsForNewLocal(IceAgentCandidate local) {
    for (final r in List.of(context.remoteCandidates)) {
      _tryMakePair(local, r);
    }
  }

  void _formPairsForNewRemote(IceAgentCandidate remote) {
    for (final l in List.of(context.localCandidates)) {
      _tryMakePair(l, remote);
    }
  }

  /* ========================= mDNS candidates ========================= */
  // draft-ietf-mmusic-mdns-ice-candidates: the rest of the agent only ever
  // sees resolved IPs.

  void _withMdns(void Function(Object? err, IceMdnsHandle? handle) cb) {
    final m = context.mdns;
    if (m.handle != null) return cb(null, m.handle);
    if (m.acquiring != null) {
      m.acquiring!.add(cb);
      return;
    }
    m.acquiring = [cb];
    final acquire = m.acquire;
    void settle(Object? err, IceMdnsHandle? handle) {
      final waiters = m.acquiring ?? const [];
      m.acquiring = null;
      if (err == null && !context.closed) {
        m.handle = handle;
      } else if (err == null && context.closed) {
        try {
          handle?.release();
        } catch (_) {}
      }
      for (final w in waiters) {
        w(err, m.handle);
      }
    }

    if (acquire == null) {
      settle(StateError('mDNS is not available (no IceMdnsOptions.acquire)'),
          null);
    } else {
      acquire(settle);
    }
  }

  // Inbound ".local": ignored under 'relay' (draft §3.2 step 2) and in lite
  // (it learns the peer's address from its checks); dropped with a
  // candidateerror when resolution is off or the name is not one UUID label
  // (a hostile peer must not aim our checks at "printer.local").
  void _handleMdnsRemoteCandidate(IceAgentCandidate cand) {
    final c = context;
    if (c.phasePolicy == 'relay') return;
    if (c.mode == 'lite') return;
    if (!c.mdns.resolve) {
      _ev.emit('candidateerror', [
        IceCandidateError(
            'mdns',
            StateError('Dropped ".local" remote candidate - mDNS resolution '
                'is not enabled on this agent (pass mdns options).'),
            address: cand.ip)
      ]);
      return;
    }
    if (!isResolvableMdnsCandidate(cand.ip)) {
      _ev.emit('candidateerror', [
        IceCandidateError(
            'mdns',
            StateError('Dropped ".local" remote candidate - not a single UUID '
                'label (draft-ietf-mmusic-mdns-ice-candidates §3.1/§3.2): '
                '${cand.ip}'),
            address: cand.ip)
      ]);
      return;
    }
    c.mdns.pendingResolves++;
    _withMdns((err, handle) {
      if (err != null || c.closed || handle == null) {
        return _finishMdnsResolve(cand, err, null);
      }
      handle.resolve(cand.ip, (err2, ip) {
        if (c.closed) return _finishMdnsResolve(cand, err2, null);
        _finishMdnsResolve(cand, err2, ip);
      });
    });
  }

  void _finishMdnsResolve(IceAgentCandidate cand, Object? err, String? ip) {
    context.mdns.pendingResolves--;
    if (context.closed) return;
    if (err != null || ip == null) {
      if (err != null) {
        _ev.emit('candidateerror',
            [IceCandidateError('mdns', err, address: cand.ip)]);
      }
      // That resolution may have been all that kept 'checking' alive.
      _maybeFailAfterMdns();
      return;
    }
    setContext({
      'add_remote_candidate': cand.copyWith(ip: ip, mdnsName: cand.ip),
    });
  }

  void _maybeFailAfterMdns() {
    if (context.mdns.pendingResolves > 0) return;
    if (context.mode == 'lite') return;
    setContext({'pair_tick': true});
  }

  // The copy handed to signaling. Internal state keeps real IPs.
  //  - 'relay' policy: a relay candidate's raddr is its host base - RFC
  //    9429 §3.5.3 forbids exposing it "indirectly ... via raddr/rport".
  //  - mDNS registration: host ip -> its ".local" name; srflx/relay raddr
  //    scrubbed (it would leak the concealed host IP; JSEP §5.2.1).
  IceAgentCandidate _maskForSignaling(IceAgentCandidate c) {
    final ra = c.relatedAddress;
    if (context.phasePolicy == 'relay' &&
        ra != null &&
        ra.isNotEmpty &&
        ra != '0.0.0.0' &&
        ra != '::') {
      return c.copyWith(
          relatedAddress: ra.contains(':') ? '::' : '0.0.0.0', relatedPort: 9);
    }
    if (!context.mdns.register) return c;
    if (c.mdnsName != null) return c.copyWith(ip: c.mdnsName);
    if ((c.type == 'srflx' || c.type == 'relay') &&
        ra != null &&
        ra.isNotEmpty) {
      return c.copyWith(
          relatedAddress: ra.contains(':') ? '::' : '0.0.0.0', relatedPort: 9);
    }
    return c;
  }

  /* ========================= Pair formation ========================= */

  IcePair? _tryMakePair(IceAgentCandidate local, IceAgentCandidate remote) {
    // Only candidates the current phase permits are paired (RFC 9429
    // §3.5.3, W3C 4.2.5).
    if (!_localUsable(local)) return null;
    if (local.component != remote.component) return null;
    if (local.protocol != remote.protocol) return null;
    // RFC 8445 §6.1.2.2: same address family.
    if (addressFamilyOf(local.ip) != addressFamilyOf(remote.ip)) return null;
    if (_findPair(local, remote) != null) return null;
    final pair = IcePair(
        local,
        remote,
        computePairPriority(
            context.controlling, local.priority, remote.priority),
        context.mode == 'lite' ? 'frozen' : 'waiting');
    _insertPairSorted(pair);
    return pair;
  }

  void _insertPairSorted(IcePair pair) {
    final l = context.checkList;
    var lo = 0, hi = l.length;
    while (lo < hi) {
      final mid = (lo + hi) >> 1;
      if (l[mid].priority < pair.priority) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    l.insert(lo, pair);
  }

  IcePair? _findPair(IceAgentCandidate local, IceAgentCandidate remote) {
    for (final p in context.checkList) {
      if (p.local.ip == local.ip &&
          p.local.port == local.port &&
          p.remote.ip == remote.ip &&
          p.remote.port == remote.port) {
        return p;
      }
    }
    return null;
  }

  /* =================== Candidate policy (per phase) =================== */
  // RFC 9429 §3.5.3 / §4.1.18, W3C "set a configuration": a new policy or
  // server list takes effect at the next gathering phase; kept candidates
  // are announced and paired only if the phase's policy allows them.

  bool _localUsable(IceAgentCandidate? c) {
    if (c == null || c.retired) return false;
    if (context.phasePolicy != 'relay') return true;
    // 'relay': relay candidates and the prflx ones learned through a relay.
    return c.type == 'relay' || c.turnClient != null;
  }

  Set<String> _configuredTurnKeys() {
    final keys = <String>{};
    for (final s in context.iceServers) {
      for (final u in s.urls) {
        final p = parseIceServerUri(u);
        if (p != null && p.isTurn) keys.add('${p.host}:${p.port}');
      }
    }
    return keys;
  }

  // Start of a gathering phase: latch the policy, retire the relay
  // candidates of TURN servers no longer configured.
  void _beginPhase() {
    final c = context;
    c.phasePending = false;
    c.phasePolicy = c.iceTransportPolicy;
    final turnKeys = _configuredTurnKeys();
    final retiredClients = <IceTurnClient>[];
    for (final l in c.localCandidates) {
      if (l.turnKey != null && !turnKeys.contains(l.turnKey)) {
        l.retired = true;
        if (l.turnClient != null) retiredClients.add(l.turnClient!);
      }
    }
    // ... and the peer-reflexive candidates learned through those relays.
    for (final l in c.localCandidates) {
      if (l.turnClient != null && retiredClients.contains(l.turnClient)) {
        l.retired = true;
      }
    }
    // Pairs formed between restart() and gather() the phase forbids.
    c.checkList = c.checkList.where((p) => _localUsable(p.local)).toList();
    c.validList = c.validList.where((p) => _localUsable(p.local)).toList();
    _releaseRetiredRelays(c.selectedPair);
  }

  // Close the allocations of retired relays no pair in use relies on (the
  // previous pair keeps its own until a new one is selected).
  void _releaseRetiredRelays(IcePair? inUse) {
    final c = context;
    final keep = <IceTurnClient>[];
    for (final p in [inUse, c.previousPair, c.selectedPair]) {
      final t = p?.local.turnClient;
      if (t != null) keep.add(t);
    }
    final drop = <String>{};
    for (final l in c.localCandidates) {
      if (l.retired && l.turnKey != null && !keep.contains(l.turnClient)) {
        drop.add(l.turnKey!);
      }
    }
    if (drop.isEmpty) return;
    final closing = [
      for (final k in drop)
        if (c.turnClients[k] != null) c.turnClients[k]!
    ];
    c.localCandidates = c.localCandidates
        .where((l) =>
            !(l.turnKey != null && drop.contains(l.turnKey)) &&
            !(l.turnClient != null && closing.contains(l.turnClient)))
        .toList();
    for (final k in drop) {
      final client = c.turnClients.remove(k);
      for (final pk in c.turnPermissions.keys.toList()) {
        if (!pk.startsWith('$k|')) continue;
        c.turnPermissions.remove(pk)?.timer?.cancel();
      }
      try {
        client?.close();
      } catch (_) {}
    }
  }

  /* ============================ Gathering ============================ */

  void _startGathering() {
    final c = context;
    if (c.gatheringHost) return;
    c.gatheringHost = true;
    if (c.phasePending) _beginPhase();
    setContext({'gatheringState': 'gathering'});

    // Re-gather after a restart (RFC 8445 §9): kept candidates are announced
    // again for the new session (add_local_candidate's dedup would swallow
    // them). Vanilla re-emits the batch at 'complete' anyway.
    if (c.reEmitOnGather) {
      c.reEmitOnGather = false;
      if (c.trickle) {
        final existing = c.localCandidates.where(_localUsable).toList();
        _sortByPriorityDesc(existing, (x) => x.priority);
        for (final e in existing) {
          _ev.emit('candidate', [_maskForSignaling(e)]);
        }
      }
    }

    final stunServers = <(String, StunUri)>[];
    final turnServers = <IceTurnServerConfig>[];
    for (final srv in c.iceServers) {
      for (final u in srv.urls) {
        final p = parseIceServerUri(u);
        if (p == null) {
          // A mistyped URI used to vanish without a word.
          _ev.emit('candidateerror', [
            IceCandidateError(
                'config',
                FormatException('Malformed ICE server URI - expected '
                    'stun:/stuns:/turn:/turns: followed by a host: $u'),
                server: u)
          ]);
          continue;
        }
        if (p.isTurn) {
          turnServers.add(IceTurnServerConfig(
              u, p, srv.username ?? '', srv.credential ?? '', srv));
        } else {
          stunServers.add((u, p));
        }
      }
    }

    final relayOnly = c.phasePolicy == 'relay';
    // ICE-Lite: host candidates only (RFC 8445 §6.1.1).
    final liteMode = c.mode == 'lite';

    _gatherHostCandidates(() {
      c.gatheringHost = false;
      if (!liteMode && !relayOnly) {
        // srflx from each host base (RFC 8445 §5.1.1.1).
        final bases = _collectGatheringBases();
        for (final s in stunServers) {
          for (final b in bases) {
            c.gatheringSrflx++;
            _gatherSrflxCandidate(s.$1, s.$2, b, () {
              c.gatheringSrflx--;
              _checkGatheringComplete();
            });
          }
        }
        if (c.portmap.enabled) {
          for (final b in bases) {
            c.gatheringPortmap++;
            _gatherPortmapCandidate(b, () {
              c.gatheringPortmap--;
              _checkGatheringComplete();
            });
          }
        }
      }
      if (!liteMode) {
        for (final t in turnServers) {
          c.gatheringRelay++;
          _gatherRelayCandidate(t, () {
            c.gatheringRelay--;
            _checkGatheringComplete();
          });
        }
      }
      _checkGatheringComplete();
    });
  }

  // Distinct sockets on non-loopback, non-link-local bases: one Binding per
  // base and STUN server.
  List<IceSocket> _collectGatheringBases() {
    final bases = <IceSocket>[];
    final seen = <String>{};
    for (final sock in context.sockets.values) {
      IceSocketAddress a;
      try {
        a = sock.address();
      } catch (_) {
        continue;
      }
      if (a.address == '127.0.0.1' || a.address == '::1') continue;
      if (a.address.startsWith('169.254.')) continue;
      if (seen.add('${a.address}:${a.port}')) bases.add(sock);
    }
    return bases;
  }

  void _checkGatheringComplete() {
    final c = context;
    if (c.closed) return;
    if (c.gatheringState != 'gathering') return;
    if (c.gatheringHost) return;
    if (c.gatheringMdnsReg > 0) return;
    if (c.gatheringSrflx > 0) return;
    if (c.gatheringRelay > 0) return;
    if (c.gatheringPortmap > 0) return;
    setContext({'gatheringState': 'complete'});
  }

  /* ---------- Port-mapping candidates ---------- */
  // The gateway forwards the base's own port; the external address is an
  // srflx candidate with its own foundation ('portmap' as the server).
  // done() is always called exactly once.

  void _gatherPortmapCandidate(IceSocket baseSock, void Function() done) {
    var finished = false;
    void finish() {
      if (finished) return;
      finished = true;
      done();
    }

    IceSocketAddress baseAddr;
    try {
      baseAddr = baseSock.address();
    } catch (_) {
      return finish();
    }
    final family = (baseAddr.family == 'IPv6' || baseAddr.address.contains(':'))
        ? 'IPv6'
        : 'IPv4';
    _withPortmap((err, handle) {
      if (err != null || context.closed || handle == null) {
        if (err != null) _reportPortmapErrorOnce(err, baseAddr.address);
        return finish();
      }
      handle.mapPort(baseAddr.port, family, (err2, mapping) {
        if (context.closed) return finish();
        if (err2 != null || mapping == null) {
          final e = err2 ?? StateError('no mapping');
          // CGNAT / no gateway kill the source: reported once. Per-base
          // errors are reported per base.
          if (e is PortMapException &&
              (e.code == 'EPORTMAPCGNAT' || e.code == 'EPORTMAPRELEASED')) {
            _reportPortmapErrorOnce(e, baseAddr.address);
          } else {
            _ev.emit('candidateerror',
                [IceCandidateError('portmap', e, base: baseAddr.address)]);
          }
          return finish();
        }
        context.portmap.mappedPorts.add((baseAddr.port, family));
        setContext({
          'add_local_candidate': IceAgentCandidate(
            foundation:
                computeFoundation('srflx', baseAddr.address, 'udp', 'portmap'),
            component: _componentRtp,
            protocol: 'udp',
            priority: computeCandidatePriority(
                'srflx', _localPreferenceDefault, _componentRtp),
            ip: mapping.externalIp,
            port: mapping.externalPort,
            type: 'srflx',
            relatedAddress: baseAddr.address,
            relatedPort: baseAddr.port,
            base: IceCandidateBase(baseAddr.address, baseAddr.port, family),
            via: mapping.via,
            socket: baseSock,
          ),
        });
        finish();
      });
    });
  }

  void _withPortmap(void Function(Object? err, IcePortMapHandle? h) cb) {
    final p = context.portmap;
    if (p.handle != null) return cb(null, p.handle);
    if (p.acquiring != null) {
      p.acquiring!.add(cb);
      return;
    }
    p.acquiring = [cb];
    void settle(Object? err, IcePortMapHandle? handle) {
      final waiters = p.acquiring ?? const [];
      p.acquiring = null;
      if (err == null && !context.closed) {
        p.handle = handle;
      } else if (err == null && context.closed) {
        try {
          handle?.release();
        } catch (_) {}
      }
      for (final w in waiters) {
        w(err, p.handle);
      }
    }

    final acquire = p.acquire;
    if (acquire == null) {
      settle(
          StateError(
              'port mapping is not available (no IcePortMappingOptions.acquire)'),
          null);
    } else {
      acquire(settle);
    }
  }

  void _reportPortmapErrorOnce(Object err, String? baseIp) {
    if (context.portmap.errorOnce) return;
    context.portmap.errorOnce = true;
    _ev.emit(
        'candidateerror', [IceCandidateError('portmap', err, base: baseIp)]);
  }

  /* ---------- Host candidates ---------- */

  void _gatherHostCandidates(void Function() done) {
    final c = context;
    // Shared socket(s): the only host candidates; announcedAddresses
    // override the bound IPs/ports (cloud/NAT, 0.0.0.0 binds).
    if (c.externalSocket != null || c.externalSocket6 != null) {
      final announced = c.announcedAddresses;
      if (announced != null && announced.isNotEmpty) {
        for (final a in announced) {
          if (a.ip.isEmpty) continue;
          final family = a.ip.contains(':') ? 'IPv6' : 'IPv4';
          final sock = family == 'IPv6' ? c.externalSocket6 : c.externalSocket;
          if (sock == null) continue;
          IceSocketAddress sa;
          try {
            sa = sock.address();
          } catch (_) {
            continue;
          }
          final port = (a.port != null && a.port != 0) ? a.port! : sa.port;
          _addHostFromBoundSocket(sock, IceSocketAddress(a.ip, port, family));
        }
        // The same addresses over TCP, where a carrier is given.
        for (final a in announced) {
          if (a.ip.isEmpty) continue;
          final family = a.ip.contains(':') ? 'IPv6' : 'IPv4';
          final ts = family == 'IPv6' ? c.tcpSocket6 : c.tcpSocket;
          if (ts == null) continue;
          IceSocketAddress ta;
          try {
            ta = ts.address();
          } catch (_) {
            continue;
          }
          final port =
              (a.tcpPort != null && a.tcpPort != 0) ? a.tcpPort! : ta.port;
          _addTcpPassiveHost(ts, IceSocketAddress(a.ip, port, family));
        }
      } else {
        for (final s in [c.externalSocket, c.externalSocket6]) {
          if (s == null) continue;
          _addHostFromBoundSocket(s, s.address());
        }
        for (final ts in [c.tcpSocket, c.tcpSocket6]) {
          if (ts == null) continue;
          IceSocketAddress ta;
          try {
            ta = ts.address();
          } catch (_) {
            continue;
          }
          _addTcpPassiveHost(ts, ta);
        }
      }
      done();
      return;
    }

    // Re-gather: skip addresses we hold a socket for (re-binding made a
    // duplicate host candidate and leaked the old socket); new interfaces
    // (the network change a restart is for) still get fresh sockets.
    final alreadyBound = <String>{};
    for (final s in c.sockets.values) {
      try {
        alreadyBound.add(s.address().address);
      } catch (_) {}
    }
    // A socket from a 'relay' phase (a TURN base) has no host candidate;
    // under 'all' it gets one now.
    for (final s in c.sockets.values.toList()) {
      IceSocketAddress ba;
      try {
        ba = s.address();
      } catch (_) {
        continue;
      }
      _addHostFromBoundSocket(s, ba);
    }

    _listInterfaces().then((ifaces) {
      if (c.closed) return done();
      final addrs = <(String, String)>[];
      for (final a in ifaces) {
        if (a.internal && !c.includeLoopback) continue;
        if (alreadyBound.contains(a.address)) continue;
        if (!a.v4) {
          if (!c.ipv6) continue;
          final l = a.address.toLowerCase();
          if (l.startsWith('fe80')) continue; // link-local, RFC 8445 §5.1.1.1
          if (l.startsWith('100::')) continue; // discard prefix
        } else if (a.address.startsWith('169.254.')) {
          continue; // IPv4 link-local (RFC 3927)
        }
        addrs.add((a.address, a.v4 ? 'IPv4' : 'IPv6'));
      }
      if (addrs.isEmpty) return done();
      var pending = addrs.length;
      for (final (ip, family) in addrs) {
        _bindUdpSocket(ip, family, (sock, bound) {
          if (sock != null && bound != null) {
            _addHostFromBoundSocket(sock, bound);
          }
          if (--pending == 0) done();
        });
      }
    }, onError: (Object _) => done());
  }

  // RFC 6544 passive TCP host: "connect to me here". The carrier is the
  // caller's - not kept in context.sockets, never closed here.
  void _addTcpPassiveHost(IceSocket ts, IceSocketAddress addr) {
    if (context.phasePolicy == 'relay') return;
    setContext({
      'add_local_candidate': IceAgentCandidate(
        foundation: computeFoundation('host', addr.address, 'tcp', ''),
        component: _componentRtp,
        protocol: 'tcp',
        priority: computeCandidatePriority(
            'host', _tcpPassiveLocalPreference, _componentRtp),
        ip: addr.address,
        port: addr.port,
        type: 'host',
        tcpType: 'passive',
        base: IceCandidateBase(addr.address, addr.port, addr.family),
        socket: ts,
      ),
    });
  }

  void _addHostFromBoundSocket(IceSocket sock, IceSocketAddress bound) {
    final c = context;
    final key = '${bound.family}:${bound.address}:${bound.port}';
    if (c.sockets[key] == null) {
      c.sockets[key] = sock;
      c.primarySocket ??= sock;
    } else if (_findLocalCandidate(bound.address, bound.port, 'udp') != null) {
      return; // known socket, its host candidate held
    }
    // 'relay': the socket is bound (TURN base) but its host candidate is
    // not exposed; a later 'all' phase gives it one.
    if (c.phasePolicy == 'relay') return;

    final cand = IceAgentCandidate(
      foundation: computeFoundation('host', bound.address, 'udp', ''),
      component: _componentRtp,
      protocol: 'udp',
      priority: computeCandidatePriority(
          'host', _localPreferenceDefault, _componentRtp),
      ip: bound.address,
      port: bound.port,
      type: 'host',
      base: IceCandidateBase(bound.address, bound.port, bound.family),
      socket: sock,
    );

    // mDNS concealment: registered BEFORE the candidate is added, so its
    // first emission already carries the name; the counter holds
    // 'complete' (and the null terminator) meanwhile. Loopback and
    // link-local have nothing to conceal.
    final a = bound.address;
    final concealable = c.mdns.register &&
        a != '127.0.0.1' &&
        a != '::1' &&
        !a.startsWith('169.254.') &&
        !a.toLowerCase().startsWith('fe80:');
    if (!concealable) {
      setContext({'add_local_candidate': cand});
      return;
    }
    c.gatheringMdnsReg++;
    _withMdns((err, handle) {
      void add(String? name) {
        if (name != null) {
          cand.mdnsName = name;
          c.mdns.registeredIps.add(cand.ip);
        }
        setContext({'add_local_candidate': cand});
        c.gatheringMdnsReg--;
        _checkGatheringComplete();
      }

      // Best-effort privacy: on failure, report and fall back to the plain
      // candidate rather than lose connectivity.
      if (err != null || c.closed || handle == null) {
        if (err != null) {
          _ev.emit(
              'candidateerror', [IceCandidateError('mdns', err, address: a)]);
        }
        return add(null);
      }
      handle.register(cand.ip, (err2, name) {
        if (err2 != null) {
          _ev.emit(
              'candidateerror', [IceCandidateError('mdns', err2, address: a)]);
          return add(null);
        }
        add(name);
      });
    });
  }

  void _emitError(Object err) {
    // Node would throw an unhandled 'error' out of a socket callback; here
    // it reaches 'error' listeners only.
    if (_ev.listenerCount('error') > 0) _ev.emit('error', [err]);
  }

  // A bind that fails (EADDRNOTAVAIL: a tentative IPv6 address, one gone
  // since the listing) ends this address's attempt - it used to leave the
  // count above 0 and gathering stuck at 'gathering' (RFC 8838 §4).
  void _bindUdpSocket(String ip, String family,
      void Function(IceSocket? sock, IceSocketAddress? bound) cb) {
    IceSocket? sock;
    Future<IceSocket> f;
    try {
      f = _bindSocket(ip, family, (data, rinfo) {
        final s = sock;
        if (s != null) _onSocketMessage(data, rinfo, s);
      }, (err) {
        _diagLog(() => 'SOCKET ERROR on $ip - $err');
        _emitError(err);
      }, context.socketBufferSize);
    } catch (e) {
      _emitError(e);
      cb(null, null);
      return;
    }
    f.then((s) {
      // Bound after close(): teardown already ran and would never close it.
      if (context.closed) {
        try {
          s.close();
        } catch (_) {}
        cb(null, null);
        return;
      }
      sock = s;
      IceSocketAddress bound;
      try {
        bound = s.address();
      } catch (_) {
        cb(null, null);
        return;
      }
      _diagLog(() => 'SOCKET BOUND ${bound.address}:${bound.port}');
      cb(s, IceSocketAddress(bound.address, bound.port, family));
    }, onError: (Object e) {
      _diagLog(() => 'SOCKET BIND FAILED $ip - $e');
      _emitError(e);
      cb(null, null);
    });
  }

  /* ---------- Server-reflexive candidates ---------- */
  // RFC 8445 §5.1.1.1: from EACH host base - a multi-homed host may have a
  // different mapping per base.

  void _gatherSrflxCandidate(
      String uri, StunUri server, IceSocket? sock, void Function() done) {
    if (sock == null) return done();
    IceSocketAddress baseAddr;
    try {
      baseAddr = sock.address();
    } catch (_) {
      return done();
    }
    final sockFamily = baseAddr.family.isNotEmpty
        ? baseAddr.family
        : (baseAddr.address.contains(':') ? 'IPv6' : 'IPv4');
    final encoded = encodeMessage(
        method: StunMethod.binding, cls: StunClass.request, fingerprint: true);
    final txHex = _txIdHex(encoded.transactionId);

    // Declared before finish() reads it: finish can run before the timer is
    // armed (a literal resolves at once; an IPv4 server on an IPv6 base
    // fails there and then). In the JavaScript that read hit the temporal
    // dead zone: a ReferenceError out of gather() and gathering stuck.
    Timer? timer;
    var finished = false;
    void finish(Object? err, StunAddress? info) {
      if (finished) return;
      finished = true;
      context.pendingTransactions.remove(txHex);
      if (timer != null) {
        timer.cancel();
        context.gatherTimers.remove(timer);
      }
      if (context.closed) return;
      if (err == null && info != null) {
        setContext({
          'add_local_candidate': IceAgentCandidate(
            foundation: computeFoundation('srflx', baseAddr.address, 'udp',
                '${server.host}:${server.port}'),
            component: _componentRtp,
            protocol: 'udp',
            priority: computeCandidatePriority(
                'srflx', _localPreferenceDefault, _componentRtp),
            ip: info.ip,
            port: info.port,
            type: 'srflx',
            relatedAddress: baseAddr.address,
            relatedPort: baseAddr.port,
            base: IceCandidateBase(baseAddr.address, baseAddr.port, sockFamily),
            socket: sock,
          ),
        });
      } else if (err != null) {
        _ev.emit('candidateerror', [
          IceCandidateError('srflx', err,
              server: uri, base: baseAddr.address, port: baseAddr.port)
        ]);
      }
      done();
    }

    context.pendingTransactions[txHex] =
        IcePendingTransaction('gather-srflx', (msg, rinfo, err) {
      final mapped = msg.getAttribute(StunAttr.xorMappedAddress) ??
          msg.getAttribute(StunAttr.mappedAddress);
      if (mapped is StunAddress) {
        finish(null, mapped);
      } else {
        finish(StateError('No mapped address in STUN response'), null);
      }
    });

    _resolveHost(server.host, sockFamily, (resolved) {
      if (context.closed) return finish(StateError('agent closed'), null);
      if (resolved == null) {
        return finish(StateError('DNS resolve failed'), null);
      }
      final resolvedFamily = resolved.contains(':') ? 'IPv6' : 'IPv4';
      if (resolvedFamily != sockFamily) {
        return finish(
            StateError('STUN server family mismatch '
                '($resolvedFamily != $sockFamily)'),
            null);
      }
      try {
        sock.send(encoded.buf, server.port != 0 ? server.port : 3478, resolved,
            (e) => finish(e, null));
      } catch (e) {
        finish(e, null);
      }
    });

    if (!finished) {
      timer = Timer(const Duration(milliseconds: _gatherSrflxTimeoutMs),
          () => finish(StateError('STUN timeout'), null));
      context.gatherTimers.add(timer);
    }
  }

  /* ---------- Relay (TURN) candidates ---------- */

  void _gatherRelayCandidate(IceTurnServerConfig server, void Function() done) {
    final c = context;
    final primary = c.primarySocket;
    if (primary == null) return done();
    // Re-gather: a live client for this server already exists - its relay
    // candidate was re-announced; allocating again would hold two
    // allocations and orphan the one the previous pair may still use.
    final key = '${server.parsed.host}:${server.parsed.port}';
    if (c.turnClients[key] != null) return done();
    IceSocketAddress baseAddr;
    try {
      baseAddr = primary.address();
    } catch (_) {
      return done();
    }

    var finished = false;
    Timer? timer;
    IceTurnClient? client;
    void finish(Object? err, StunAddress? relay) {
      if (finished) return;
      finished = true;
      if (timer != null) {
        timer.cancel();
        c.gatherTimers.remove(timer);
      }
      // LEAK FIX: a client that failed (or outlived the agent) was never
      // closed nor stored where teardown could reach it.
      if ((err != null || c.closed) && client != null) {
        try {
          client!.close();
        } catch (_) {}
      }
      if (c.closed) return;
      if (err == null && relay != null && client != null) {
        c.turnClients[key] = client!;
        setContext({
          'add_local_candidate': IceAgentCandidate(
            foundation: computeFoundation('relay', relay.ip, 'udp', key),
            component: _componentRtp,
            protocol: 'udp',
            priority: computeCandidatePriority(
                'relay', _localPreferenceDefault, _componentRtp),
            ip: relay.ip,
            port: relay.port,
            type: 'relay',
            relatedAddress: baseAddr.address,
            relatedPort: baseAddr.port,
            base: IceCandidateBase(
                relay.ip, relay.port, addressFamilyOf(relay.ip)),
            turnClient: client,
            turnKey: key,
          ),
        });
      } else if (err != null) {
        // With the local address and port, as srflx: W3C 4.8.2 maps them
        // onto the error event's address/port.
        _ev.emit('candidateerror', [
          IceCandidateError('relay', err,
              server: server.uri, base: baseAddr.address, port: baseAddr.port)
        ]);
      }
      done();
    }

    timer = Timer(const Duration(milliseconds: _gatherRelayTimeoutMs),
        () => finish(StateError('TURN timeout'), null));
    c.gatherTimers.add(timer);

    () async {
      try {
        final t = client = _turnFactory(server);
        t.onData = (ip, port, data) {
          if (c.closed) return;
          _onTurnRelayedData(data, ip, port, t);
        };
        await t.connect();
        if (c.closed) return finish(StateError('agent closed'), null);
        final relay = await t.allocate(lifetime: 600);
        if (c.closed) return finish(StateError('agent closed'), null);
        finish(null, relay);
      } catch (e) {
        finish(e, null);
      }
    }();
  }

  /* ========================= Ingress / demux ========================= */

  void _onSocketMessage(Uint8List buf, IceRemoteInfo rinfo, IceSocket sock) {
    if (context.closed) return;
    final kind = demux(buf);
    if (kind == PacketKind.stun) {
      _handleStunMessage(buf, rinfo, sock, null);
    } else {
      // Full: data on the selected pair keeps it receiving (libwebrtc
      // counts any packet, not only checks).
      final sp = context.selectedPair;
      if (sp != null &&
          context.mode != 'lite' &&
          sp.remote.port == rinfo.port &&
          sp.remote.ip == rinfo.address) {
        sp.lastReceivedAt = _now();
      }
      _ev.emit('packet', [buf, rinfo, kind]);
    }
  }

  // (The JavaScript normalises a relayed Uint8Array into a Buffer here -
  // consumers called readUInt16BE on it; Dart has one byte type.)
  void _onTurnRelayedData(
      Uint8List buf, String peerIp, int peerPort, IceTurnClient turn) {
    if (context.closed) return;
    final kind = demux(buf);
    final rinfo = IceRemoteInfo(peerIp, peerPort, size: buf.length);
    if (kind == PacketKind.stun) {
      _handleStunMessage(buf, rinfo, null, turn);
    } else {
      final sp = context.selectedPair;
      if (sp != null &&
          context.mode != 'lite' &&
          sp.remote.port == peerPort &&
          sp.remote.ip == peerIp) {
        sp.lastReceivedAt = _now();
      }
      _ev.emit('packet', [buf, rinfo, kind]);
    }
  }

  // Short-term keys (RFC 8489 §9.1.1), once per password value.
  String? _localKeyPwd, _remoteKeyPwd;
  Uint8List? _localKeyV, _remoteKeyV;
  Uint8List? _localKey() {
    if (context.localPwd != _localKeyPwd) {
      _localKeyPwd = context.localPwd;
      _localKeyV =
          _localKeyPwd == null ? null : computeShortTermKey(_localKeyPwd!);
    }
    return _localKeyV;
  }

  Uint8List? _remoteKey() {
    if (context.remotePwd != _remoteKeyPwd) {
      _remoteKeyPwd = context.remotePwd;
      _remoteKeyV =
          _remoteKeyPwd == null ? null : computeShortTermKey(_remoteKeyPwd!);
    }
    return _remoteKeyV;
  }

  void _handleStunMessage(Uint8List buf, IceRemoteInfo rinfo, IceSocket? sock,
      IceTurnClient? turn) {
    final msg = decodeMessage(buf);
    if (msg == null) {
      _diagLog(() => 'stun-rx DECODE FAILED from $rinfo len=${buf.length}');
      return;
    }
    final txHex = _txIdHex(msg.transactionId);

    // 1. A response to one of ours.
    final pending = context.pendingTransactions[txHex];
    if (pending != null) {
      final isCheck = pending.kind == 'check' || pending.kind == 'consent';
      if (msg.cls == StunClass.success) {
        // RFC 8445 §7.2.5.1: a response with bad integrity is dropped.
        if (isCheck && context.remotePwd != null) {
          if (!verifyStunIntegrity(buf, msg, _remoteKey())) return;
        }
        pending.callback(msg, rinfo, null);
        return;
      }
      if (msg.cls == StunClass.error) {
        // 401/438/487 MUST carry MESSAGE-INTEGRITY (RFC 8489 §6.3.4): an
        // off-path 487 must not make us swap roles.
        final ec = msg.getAttribute(StunAttr.errorCode);
        final code = ec is StunErrorValue ? ec.code : null;
        final requireMI = isCheck &&
            context.remotePwd != null &&
            (code == 401 || code == 438 || code == 487);
        if (requireMI && !verifyStunIntegrity(buf, msg, _remoteKey())) return;
        pending.callback(msg, rinfo, StateError('STUN error response'));
        return;
      }
    }

    // 2. The peer's connectivity check.
    if (msg.method == StunMethod.binding && msg.cls == StunClass.request) {
      _handleBindingRequest(buf, msg, rinfo, sock, turn);
      return;
    }
    _diagLog(() => 'stun UNHANDLED from $rinfo method=${msg.method} '
        'cls=${msg.cls}');
  }

  /* =============== Full ICE: the check scheduler (libwebrtc) ===============
   * One timer drives everything for the life of the session: which pair to
   * check next, each pair's working state, the selected pair, pruning and
   * the connection state. It wakes every 48 ms while nothing works well and
   * every 250 ms otherwise; each wake-up sends at most one check. */

  void _schedulePingTick(int ms) {
    final c = context;
    if (c.closed || c.mode == 'lite') return;
    c.pingTimer?.cancel();
    c.pingDueAt = _now() + ms;
    c.pingTimer = Timer(Duration(milliseconds: ms), _pingTick);
  }

  // Something worth checking at once: bring the next wake-up forward -
  // still paced at one check per 48 ms.
  void _requestPingSoon() {
    final c = context;
    if (c.pingTimer == null || c.closed) return;
    final t = _now();
    final due = c.lastPingAt + _pingWeakMs - t;
    final d = due < 0 ? 0 : due;
    if (c.pingDueAt - t > d) _schedulePingTick(d);
  }

  static bool _isActive(IcePair p) =>
      p.writeState != 'timeout' && !p.errorFailed;
  static bool _readyToSend(IcePair p) =>
      p.writeState == 'writable' || p.writeState == 'unreliable';
  static bool _isWeakPair(IcePair p) =>
      !(p.writeState == 'writable' && p.receiving);
  bool _channelWeak() {
    final s = context.selectedPair;
    return s == null || _isWeakPair(s);
  }

  // libwebrtc Connection::UpdateState.
  void _updatePairState(IcePair p, int t) {
    if (p.lastReceivedAt != 0) {
      final r = (t - p.lastReceivedAt) < _receivingTimeoutMs;
      if (r != p.receiving) {
        p.receiving = r;
        p.receivingChangedAt = t;
      }
    }
    if (p.writeState == 'writable') {
      // TooManyFailures (5 checks, the 5th older than an RTT) AND
      // TooLongWithoutResponse (5 s).
      if (p.unanswered >= _unwritableMinChecks &&
          t > p.unansweredFifthAt + p.rttEstMs &&
          t > p.unansweredFirstAt + _unwritableTimeoutMs) {
        p.writeState = 'unreliable';
      }
    }
    if ((p.writeState == 'unreliable' || p.writeState == 'init') &&
        p.unanswered > 0 &&
        t > p.unansweredFirstAt + _inactiveTimeoutMs) {
      p.writeState = 'timeout';
      p.state = 'failed';
    }
  }

  // The comparator (libwebrtc BasicIceController): > 0 when a is better.
  static const _writeRank = {
    'writable': 0,
    'unreliable': 1,
    'init': 2,
    'timeout': 3
  };
  int _compareStates(IcePair a, IcePair b, int t) {
    final aw = a.writeState == 'writable', bw = b.writeState == 'writable';
    if (aw != bw) return aw ? 1 : -1;
    final ra = _writeRank[a.writeState]!, rb = _writeRank[b.writeState]!;
    if (ra != rb) return ra < rb ? 1 : -1;
    // Receiving counts once it has held a second on both - one late
    // keepalive must not flip the selection back and forth.
    if (a.receiving != b.receiving) {
      final th = t - _receivingSwitchDelayMs;
      if (a.receivingChangedAt <= th && b.receivingChangedAt <= th) {
        return a.receiving ? 1 : -1;
      }
    }
    return 0;
  }

  static int _compareCandidates(IcePair a, IcePair b) {
    if (a.priority != b.priority) return a.priority > b.priority ? 1 : -1;
    if (a.pruned != b.pruned) return a.pruned ? -1 : 1;
    return 0;
  }

  int _comparePairs(IcePair a, IcePair b, int t) {
    final c = _compareStates(a, b, t);
    if (c != 0) return c;
    // Controlled: what the peer nominated outranks what it did not.
    if (!context.controlling && a.peerNominated != b.peerNominated) {
      return a.peerNominated ? 1 : -1;
    }
    return _compareCandidates(a, b);
  }

  // The pair to select now, or null to keep the current one (libwebrtc
  // SortAndSwitchConnection / ShouldSwitchConnection). Both roles select
  // among working pairs; the controlled side ranks nominated ones higher.
  IcePair? _fullSelect(int t) {
    final sel = context.selectedPair;
    IcePair? top;
    for (final p in context.checkList) {
      if (!_readyToSend(p)) continue;
      if (top == null) {
        top = p;
        continue;
      }
      final c = _comparePairs(p, top, t);
      if (c > 0 || (c == 0 && p.rttEstMs < top.rttEstMs)) top = p;
    }
    if (top == null || identical(top, sel)) return null;
    if (sel == null) return top;
    final c = _comparePairs(top, sel, t);
    if (c > 0) return top;
    if (c < 0) return null;
    return top.rttEstMs <= sel.rttEstMs - _minRttImprovementMs ? top : null;
  }

  // A pair's network: the local interface it leaves from.
  static String _networkOf(IceAgentCandidate c) {
    final b = c.base?.ip;
    if (b != null && b.isNotEmpty) return b;
    final r = c.relatedAddress;
    if (r != null && r.isNotEmpty) return r;
    return c.ip;
  }

  // Once the selected pair works and receives, stop checking the pairs it
  // dominates on the same network (libwebrtc PruneConnections; controlled
  // side once nominated).
  void _fullPrune() {
    final sel = context.selectedPair;
    if (sel == null || _isWeakPair(sel)) return;
    if (!context.controlling && !sel.nominated) return;
    final net = _networkOf(sel.local);
    for (final p in context.checkList) {
      if (identical(p, sel) || p.pruned) continue;
      if (_networkOf(p.local) != net) continue;
      if (_compareCandidates(sel, p) < 0) continue;
      p.pruned = true;
      p.writeState = 'timeout';
    }
  }

  // The connection state from the pairs (ComputeIceTransportState).
  // 'failed' stays until a restart: the router drops its routes on it and
  // the SDP layer restarts - a quiet recovery would reach neither.
  String? _computeFullState(IcePair? sel) {
    final c = context;
    if (c.mode == 'lite' || c.closed) return null;
    if (c.state == 'failed' || c.state == 'closed') return null;
    if (c.remotePwd == null) return null;
    if (c.checkList.isEmpty) return _pairlessState();
    if (!c.checkList.any(_isActive)) {
      return c.mdns.pendingResolves > 0 ? null : 'failed';
    }
    // Restart in progress: the previous pair still carries media
    // (RFC 8445 §9.3.2).
    if (c.previousPair != null && sel == null) return null;
    if (sel != null && sel.writeState == 'writable') {
      c.hasBeenWritable = true;
      return 'connected';
    }
    if (c.hasBeenWritable) return 'disconnected';
    return 'checking';
  }

  // A session without a pair (W3C RTCIceTransportState 'failed': gathering
  // done, end-of-candidates received, and zero local candidates or the PAC
  // timer expired, RFC 8863 §4). It used to stay 'new' forever.
  String? _pairlessState() {
    final c = context;
    if (c.gatheringState != 'complete' || !c.remoteCandidatesEnded) return null;
    if (c.mdns.pendingResolves > 0) return null;
    if (c.localCandidates.any(_localUsable)) {
      final start = c.pacStartedAt != 0 ? c.pacStartedAt : _now();
      final left = start + _pacTimeoutMs - _now();
      if (left > 0) {
        c.pacTimer ??= Timer(Duration(milliseconds: left), () {
          c.pacTimer = null;
          if (!c.closed) setContext({'pair_tick': true});
        });
        return null;
      }
    }
    return 'failed';
  }

  int _writableInterval(IcePair p, int t) {
    if (p.pingsSent < _minPingsAtWeak) return _pingWeakMs;
    final missing =
        p.unanswered > 0 && (t - p.unansweredFirstAt) > 2 * p.rttEstMs;
    final stable = p.rttSamples > _rttRatio + 1 && !missing;
    return stable ? _pingStableWritableMs : _pingUnstableWritableMs;
  }

  bool _pastWritableInterval(IcePair p, int t) =>
      t >= p.lastPingSent + _writableInterval(p, t);

  bool _isPingable(IcePair p, bool weak, int t) {
    if (p.errorFailed) return false;
    // While nothing works well every pair - dead or pruned - is worth
    // another try.
    if (weak) return true;
    if (!identical(p, context.selectedPair) && p.writeState == 'writable') {
      // A working backup: checked slowly.
      return p.rttSamples == 0 || t >= p.lastResponseAt + _pingBackupMs;
    }
    return _isActive(p);
  }

  // libwebrtc FindNextPingableConnection.
  IcePair? _nextPingPair(int t, bool weak) {
    final list = context.checkList;
    final sel = context.selectedPair;
    // 1. The selected pair's keepalive, when due.
    if (sel != null &&
        sel.writeState == 'writable' &&
        _pastWritableInterval(sel, t)) {
      return sel;
    }
    // 2. Channel weak: the working pair checked longest ago.
    if (weak) {
      IcePair? w;
      for (final p in list) {
        if (identical(p, sel) ||
            p.writeState != 'writable' ||
            !_pastWritableInterval(p, t)) {
          continue;
        }
        if (w == null || p.lastPingSent < w.lastPingSent) w = p;
      }
      if (w != null) return w;
    }
    // 3. Triggered: a pair not working yet that the peer just checked.
    IcePair? trig;
    for (final p in list) {
      if (p.writeState == 'writable' || !_isPingable(p, weak, t)) continue;
      if (p.requestReceivedAt <= p.lastPingSent) continue;
      if (trig == null || p.requestReceivedAt < trig.requestReceivedAt) {
        trig = p;
      }
    }
    if (trig != null) return trig;
    // 4. Never-checked first, then checked longest ago; ties by priority.
    IcePair? best;
    for (final p in list) {
      if (!_isPingable(p, weak, t)) continue;
      if (p.writeState == 'writable' && !_pastWritableInterval(p, t)) continue;
      if (best == null || p.lastPingSent < best.lastPingSent) best = p;
    }
    return best;
  }

  void _pingTick() {
    final c = context;
    c.pingTimer = null;
    if (c.closed || c.mode == 'lite' || c.state == 'failed') return;
    final t = _now();
    final list = c.checkList;
    for (final p in list) {
      _updatePairState(p, t);
    }
    // Forget checks nobody answered within 60 s (swept once a second).
    if (t - c.lastTxSweepAt >= 1000) {
      c.lastTxSweepAt = t;
      c.pendingTransactions.removeWhere(
          (_, e) => e.kind == 'check' && t - e.sentAt > _responseTimeoutMs);
    }
    // Selection and state through the cascades (2.5 / 2.6).
    setContext({'pair_tick': true});
    if (c.closed || c.state == 'failed') return;
    _fullPrune();

    final weak = _channelWeak();
    if (c.remoteUfrag != null && c.remotePwd != null) {
      final p = _nextPingPair(t, weak);
      if (p != null) _sendPing(p, t);
    }
    var interval = weak ? _pingWeakMs : _pingStrongMs;
    if (!weak) {
      for (final p in c.checkList) {
        if (_isActive(p) && p.pingsSent < _minPingsAtWeak) {
          interval = _pingWeakMs;
          break;
        }
      }
    }
    _schedulePingTick(
        interval < _checkReceivingMs ? interval : _checkReceivingMs);
  }

  // USE-CANDIDATE (controlling), libwebrtc's semi-aggressive nomination: on
  // every check of the selected pair and of any pair that would beat it. A
  // lite peer follows our nomination alone: only the selected, working pair.
  bool _useCandidateFor(IcePair pair) {
    final sel = context.selectedPair;
    if (context.remoteIceLite) {
      return identical(pair, sel) && pair.writeState == 'writable';
    }
    if (identical(pair, sel)) return true;
    return sel == null ||
        sel.writeState != 'writable' ||
        _compareCandidates(sel, pair) < 0;
  }

  void _sendPing(IcePair pair, int t) {
    final c = context;
    if (c.closed) return;
    if (c.remoteUfrag == null || c.remotePwd == null) return;
    final sock = _getSocketForLocalCandidate(pair.local);
    if (sock == null && pair.local.turnClient == null) {
      pair.errorFailed = true;
      pair.state = 'failed';
      pair.writeState = 'timeout';
      setContext({'pair_failed': pair});
      return;
    }
    // USERNAME "<remote-ufrag>:<local-ufrag>" (RFC 8445 §7.2.2); PRIORITY
    // what our prflx candidate would be (§7.2.1).
    final controlling = c.controlling;
    final useCandidate = controlling && _useCandidateFor(pair);
    final encoded = encodeMessage(
      method: StunMethod.binding,
      cls: StunClass.request,
      attributes: [
        StunAttribute(StunAttr.username, '${c.remoteUfrag}:${c.localUfrag}'),
        StunAttribute(
            StunAttr.priority,
            computeCandidatePriority(
                'prflx', _localPreferenceDefault, pair.local.component)),
        StunAttribute(
            controlling ? StunAttr.iceControlling : StunAttr.iceControlled,
            c.tieBreaker),
        if (useCandidate) const StunAttribute(StunAttr.useCandidate, true),
      ],
      key: _remoteKey(),
      fingerprint: true,
    );
    final txHex = _txIdHex(encoded.transactionId);
    late final IcePendingTransaction entry;
    entry = IcePendingTransaction('check', (msg, rinfo, err) {
      c.pendingTransactions.remove(txHex);
      _onPingResponse(pair, entry, msg, rinfo, err);
    },
        pair: pair,
        sentAt: t,
        controlling: controlling,
        useCandidate: useCandidate);
    c.pendingTransactions[txHex] = entry;

    pair.checkControlling = controlling;
    if (identical(pair, c.selectedPair) && pair.writeState == 'writable') {
      pair.consentRequestsSent++;
    }
    pair.lastPingSent = t;
    pair.pingsSent++;
    if (pair.unanswered == 0) pair.unansweredFirstAt = t;
    pair.unanswered++;
    if (pair.unanswered == _unwritableMinChecks) pair.unansweredFifthAt = t;
    if (pair.state == 'frozen' || pair.state == 'waiting') {
      pair.state = 'in-progress';
    }
    c.lastPingAt = t;
    pair.requestsSent++;
    pair.bytesSent += encoded.buf.length;
    pair.packetsSent++;
    pair.lastPacketSentTimestamp = t;
    _sendStunToRemote(pair.local, pair.remote, encoded.buf);
  }

  // A response to one of our checks, on time or late (up to 60 s). True
  // when the pair started working.
  bool _markResponded(IcePair p, int t, int? rttMs) {
    final wasWritable = p.writeState == 'writable';
    p.writeState = 'writable';
    p.state = 'succeeded';
    p.valid = true;
    p.unanswered = 0;
    p.lastResponseAt = t;
    p.lastReceivedAt = t;
    if (!p.receiving) {
      p.receiving = true;
      p.receivingChangedAt = t;
    }
    if (rttMs != null) {
      final r = rttMs.clamp(_minRttMs, _maxRttMs).toDouble();
      p.rttEstMs = p.rttSamples == 0
          ? r
          : (_rttRatio * p.rttEstMs + r) / (_rttRatio + 1);
      p.rttSamples++;
    }
    return !wasWritable;
  }

  void _onPingResponse(IcePair pair, IcePendingTransaction entry,
      StunMessage msg, IceRemoteInfo rinfo, Object? err) {
    final c = context;
    if (c.closed) return;
    final t = _now();
    if (err != null) {
      // libwebrtc OnConnectionRequestErrorResponse: 487 take the other
      // role; 401/420/500 recoverable (the next check retries); anything
      // else - the pair is dead for good.
      final ec = msg.getAttribute(StunAttr.errorCode);
      final code = ec is StunErrorValue ? ec.code : null;
      if (code == 487) {
        _handleRoleConflictFromResponse(pair, entry.controlling);
        return;
      }
      if (code == 401 || code == 420 || code == 500) return;
      pair.errorFailed = true;
      pair.state = 'failed';
      pair.writeState = 'timeout';
      setContext({'pair_failed': pair});
      return;
    }

    final rttMs = t - entry.sentAt;
    pair.roundTripTime = rttMs / 1000;
    pair.totalRoundTripTime += rttMs / 1000;
    pair.rttMeasurements++;
    pair.responsesReceived++;
    pair.packetsReceived++;
    pair.bytesReceived += headerSize + msg.length;
    pair.lastPacketReceivedTimestamp = t;

    final mapped = msg.getAttribute(StunAttr.xorMappedAddress) ??
        msg.getAttribute(StunAttr.mappedAddress);
    if (mapped is! StunAddress) {
      pair.errorFailed = true;
      pair.state = 'failed';
      pair.writeState = 'timeout';
      setContext({'pair_failed': pair});
      return;
    }

    // RFC 8445 §7.2.5.3: the valid pair's local candidate is the one whose
    // address equals the mapped address; an unknown one is a new prflx
    // local candidate. Both pairs carry the same path: both are working.
    var validLocal = pair.local;
    if (mapped.ip != pair.local.ip || mapped.port != pair.local.port) {
      validLocal =
          _findLocalCandidate(mapped.ip, mapped.port, pair.local.protocol) ??
              _addPeerReflexiveLocal(mapped.ip, mapped.port, pair.local);
    }
    var validPair = pair;
    if (!identical(validLocal, pair.local)) {
      validPair = _findPair(validLocal, pair.remote) ??
          _tryMakePair(validLocal, pair.remote) ??
          pair;
    }
    var changed = _markResponded(pair, t, rttMs);
    if (!identical(validPair, pair)) {
      changed = _markResponded(validPair, t, rttMs) || changed;
    }
    // Nomination: our answered USE-CANDIDATE, or the peer's earlier one
    // (RFC 8445 §7.2.5.3.4).
    if (entry.useCandidate && !validPair.weNominated) {
      validPair.weNominated = true;
      changed = true;
    }
    if (pair.peerNominated && !validPair.peerNominated) {
      validPair.peerNominated = true;
      changed = true;
    }
    if ((validPair.weNominated || validPair.peerNominated) &&
        !validPair.nominated) {
      validPair.nominated = true;
      changed = true;
    }
    // Decide now rather than at the next tick; an answered keepalive
    // changes nothing.
    if (changed) setContext({'pair_validated': validPair});
  }

  /* ===================== Lite: passive liveness ===================== */
  // Consent (RFC 7675) is a sender's mechanism, which left lite with no
  // producer of 'disconnected' at all: a vanished peer stayed connected
  // forever. The full peer MUST keep checking the live pair (RFC 8445
  // §11), so their absence is the signal - observed, never transmitted.

  void _initiateLiteLiveness() {
    final c = context;
    if (c.liteLivenessActive) return;
    c.liteLivenessActive = true;
    // Never judge age against a zero from before the session existed.
    c.lastRequestReceivedAt = _now();
    _scheduleNextLiteLivenessTick();
  }

  void _scheduleNextLiteLivenessTick() {
    final c = context;
    if (c.closed) return;
    // Wake at the next threshold when it comes before the regular tick.
    var ms = _liteTick;
    final age = _now() - c.lastRequestReceivedAt;
    final int? next = age < _liteDisconnect
        ? _liteDisconnect
        : (age < _liteFailed ? _liteFailed : null);
    if (next != null && next - age > 0 && next - age < ms) ms = next - age;
    c.liteLivenessTimer = Timer(Duration(milliseconds: ms), _liteLivenessTick);
  }

  void _liteLivenessTick() {
    final c = context;
    c.liteLivenessTimer = null;
    if (c.closed || c.selectedPair == null) return;
    final age = _now() - c.lastRequestReceivedAt;
    _diagLog(() => 'lite-liveness age=${age}ms state=${c.state}');
    if (age >= _liteFailed) {
      // Terminal - liteLivenessActive stays set on purpose: clearing it
      // would let 2.8b start a new cycle, reseed the clock and erase the
      // evidence. Only teardown and restart clear it.
      setContext({'state': 'failed'});
      return;
    }
    if (age >= _liteDisconnect) {
      if (c.state == 'connected') setContext({'state': 'disconnected'});
    } else if (c.state == 'disconnected') {
      setContext({'state': 'connected'}); // a request arrived
    }
    _scheduleNextLiteLivenessTick();
  }

  /* ===================== Incoming connectivity checks ===================== */

  void _handleBindingRequest(Uint8List buf, StunMessage msg,
      IceRemoteInfo rinfo, IceSocket? sock, IceTurnClient? turn) {
    final c = context;
    if (c.closed) return;
    // A check on a candidate the phase forbids is dropped unanswered:
    // answering is using that candidate, and the response would expose it
    // (RFC 9429 §3.5.3).
    if (!_incomingLocalUsable(sock, turn)) {
      _diagLog(() => 'DROP binding-req from $rinfo - arrived on a candidate '
          'the ${c.phasePolicy} policy forbids');
      return;
    }
    if (c.localPwd == null) return;
    // No MESSAGE-INTEGRITY: 400, never a success (RFC 8445 §7.3, RFC 8489
    // §9.1.3) - else anyone who saw the ufrag could nominate their address.
    if (msg.integrityOffset == null) {
      _sendBindingError(msg, rinfo, sock, turn, 400, 'Bad Request');
      return;
    }
    if (!verifyStunIntegrity(buf, msg, _localKey())) {
      _diagLog(() => '401 binding-req from $rinfo - MESSAGE-INTEGRITY failed');
      _sendBindingError(msg, rinfo, sock, turn, 401, 'Unauthenticated');
      return;
    }
    // USERNAME "<our-ufrag>:<their-ufrag>".
    final username = msg.getAttribute(StunAttr.username);
    if (username is! String || !username.contains(':')) {
      _sendBindingError(msg, rinfo, sock, turn, 400, 'Bad Request');
      return;
    }
    if (username.substring(0, username.indexOf(':')) != c.localUfrag) {
      _sendBindingError(msg, rinfo, sock, turn, 401, 'Unauthenticated');
      return;
    }

    // Role conflict (RFC 8445 §7.3.1.1).
    final icControlling = msg.getAttribute(StunAttr.iceControlling);
    final icControlled = msg.getAttribute(StunAttr.iceControlled);
    if (c.controlling && icControlling is IceTiebreaker) {
      if (compareIceTieBreakers(c.tieBreaker, icControlling.raw) >= 0) {
        // Both controlling, ours larger: they switch.
        _sendBindingError(
            msg, rinfo, sock, turn, 487, 'Role Conflict', _localKey());
        return;
      }
      _diagLog(() => 'role conflict: both controlling, we LOSE');
      _switchRole(false);
    } else if (!c.controlling && icControlled is IceTiebreaker) {
      // Both controlled: the larger tie-breaker takes controlling; the
      // smaller answers 487 and keeps its role. (This was the other way
      // round: against an RFC peer both ended controlling and a second
      // conflict had to settle it.)
      if (compareIceTieBreakers(c.tieBreaker, icControlled.raw) < 0) {
        _sendBindingError(
            msg, rinfo, sock, turn, 487, 'Role Conflict', _localKey());
        return;
      }
      _diagLog(() => 'role conflict: both controlled, ours larger');
      _switchRole(true);
    }

    // The remote candidate - peer-reflexive if new.
    final inProtocol = rinfo.protocol == 'tcp' ? 'tcp' : 'udp';
    var remoteCand =
        _findRemoteCandidate(rinfo.address, rinfo.port, inProtocol);
    if (remoteCand == null) {
      final pa = msg.getAttribute(StunAttr.priority);
      final prio = (pa is int && pa != 0)
          ? pa
          : computeCandidatePriority(
              'prflx', _localPreferenceDefault, _componentRtp);
      remoteCand =
          _addPeerReflexiveRemote(rinfo.address, rinfo.port, prio, inProtocol);
    }

    var pair = _findPairByRemote(remoteCand, sock, turn);
    if (pair == null) {
      final local = _findLocalForIncoming(sock, turn);
      if (local != null) pair = _tryMakePair(local, remoteCand);
    }
    if (pair != null) {
      pair.requestsReceived++;
      pair.packetsReceived++;
      pair.bytesReceived += buf.length;
      pair.lastPacketReceivedTimestamp = _now();
      pair.requestReceivedAt = pair.lastPacketReceivedTimestamp;
    }
    // Lite-liveness evidence: any authenticated request, on any pair -
    // restricting it to the selected pair produced false disconnects
    // exactly when paths churn.
    c.lastRequestReceivedAt = _now();

    _sendBindingSuccess(msg, rinfo, sock, turn);
    if (pair == null) return;
    pair.responsesSent++;
    pair.packetsSent++;
    pair.bytesSent += 64; // approximate (header + XOR-MAPPED + MI + FP)
    pair.lastPacketSentTimestamp = _now();

    // RFC 8445 §8.2.1: USE-CANDIDATE - nominated by the peer.
    if (msg.has(StunAttr.useCandidate)) {
      pair.peerNominated = true;
      pair.nominatedAt = _now();
    }

    if (c.mode == 'lite') {
      // Lite never checks: an authenticated request makes the pair valid
      // (§6.1.1); it is selected only once nominated (§8.2.1).
      pair.valid = true;
      pair.state = 'succeeded';
      if (pair.peerNominated) pair.nominated = true;
      setContext({'pair_validated': pair});
      return;
    }

    // Full: the peer's check is evidence the path works toward us; a timed
    // out pair comes back to life (unless pruned or failed for good).
    pair.lastReceivedAt = _now();
    if (pair.writeState == 'timeout' && !pair.pruned && !pair.errorFailed) {
      pair.writeState = 'init';
      pair.state = 'in-progress';
    }
    if (pair.valid && pair.peerNominated && !pair.nominated) {
      pair.nominated = true;
      setContext({'pair_validated': pair});
      return;
    }
    // Triggered check (RFC 8445 §7.3.1.4): first in line, and soon.
    if (pair.writeState != 'writable') _requestPingSoon();
    setContext({'pair_triggered': pair});
  }

  void _sendBindingSuccess(StunMessage req, IceRemoteInfo rinfo,
      IceSocket? sock, IceTurnClient? turn) {
    final encoded = encodeMessage(
      method: StunMethod.binding,
      cls: StunClass.success,
      transactionId: req.transactionId,
      attributes: [
        StunAttribute(
            StunAttr.xorMappedAddress, StunAddress(rinfo.address, rinfo.port)),
      ],
      key: _localKey(),
      fingerprint: true,
    );
    _sendStunRaw(sock, turn, rinfo, encoded.buf);
  }

  // [key]: a 487 answers an authenticated request and is signed (RFC 8489
  // §9.1.3) - the peer drops an unsigned 487 as a possible spoof and would
  // never learn of the conflict. 400 / 401 go unsigned.
  void _sendBindingError(StunMessage req, IceRemoteInfo rinfo, IceSocket? sock,
      IceTurnClient? turn, int code, String reason,
      [Uint8List? key]) {
    final encoded = encodeMessage(
      method: StunMethod.binding,
      cls: StunClass.error,
      transactionId: req.transactionId,
      attributes: [
        StunAttribute(StunAttr.errorCode, StunErrorValue(code, reason))
      ],
      key: key,
      fingerprint: true,
    );
    _sendStunRaw(sock, turn, rinfo, encoded.buf);
  }

  // 487: take the role opposite to the one the CHECK claimed (RFC 8445
  // §7.2.5.1), not a flip of the current one - the role may have switched
  // since, and a 487 to the old check would flip it back into the conflict.
  void _handleRoleConflictFromResponse(IcePair pair, bool? sentRole) {
    final sent = sentRole ?? pair.checkControlling ?? context.controlling;
    _switchRole(!sent);
    _requestPingSoon();
  }

  void _switchRole(bool newControlling) {
    final c = context;
    if (c.controlling == newControlling) return;
    c.controlling = newControlling;
    _ev.emit('rolechange', [newControlling ? 'controlling' : 'controlled']);
    for (final p in c.checkList) {
      p.priority = computePairPriority(
          newControlling, p.local.priority, p.remote.priority);
    }
    _sortByPriorityDesc(c.checkList, (p) => p.priority);
  }

  /* ---------- Peer-reflexive candidates ---------- */

  IceAgentCandidate _addPeerReflexiveLocal(
      String ip, int port, IceAgentCandidate basedOn) {
    for (final l in context.localCandidates) {
      if (l.ip == ip && l.port == port && l.component == basedOn.component) {
        return l;
      }
    }
    final cand = IceAgentCandidate(
      foundation: computeFoundation('prflx', basedOn.ip, basedOn.protocol, ''),
      component: basedOn.component,
      protocol: basedOn.protocol,
      priority: computeCandidatePriority(
          'prflx', _localPreferenceDefault, basedOn.component),
      ip: ip,
      port: port,
      type: 'prflx',
      relatedAddress: basedOn.ip,
      relatedPort: basedOn.port,
      base: basedOn.base ??
          IceCandidateBase(
              basedOn.ip, basedOn.port, addressFamilyOf(basedOn.ip)),
      socket: basedOn.socket,
      turnClient: basedOn.turnClient,
    );
    setContext({'add_local_candidate': cand});
    return cand;
  }

  IceAgentCandidate _addPeerReflexiveRemote(
      String ip, int port, int priority, String protocol) {
    for (final r in context.remoteCandidates) {
      if (r.ip == ip && r.port == port && r.protocol == protocol) return r;
    }
    final cand = IceAgentCandidate(
      foundation: 'prflx:$protocol:$ip:$port', // unknown; unique
      component: _componentRtp,
      protocol: protocol,
      priority: priority,
      ip: ip,
      port: port,
      type: 'prflx',
      tcpType: protocol == 'tcp' ? 'active' : null, // it connected to us
    );
    setContext({'add_remote_candidate': cand});
    return cand;
  }

  /* ---------- Lookups ---------- */

  IcePair? _findPairByRemote(
      IceAgentCandidate remote, IceSocket? sock, IceTurnClient? turn) {
    for (final p in context.checkList) {
      if (!identical(p.remote, remote)) continue;
      if (sock != null && identical(p.local.socket, sock)) return p;
      if (turn != null && identical(p.local.turnClient, turn)) return p;
      if (sock == null && turn == null) return p;
    }
    return null;
  }

  IceAgentCandidate? _findLocalForIncoming(
      IceSocket? sock, IceTurnClient? turn) {
    final l = context.localCandidates;
    if (sock != null) {
      for (final c in l) {
        if (identical(c.socket, sock) && _localUsable(c)) return c;
      }
    }
    if (turn != null) {
      for (final c in l) {
        if (identical(c.turnClient, turn) && _localUsable(c)) return c;
      }
    }
    for (final c in l) {
      if (_localUsable(c)) return c;
    }
    return null;
  }

  // Did a packet arrive on a candidate the phase permits? On a TURN
  // client: that relay must be usable. On a socket: never under 'relay';
  // otherwise unless every candidate on it is forbidden (a socket without
  // candidates yet is answered).
  bool _incomingLocalUsable(IceSocket? sock, IceTurnClient? turn) {
    final l = context.localCandidates;
    if (turn != null) {
      for (final c in l) {
        if (identical(c.turnClient, turn)) return _localUsable(c);
      }
      return true;
    }
    if (context.phasePolicy == 'relay') return false;
    var any = false;
    for (final c in l) {
      if (!identical(c.socket, sock) || c.turnClient != null) continue;
      if (_localUsable(c)) return true;
      any = true;
    }
    return !any;
  }

  /* ---------- Sending ---------- */

  void _sendStunToRemote(
      IceAgentCandidate local, IceAgentCandidate remote, Uint8List buf) {
    try {
      final turn = local.turnClient;
      if (turn != null) {
        // A check through the relay needs the permission first, or the
        // server (coturn) drops it.
        _ensurePermission(local, remote.ip, remote.port, (err) {
          if (err != null || context.closed) return;
          try {
            final ch = turn.getChannelByPeer(remote.ip, remote.port);
            if (ch != null) {
              turn.sendChannel(ch, buf);
            } else {
              turn.send(remote.ip, remote.port, buf);
            }
          } catch (_) {}
        });
        return;
      }
      _getSocketForLocalCandidate(local)?.send(buf, remote.port, remote.ip);
    } catch (_) {
      // Fire-and-forget: the next check retries.
    }
  }

  void _sendStunRaw(IceSocket? sock, IceTurnClient? turn, IceRemoteInfo rinfo,
      Uint8List buf) {
    try {
      if (turn != null) {
        // RFC 8656 §10.2: a Send indication needs a permission for the peer.
        void doSend() {
          try {
            turn.send(rinfo.address, rinfo.port, buf);
          } catch (_) {}
        }

        final local = _findLocalForTurnClient(turn);
        if (local != null) {
          _ensurePermission(local, rinfo.address, rinfo.port, (err) {
            if (err != null || context.closed) return;
            doSend();
          });
        } else {
          doSend();
        }
        return;
      }
      sock?.send(buf, rinfo.port, rinfo.address);
    } catch (_) {}
  }

  IceAgentCandidate? _findLocalForTurnClient(IceTurnClient turn) {
    for (final c in context.localCandidates) {
      if (identical(c.turnClient, turn)) return c;
    }
    return null;
  }

  // The socket a local candidate sends from; null for one riding a TURN
  // client (the JavaScript returns the client itself there).
  IceSocket? _getSocketForLocalCandidate(IceAgentCandidate? cand) {
    if (cand == null) return context.primarySocket;
    if (cand.socket != null) return cand.socket;
    if (cand.turnClient != null) return null;
    final b = cand.base;
    final ip = b?.ip ?? cand.ip, port = b?.port ?? cand.port;
    final fam =
        (b != null && b.family.isNotEmpty) ? b.family : addressFamilyOf(ip);
    return context.sockets['$fam:$ip:$port'] ?? context.primarySocket;
  }

  void _resolveHost(
      String host, String? preferFamily, void Function(String?) cb) {
    // Literals answer at once (synchronously, as the JavaScript).
    if (RegExp(r'^\d+\.\d+\.\d+\.\d+$').hasMatch(host)) return cb(host);
    if (host.contains(':')) return cb(host);
    var fam = 0;
    if (preferFamily == 'IPv4') {
      fam = 4;
    } else if (preferFamily == 'IPv6') {
      fam = 6;
    } else if (!context.ipv6) {
      fam = 4;
    }
    _resolver(host, fam).then(cb, onError: (Object _) => cb(null));
  }

  /* ============================ Teardown ============================ */

  void _teardown() {
    final c = context;
    c.pacTimer?.cancel();
    c.pacTimer = null;
    c.pingTimer?.cancel();
    c.pingTimer = null;
    c.liteLivenessTimer?.cancel();
    c.liteLivenessTimer = null;
    c.liteLivenessActive = false;

    // mDNS: goodbye for our names, then drop the hold on the shared
    // responder. In-flight resolutions self-cancel on the closed flag.
    final mh = c.mdns.handle;
    if (mh != null) {
      for (final ip in c.mdns.registeredIps) {
        try {
          mh.unregister(ip);
        } catch (_) {}
      }
      c.mdns.registeredIps = [];
      try {
        mh.release();
      } catch (_) {}
      c.mdns.handle = null;
    }
    // Port mappings: remove ours, then drop the hold (a crash skips this -
    // which is why mappings carry a finite lease).
    final ph = c.portmap.handle;
    if (ph != null) {
      for (final (port, family) in c.portmap.mappedPorts) {
        try {
          ph.unmapPort(port, family);
        } catch (_) {}
      }
      c.portmap.mappedPorts = [];
      try {
        ph.release();
      } catch (_) {}
      c.portmap.handle = null;
    }

    for (final t in c.gatherTimers) {
      t.cancel();
    }
    c.gatherTimers.clear();
    c.pendingTransactions = {};
    for (final p in c.turnPermissions.values) {
      p.timer?.cancel();
    }
    c.turnPermissions = {};
    for (final t in c.turnClients.values) {
      try {
        t.close();
      } catch (_) {}
    }
    c.turnClients = {};
    // Shared sockets are the caller's.
    for (final s in c.sockets.values) {
      if (identical(s, c.externalSocket) || identical(s, c.externalSocket6)) {
        continue;
      }
      try {
        s.close();
      } catch (_) {}
    }
    c.sockets = {};
    c.primarySocket = null;
  }

  /* ============================ Media path ============================ */

  // HOT PATH: every RTP/RTCP/DTLS packet. A pair caches its socket, and a
  // relay pair its permission and channel.
  bool _sendViaPair(IcePair pair, Uint8List buf) {
    final local = pair.local, remote = pair.remote;
    final turn = local.turnClient;
    // Every candidate riding a TURN client - relay, and peer-reflexive
    // learned through one (the JavaScript sent those to the client's send()
    // with a dgram signature, garbling them).
    if (turn != null) {
      void sendNow() {
        try {
          final ch =
              pair._channel ?? turn.getChannelByPeer(remote.ip, remote.port);
          if (ch != null) {
            pair._channel ??= ch;
            turn.sendChannel(ch, buf);
          } else {
            turn.send(remote.ip, remote.port, buf);
          }
        } catch (_) {}
      }

      if (pair._permissionReady) {
        sendNow();
        return true;
      }
      _ensurePermission(local, remote.ip, remote.port, (err) {
        if (err != null) return;
        pair._permissionReady = true;
        sendNow();
      });
      return true;
    }
    var sock = pair._sock;
    if (sock == null) {
      sock = _getSocketForLocalCandidate(local);
      if (sock == null) return false;
      pair._sock = sock;
    }
    try {
      sock.send(buf, remote.port, remote.ip);
      return true;
    } catch (_) {
      return false;
    }
  }

  // TURN permissions (checks and media), refreshed before they expire. The
  // refresh is [force]d: in the JavaScript the 4-minute timer found the
  // permission still valid (60 s left > 5 s) and did nothing.
  void _ensurePermission(IceAgentCandidate localRelay, String ip, int port,
      void Function(Object? err)? cb,
      [bool force = false]) {
    final c = context;
    final permKey = '${localRelay.turnKey}|$ip';
    final existing = c.turnPermissions[permKey];
    final now = _now();
    if (existing != null && existing.expires > now + 5000 && !force) {
      cb?.call(null);
      return;
    }
    final client = localRelay.turnClient;
    if (client == null) {
      cb?.call(StateError('No TURN client'));
      return;
    }
    client.createPermission(ip, port, (err) {
      if (err != null) {
        cb?.call(err);
        return;
      }
      c.turnPermissions[permKey]?.timer?.cancel();
      final timer =
          Timer(const Duration(milliseconds: _turnPermissionRefreshMs), () {
        if (c.closed) return;
        _ensurePermission(localRelay, ip, port, null, true);
      });
      c.turnPermissions[permKey] =
          IceTurnPermission(now + _turnPermissionLifetimeMs, timer);
      cb?.call(null);
    });
  }

  /* ======================== External packet API ======================== */

  /// Feed a packet from a shared socket (or, with rinfo.protocol 'tcp', a
  /// TCP carrier): responses go back through the socket of the packet's
  /// family and transport. RFC 9443 demuxing is the caller's.
  void handlePacket(Uint8List msg, IceRemoteInfo rinfo) {
    final c = context;
    if (c.closed) return;
    final v6 = rinfo.family == 'IPv6';
    final sock = rinfo.protocol == 'tcp'
        ? (v6 ? c.tcpSocket6 : c.tcpSocket)
        : (v6 ? c.externalSocket6 : c.externalSocket);
    if (sock == null) return; // this family / transport not configured
    _onSocketMessage(msg, rinfo, sock);
  }

  /// Whether a packet from [rinfo] belongs to the selected pair, the
  /// previous one (during a restart) or any validated pair - a demuxer's
  /// fast path.
  bool hasValidatedPair(IceRemoteInfo rinfo) {
    final c = context;
    if (c.closed) return false;
    bool m(IcePair? p) =>
        p != null &&
        p.remote.ip == rinfo.address &&
        p.remote.port == rinfo.port;
    if (m(c.selectedPair) || m(c.previousPair)) return true;
    return c.validList.any(m);
  }

  /* ============================ Public API ============================ */

  void on(String event, Function listener) => _ev.on(event, listener);
  void once(String event, Function listener) => _ev.once(event, listener);
  void off(String event, Function listener) => _ev.off(event, listener);

  IceParameters get localParameters => IceParameters(
      ufrag: context.localUfrag,
      pwd: context.localPwd,
      iceLite: context.mode == 'lite');

  IceParameters? get remoteParameters => context.remoteUfrag == null
      ? null
      : IceParameters(
          ufrag: context.remoteUfrag,
          pwd: context.remotePwd,
          iceLite: context.remoteIceLite);

  /// Set the role explicitly - libwebrtc's per-negotiation policy (the
  /// offerer of each round is controlling): an RFC-pure peer drifted out of
  /// sync with Chrome after alternating renegotiations until both claimed
  /// controlled and every check 487'd. The tie-breaker stays the safety
  /// net. Idempotent.
  void setRole(bool controlling) => setContext({'controlling': controlling});

  void setLocalParameters({String? ufrag, String? pwd}) =>
      setContext({'localUfrag': ufrag, 'localPwd': pwd});

  void setRemoteParameters(
          {required String ufrag, required String pwd, bool iceLite = false}) =>
      setContext(
          {'remoteUfrag': ufrag, 'remotePwd': pwd, 'remoteIceLite': iceLite});

  /// Change the configuration for the NEXT gathering phase (RFC 9429
  /// §4.1.18): the current candidates, pairs and selected pair stay. Throws
  /// ArgumentError on an unknown policy.
  void setConfiguration(
      {String? iceTransportPolicy, List<IceServer>? iceServers}) {
    if (context.closed) return;
    if (iceTransportPolicy != null) {
      if (iceTransportPolicy != 'all' && iceTransportPolicy != 'relay') {
        throw ArgumentError('IceAgent.setConfiguration: invalid '
            'iceTransportPolicy "$iceTransportPolicy" (expected "all" or "relay")');
      }
      context.iceTransportPolicy = iceTransportPolicy;
    }
    if (iceServers != null) context.iceServers = List.of(iceServers);
  }

  /// The configured policy (next phase) and the current phase's.
  String get iceTransportPolicy => context.iceTransportPolicy;
  String get phasePolicy => context.phasePolicy;

  /// A remote candidate: an [IceCandidate] or its SDP string; null signals
  /// end-of-candidates.
  void addRemoteCandidate(Object? candOrString) {
    if (candOrString == null) {
      setContext({'add_remote_candidate': null});
      return;
    }
    final IceCandidate? cand = candOrString is String
        ? parseCandidate(candOrString)
        : candOrString as IceCandidate;
    // Object-form candidates bypass the parser's case canonicalisation;
    // pair formation compares against our lower-case locals.
    if (cand != null) {
      setContext({'add_remote_candidate': IceAgentCandidate.from(cand)});
    }
  }

  /// The local candidates as announced (masked for signaling).
  List<IceAgentCandidate> get localCandidates => context.localCandidates
      .where(_localUsable)
      .map(_maskForSignaling)
      .toList();
  List<IceAgentCandidate> get remoteCandidates =>
      List.of(context.remoteCandidates);
  IcePair? get selectedPair => context.selectedPair;
  String get state => context.state;
  String get gatheringState => context.gatheringState;
  String get role => context.controlling ? 'controlling' : 'controlled';

  /// Start gathering; idempotent while a pass runs.
  void gather() {
    if (context.closed) return;
    _startGathering();
  }

  /// Share [sock] instead of binding our own (IPv4 or IPv6 by its address).
  void useSocket(IceSocket sock) {
    try {
      final a = sock.address();
      final family = a.family.isNotEmpty
          ? a.family
          : (a.address.contains(':') ? 'IPv6' : 'IPv4');
      setContext(
          {family == 'IPv6' ? 'externalSocket6' : 'externalSocket': sock});
      _addHostFromBoundSocket(
          sock, IceSocketAddress(a.address, a.port, family));
    } catch (_) {}
  }

  /// Application data through the selected pair - during a restart, the
  /// previous one (RFC 8445 §9). False when there is no pair, after close
  /// (in Node, a send on the closed socket throws), or after consent
  /// expired (RFC 7675 §5.1: 'failed', or the pair timed out) - media used
  /// to keep flowing at full rate to a peer that stopped answering.
  bool send(Uint8List buf) {
    if (context.closed) return false;
    final pair = context.selectedPair ?? context.previousPair;
    if (pair == null) return false;
    if (context.state == 'failed' || pair.writeState == 'timeout') return false;
    return _sendViaPair(pair, buf);
  }

  /// ICE restart (RFC 8445 §9): new local credentials, check state reset.
  /// The old selected pair keeps carrying send() until the new session
  /// selects its own. The caller signals the returned credentials, calls
  /// setRemoteParameters with the peer's new ones, then gather(). Null when
  /// closed.
  IceParameters? restart() {
    final c = context;
    if (c.closed) return null;
    final ufrag = _randomUfrag(), pwd = _randomPwd();

    // In-flight checks used the old credentials and the pairs going away.
    c.pendingTransactions = {};
    c.pingTimer?.cancel();
    c.pingTimer = null;
    c.liteLivenessTimer?.cancel();
    c.liteLivenessTimer = null;
    c.liteLivenessActive = false;
    c.lastRequestReceivedAt = 0;
    // The PAC timer is the session's.
    c.pacTimer?.cancel();
    c.pacTimer = null;
    c.pacStartedAt = 0;

    // Sockets, TURN clients and permissions are kept.
    c.previousPair = c.selectedPair;
    c.selectedPair = null;
    c.checkList = [];
    c.validList = [];
    c.remoteCandidates = [];
    c.remoteCandidatesEnded = false;
    c.endOfCandidatesEmitted = false;
    // Local candidates are kept and announced again at the next gather(),
    // under the policy configured now.
    c.reEmitOnGather = true;
    c.phasePending = true;
    c.phasePolicy = c.iceTransportPolicy;
    c.gatheringHost = false;
    c.gatheringSrflx = 0;
    c.gatheringRelay = 0;

    c.remoteUfrag = null;
    c.remotePwd = null;
    c.remoteIceLite = false;
    _diagLog(() => 'RESTART: local creds rotated ${c.localUfrag} -> $ufrag');
    c.localUfrag = ufrag;
    c.localPwd = pwd;

    setContext({'gatheringState': 'new'});
    // Out of failed/disconnected: start from scratch ('checking', not
    // 'disconnected'). 'connected' over the old pair stays.
    if (c.state == 'failed' || c.state == 'disconnected') {
      c.hasBeenWritable = false;
      setContext({'state': 'new'});
    }
    final p = IceParameters(ufrag: ufrag, pwd: pwd);
    _ev.emit('restart', [p]);
    return p;
  }

  /// The peer moved to a new transport under the same credentials (a
  /// BUNDLE tag change): check from scratch against [remoteCandidates]
  /// (null: the current ones, their pairs re-checked), keeping our
  /// credentials, candidates and sockets. Not an ICE restart. The old pair
  /// looked working until consent ran out while the handshake went to a
  /// closed port; re-checking alone let the old transport's pair win again.
  void recheck([List<Object>? remoteCandidates]) {
    final c = context;
    if (c.closed) return;
    // In-flight checks belong to the old pairs.
    c.pendingTransactions.removeWhere((_, t) => t.kind == 'check');
    final lite = c.mode == 'lite';
    final replace = remoteCandidates != null;
    if (replace) {
      c.checkList = [];
      c.remoteCandidates = [];
      c.remoteCandidatesEnded = false;
    } else {
      for (final p in c.checkList) {
        p.state = lite ? 'frozen' : 'waiting';
        p.valid = false;
        p.nominated = false;
        p.peerNominated = false;
        p.weNominated = false;
        p.writeState = 'init';
        p.receiving = false;
        p.receivingChangedAt = 0;
        p.lastReceivedAt = 0;
        p.lastPingSent = 0;
        p.lastResponseAt = 0;
        p.pingsSent = 0;
        p.unanswered = 0;
        p.unansweredFirstAt = 0;
        p.unansweredFifthAt = 0;
        p.rttSamples = 0;
        p.pruned = false;
        p.errorFailed = false;
        p.requestReceivedAt = 0;
        p.nominatedAt = 0;
      }
    }
    c.validList = [];
    c.selectedPair = null;
    c.previousPair = null;
    c.hasBeenWritable = false;
    // Lite liveness stops as in restart(); left active, 2.8b would never
    // restart it and the new path would go unwatched.
    c.liteLivenessTimer?.cancel();
    c.liteLivenessTimer = null;
    c.liteLivenessActive = false;
    c.lastRequestReceivedAt = 0;
    if (c.state != 'new' && c.state != 'checking') {
      setContext({'state': 'checking'});
    }
    if (replace) {
      for (final r in remoteCandidates) {
        addRemoteCandidate(r);
      }
    }
    if (!lite && c.checkList.isNotEmpty) _schedulePingTick(0);
  }

  /// Close everything: sockets, timers, transactions. Terminal.
  void close() {
    if (context.closed) return;
    setContext({'closed': true});
  }
}
