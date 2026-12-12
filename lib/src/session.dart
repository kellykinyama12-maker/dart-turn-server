// Port of src/session.js: the STUN/TURN protocol state machine of one
// 5-tuple, server side (authentication, nonces, allocations, permissions,
// channels, hooks) and client side (transactions, retransmission, 401/438
// retries, response integrity, auto-refresh).
//
// It is transport-free: bytes come in through [Session.message] and go out
// through the 'message' event; the Socket layer (Phase 3) binds relay ports
// and moves data. Events are named as in the JavaScript, with the same
// arguments (see the README of turn-server for the hook contracts).

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:crypto/crypto.dart' as crypto;

import 'events.dart';
import 'peer_policy.dart';
import 'wire.dart';

int _now() => clock.now().millisecondsSinceEpoch;

/// An error carrying the STUN error code a response should use.
class StunCodeException implements Exception {
  final int stunCode;
  final String message;
  const StunCodeException(this.stunCode, [this.message = '']);
  @override
  String toString() =>
      'StunCodeException($stunCode${message.isEmpty ? '' : ': $message'})';
}

// RFC 8489 §9.2 nonce cookie: "obMatJos2" + base64 of the 24 security
// feature bits ("Password algorithms" is the most significant).
const _nonceCookie = 'obMatJos2';
const _base64 =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/// The security features of an RFC 8489 nonce, or null for one without the
/// cookie (an RFC 5389 server's).
({bool passwordAlgorithms, bool usernameAnonymity})? nonceSecurityFeatures(
    Object? nonce) {
  if (nonce is! String ||
      nonce.length < 13 ||
      nonce.substring(0, 9) != _nonceCookie) {
    return null;
  }
  var bits = 0;
  for (var i = 9; i < 13; i++) {
    final v = _base64.indexOf(nonce[i]);
    if (v < 0) return null;
    bits = bits * 64 + v;
  }
  return (
    passwordAlgorithms: bits & 0x800000 != 0,
    usernameAnonymity: bits & 0x400000 != 0,
  );
}

/// This server's cookie: "Password algorithms" set (every 401 and 438
/// carries PASSWORD-ALGORITHMS, RFC 8489 §9.2.4).
const serverNonceCookie = '${_nonceCookie}gAAA';

String _nonceMac(List<int> key, String timestamp, String scope) =>
    crypto.Hmac(crypto.sha1, key)
        .convert(utf8.encode(timestamp + scope))
        .toString()
        .substring(0, 16);

/// RFC 8489 §9.2 structured nonce: cookie, hex(unix seconds) ":" 16 hex
/// digits of HMAC-SHA1(key, ts + scope); [scope] binds it to the client's
/// ip:port.
String makeNonce(List<int> key, String scope) {
  final ts = (_now() ~/ 1000).toRadixString(16);
  return '$serverNonceCookie$ts:${_nonceMac(key, ts, scope)}';
}

/// A hook's decision callback: `cb(true)`, `cb(false)`, `cb(false, 486)`,
/// `cb(false, 486, 'Too many')`.
typedef HookCallback = void Function(bool allowed, [int? code, String? reason]);

const _absent = Object();

// ------------------------------------------------------------ hook info --

class AuthorizeInfo {
  final int method;
  final String? methodName;
  final String? username;
  final StunAddress? source;
  AuthorizeInfo(this.method, this.methodName, this.username, this.source);
}

class BindingInfo {
  final StunAddress? source;
  final String? transport;
  BindingInfo(this.source, this.transport);
}

class AllocateInfo {
  final String? username;
  final StunAddress? source;
  final int transport;

  /// A hook may change the lifetime granted.
  int lifetime;
  final int? requestedFamily;
  final EvenPort? evenPort;
  final Uint8List? reservationToken;
  final bool dontFragment;
  AllocateInfo(
      this.username,
      this.source,
      this.transport,
      this.lifetime,
      this.requestedFamily,
      this.evenPort,
      this.reservationToken,
      this.dontFragment);
}

class RefreshInfo {
  final String? username;
  final StunAddress? source;

  /// A hook may change the lifetime granted.
  int lifetime;
  final int currentLifetime;
  RefreshInfo(this.username, this.source, this.lifetime, this.currentLifetime);
}

class PermissionInfo {
  final String? username;
  final StunAddress? source;
  final StunAddress peer;
  final List<StunAddress> peers;
  PermissionInfo(this.username, this.source, this.peer, this.peers);
}

class ChannelBindInfo {
  final String? username;
  final StunAddress? source;
  final int channel;
  final StunAddress peer;
  ChannelBindInfo(this.username, this.source, this.channel, this.peer);
}

class ConnectInfo {
  final String? username;
  final StunAddress? source;
  final StunAddress peer;
  ConnectInfo(this.username, this.source, this.peer);
}

class RelayInfo {
  final String? username;
  final StunAddress? source;
  final StunAddress peer;
  final int? channel;
  final int size;
  final String direction;
  RelayInfo(this.username, this.source, this.peer, this.channel, this.size,
      this.direction);
}

class AuthFailure {
  final String? username;
  final int code;
  final String reason;
  AuthFailure(this.username, this.code, this.reason);
}

class PeerBlocked {
  final StunAddress peer;
  final StunAddress? source;
  final String method;
  PeerBlocked(this.peer, this.source, this.method);
}

class ConnectionBindInfo {
  final String? username;
  final String? realm;
  final StunAddress? source;
  ConnectionBindInfo(this.username, this.realm, this.source);
}

// ---------------------------------------------------------- allocations --

class ChannelBinding {
  final StunAddress peer;
  int expiresAt;
  ChannelBinding(this.peer, this.expiresAt);
}

/// One allocation (one per session / 5-tuple).
class Allocation {
  StunAddress relayAddress;
  int lifetime;
  int expiresAt;
  final int transport;

  /// Peer IP → expiry (ms).
  final Map<String, int> permissions = {};
  final Map<int, ChannelBinding> channels = {};
  final Map<String, int> peerToChannel = {};
  final String? username;
  Timer? timer;

  EvenPort? evenPort;
  Uint8List? reservationToken;
  bool dontFragment = false;
  int? requestedFamily;
  int? additionalFamily;

  Uint8List? _tid;
  Uint8List? _successBuf;
  bool _confirmed = false;
  bool _responseSent = false;
  late void Function(StunAddress addr, {Uint8List? reservationToken}) _confirm;
  late void Function([Object? err]) _reject;

  Allocation(this.relayAddress, this.lifetime, this.expiresAt, this.transport,
      this.username);

  /// The Socket layer takes over: no immediate success after 'allocate';
  /// it will [confirm] or [reject] later.
  void defer() => _confirmed = true;

  /// The Socket layer bound [addr]: send the success.
  void confirm(StunAddress addr, {Uint8List? reservationToken}) =>
      _confirm(addr, reservationToken: reservationToken);

  /// The Socket layer could not: drop the allocation and send 508 (or the
  /// code of a [StunCodeException]).
  void reject([Object? err]) => _reject(err);
}

// --------------------------------------------------------------- options --

class SessionOptions {
  final bool isServer;
  final String? software;
  final String authMech;
  final String? realm;
  final String? nonce;
  final int nonceExpiry;
  final String? thirdPartyAuthUrl;
  final bool useFingerprint;
  final String? secret;
  final int restCredentialExpiry;
  final Map<String, String>? credentials;
  final String? username;
  final String? password;
  final int? rto;
  final int? passwordAlgorithm;
  final StunAddress? source;
  final StunAddress? localAddress;
  final String? transportType;
  final String? relayIp;
  final String? externalIp;
  final (int, int) portRange;
  final int maxAllocateLifetime;
  final int defaultAllocateLifetime;
  final StunAddress? secondaryAddress;
  final bool allowLoopback;
  final bool allowMulticast;
  final bool allowPrivatePeers;
  final bool Function(String ip)? isOwnRelayIp;
  final bool Function(String ip)? isSelfServiceIp;
  final List<String>? allowedPeers;
  final List<String>? deniedPeers;
  final bool allowTcpRelay;
  final int maxTcpConnectionsPerAllocation;
  final bool secureStun;
  final bool checkOriginConsistency;
  final bool supportsDontFragment;
  final int hookTimeout;
  final List<int>? nonceKey;
  final int tcpTimeout;

  /// RFC 6062 §4.3: the nonce scope of the control connection owning a
  /// connection id (from the Socket layer).
  final String? Function(int connectionId)? connectionNonceScope;

  const SessionOptions({
    this.isServer = false,
    this.software,
    this.authMech = 'none',
    this.realm,
    this.nonce,
    this.nonceExpiry = 600000,
    this.thirdPartyAuthUrl,
    this.useFingerprint = true,
    this.secret,
    this.restCredentialExpiry = 86400,
    this.credentials,
    this.username,
    this.password,
    this.rto,
    this.passwordAlgorithm,
    this.source,
    this.localAddress,
    this.transportType,
    this.relayIp,
    this.externalIp,
    this.portRange = (49152, 65535),
    this.maxAllocateLifetime = 3600,
    this.defaultAllocateLifetime = 600,
    this.secondaryAddress,
    this.allowLoopback = false,
    this.allowMulticast = false,
    this.allowPrivatePeers = false,
    this.isOwnRelayIp,
    this.isSelfServiceIp,
    this.allowedPeers,
    this.deniedPeers,
    this.allowTcpRelay = false,
    this.maxTcpConnectionsPerAllocation = 8,
    this.secureStun = false,
    this.checkOriginConsistency = false,
    this.supportsDontFragment = false,
    this.hookTimeout = 5000,
    this.nonceKey,
    this.tcpTimeout = 39500,
    this.connectionNonceScope,
  });
}

/// The session's state, readable (and, as in the JS, writable) by the
/// Socket layer.
class SessionContext {
  String state = 'new'; // new | ready | closed
  final bool isServer;
  String? software;
  String authMech;
  String? realm;
  String? nonce;
  int nonceExpiry;
  int? nonceCreatedAt;
  String? thirdPartyAuthUrl;
  bool useFingerprint;
  String? secret;
  int restCredentialExpiry;
  Map<String, String> credentials;
  String? username;
  String? password;
  int? rto;
  int? passwordAlgorithm;
  List<PasswordAlgorithm>? passwordAlgorithms;
  StunAddress? source;
  StunAddress? localAddress;
  String? transportType;
  String? relayIp;
  String? externalIp;
  (int, int) portRange;
  int maxAllocateLifetime;
  int defaultAllocateLifetime;
  StunAddress? secondaryAddress;
  bool allowLoopback;
  bool allowMulticast;
  bool allowPrivatePeers;
  bool Function(String)? isOwnRelayIp;
  bool Function(String)? isSelfServiceIp;
  List<String>? allowedPeers;
  List<String>? deniedPeers;
  bool allowTcpRelay;
  int maxTcpConnectionsPerAllocation;
  bool secureStun;
  bool checkOriginConsistency;
  bool supportsDontFragment;
  String? sessionOrigin;
  int bytesIn = 0, bytesOut = 0, packetsIn = 0, packetsOut = 0;
  int hookTimeout;
  Allocation? allocation;
  Uint8List? lastTransactionId;
  Uint8List? lastResponse;
  Uint8List? allocateInFlight;

  SessionContext(SessionOptions o)
      : isServer = o.isServer,
        software = o.software,
        authMech = o.authMech,
        realm = o.realm,
        nonce = o.nonce,
        nonceExpiry = o.nonceExpiry,
        thirdPartyAuthUrl = o.thirdPartyAuthUrl,
        useFingerprint = o.useFingerprint,
        secret = o.secret,
        restCredentialExpiry = o.restCredentialExpiry,
        credentials = {...?o.credentials},
        username = o.username,
        password = o.password,
        rto = o.rto,
        passwordAlgorithm = o.passwordAlgorithm,
        source = o.source,
        localAddress = o.localAddress,
        transportType = o.transportType,
        relayIp = o.relayIp,
        externalIp = o.externalIp,
        portRange = o.portRange,
        maxAllocateLifetime = o.maxAllocateLifetime,
        defaultAllocateLifetime = o.defaultAllocateLifetime,
        secondaryAddress = o.secondaryAddress,
        allowLoopback = o.allowLoopback,
        allowMulticast = o.allowMulticast,
        allowPrivatePeers = o.allowPrivatePeers,
        isOwnRelayIp = o.isOwnRelayIp,
        isSelfServiceIp = o.isSelfServiceIp,
        allowedPeers = o.allowedPeers,
        deniedPeers = o.deniedPeers,
        allowTcpRelay = o.allowTcpRelay,
        maxTcpConnectionsPerAllocation = o.maxTcpConnectionsPerAllocation,
        secureStun = o.secureStun,
        checkOriginConsistency = o.checkOriginConsistency,
        supportsDontFragment = o.supportsDontFragment,
        hookTimeout = o.hookTimeout;
}

class _PendingRequest {
  final int method;
  final List<StunAttribute> attributes;
  int retries = 0;
  _PendingRequest(this.method, this.attributes);
}

class _PendingAuth {
  final String mech;
  final List<int> key;
  final String integrity;
  final String? username;
  final bool userhash;
  final String? realm;
  final String? password;
  _PendingAuth(this.mech, this.key, this.integrity, this.username,
      this.userhash, this.realm, this.password);
}

class _ClientChannel {
  final StunAddress peer;
  final int expiresAt;
  _ClientChannel(this.peer, this.expiresAt);
}

/// The protocol state of one 5-tuple.
class Session {
  final SessionOptions options;
  final SessionContext context;
  final _ev = EventEmitter();
  late PeerPolicy _peerPolicy;
  late final List<int> _nonceKey;
  final _integrityOf = Expando<String>();
  final _random = Random();

  Session([this.options = const SessionOptions()])
      : context = SessionContext(options) {
    _peerPolicy = _makePolicy();
    _nonceKey = options.nonceKey ?? randomBytes(16);
    _rtoBase = context.rto;
    if (!context.isServer) {
      on('allocate:success', (StunMessage msg) {
        final lt = msg.getAttribute(StunAttr.lifetime);
        if (lt is int && lt != 0 && _autoRefresh) {
          _scheduleAllocationRefresh(lt);
        }
      });
      on('refresh:success', (StunMessage msg) {
        final lt = msg.getAttribute(StunAttr.lifetime);
        if (lt is int && lt > 0 && _autoRefresh) _scheduleAllocationRefresh(lt);
      });
    }
  }

  bool get isServer => context.isServer;

  void on(String event, Function listener) => _ev.on(event, listener);
  void once(String event, Function listener) => _ev.once(event, listener);
  void off(String event, Function listener) => _ev.off(event, listener);

  PeerPolicy _makePolicy() => PeerPolicy(
        allowLoopback: context.allowLoopback,
        allowMulticast: context.allowMulticast,
        allowPrivatePeers: context.allowPrivatePeers,
        allowedPeers: context.allowedPeers,
        deniedPeers: context.deniedPeers,
      );

  // ------------------------------------------------------------- hooks --

  /// The deferred hook contract: no listener approves; a listener answers
  /// through `cb`, now or later; no answer within hookTimeout fails closed.
  void _checkHook(String name, List<Object?> args,
      void Function(bool ok, int? code, String? reason) done) {
    if (_ev.listenerCount(name) == 0) {
      done(true, null, null);
      return;
    }
    var settled = false;
    Timer? timer;
    void settle(bool allowed, [int? code, String? reason]) {
      if (settled) return;
      settled = true;
      timer?.cancel();
      done(allowed, code, reason);
    }

    _ev.emit(name, [...args, settle]);
    if (!settled) {
      timer = Timer(
          Duration(milliseconds: context.hookTimeout), () => settle(false));
    }
  }

  /// Relay hot path (beforeRelay / beforeData): synchronous only.
  bool _checkHookSync(String name, Object info) {
    if (_ev.listenerCount(name) == 0) return true;
    var allowed = true;
    _ev.emit(name, [
      info,
      (bool result, [int? _, String? __]) => allowed = result,
    ]);
    return allowed;
  }

  void _sendHookError(StunMessage msg, int? code, String? reason,
      List<int>? key, int fallback) {
    final c = code ?? fallback;
    _sendError(
        msg,
        c,
        [
          StunAttribute(StunAttr.errorCode,
              reason != null ? StunErrorValue(c, reason) : c)
        ],
        key);
  }

  // -------------------------------------------------------------- auth --

  String _nonceScope() {
    final s = context.source;
    return s == null ? '' : '${s.ip}:${s.port}';
  }

  String _generateNonce() {
    context.nonce = makeNonce(_nonceKey, _nonceScope());
    context.nonceCreatedAt = _now();
    return context.nonce!;
  }

  /// A nonce past half its life is replaced before it is handed out, so the
  /// client's next request doesn't get 438 (Chrome gives up on that).
  bool _isNonceStale() {
    final c = context.nonceCreatedAt;
    if (c == null) return true;
    return _now() - c > context.nonceExpiry / 2;
  }

  bool _validateNonce(String? nonce, [String? scope]) {
    if (nonce == null || !nonce.startsWith(serverNonceCookie)) return false;
    final rest = nonce.substring(serverNonceCookie.length);
    if (!rest.contains(':')) return false;
    final parts = rest.split(':');
    final ts = parts[0];
    final mac = parts[1];
    final expected = _nonceMac(_nonceKey, ts, scope ?? _nonceScope());
    if (mac.length != expected.length ||
        !constantTimeEquals(utf8.encode(mac), utf8.encode(expected))) {
      return false;
    }
    final t = int.tryParse(ts, radix: 16);
    if (t == null) return false;
    return _now() - t * 1000 <= context.nonceExpiry;
  }

  /// RFC 6062 §4.3: a ConnectionBind may carry the control connection's
  /// nonce.
  bool _validControlNonce(StunMessage msg, String? nonce) {
    final f = options.connectionNonceScope;
    if (msg.method != StunMethod.connectionBind || f == null) return false;
    final id = msg.getAttribute(StunAttr.connectionId);
    if (id is! int) return false;
    final scope = f(id);
    return scope != null && _validateNonce(nonce, scope);
  }

  /// The 'authenticate' callback, accepting `cb(result)` and
  /// `cb(err, result)`, sync or async, first call wins, and null after
  /// hookTimeout.
  void Function([Object?, Object?]) _makeAuthCb(
      void Function(Object?) onResult) {
    var settled = false;
    final timer = Timer(Duration(milliseconds: context.hookTimeout), () {
      if (settled) return;
      settled = true;
      onResult(null);
    });
    return ([Object? a, Object? b = _absent]) {
      if (settled) return;
      settled = true;
      timer.cancel();
      // An error object is neither a password nor a key: unknown user.
      onResult(identical(b, _absent) ? a : (a != null ? null : b));
    };
  }

  /// Leading decimal digits, like JS parseInt; null if none.
  static int? _parseIntPrefix(String s) {
    final m = RegExp(r'^\s*([+-]?\d+)').firstMatch(s);
    return m == null ? null : int.parse(m.group(1)!);
  }

  void _getKeyForUser(String username, void Function(List<int>?) cb) {
    final realm = context.realm ?? '';
    // 1. Static credentials (own entries only).
    final pw = context.credentials[username];
    if (pw != null) {
      cb(computeLongTermKey(username, realm, pw));
      return;
    }
    // 2. REST API credentials: username "timestamp:userId", password
    // base64(HMAC-SHA1(secret, username)).
    final secret = context.secret;
    if (secret != null && secret.isNotEmpty) {
      final parts = username.split(':');
      if (parts.length >= 2) {
        final ts = _parseIntPrefix(parts[0]);
        if (ts != null && ts > 0 && ts < _now() ~/ 1000) {
          cb(null); // expired
          return;
        }
      }
      final password = base64.encode(
          crypto.Hmac(crypto.sha1, utf8.encode(secret))
              .convert(utf8.encode(username))
              .bytes);
      cb(computeLongTermKey(username, realm, password));
      return;
    }
    // 3. The 'authenticate' hook.
    if (_ev.listenerCount('authenticate') > 0) {
      _ev.emit('authenticate', [
        username,
        context.realm,
        _makeAuthCb((result) {
          if (result == null) return cb(null);
          if (result is String) {
            return cb(computeLongTermKey(username, realm, result));
          }
          if (result is List<int>) return cb(result);
          cb(null);
        }),
      ]);
      return;
    }
    cb(null);
  }

  static final _md5Only = [PasswordAlgorithm(PasswordAlgorithmId.md5)];

  void _sendChallenge(StunMessage msg) {
    if (context.realm == null) {
      _ev.emit('error', [
        StateError('long-term auth requires a realm - cannot send the 401 '
            'challenge. Set auth.realm (or provide it via set_context).')
      ]);
      _sendError(msg, 500, null, null);
      return;
    }
    if (context.nonce == null || _isNonceStale()) _generateNonce();
    // MD5 only: keys come from 'authenticate' as an MD5 key or a password,
    // so a SHA-256 key can't be derived for every user.
    _sendError(
        msg,
        401,
        [
          const StunAttribute(StunAttr.errorCode, 401),
          StunAttribute(StunAttr.realm, context.realm),
          StunAttribute(StunAttr.nonce, context.nonce),
          StunAttribute(StunAttr.passwordAlgorithms, _md5Only),
        ],
        null);
  }

  void _sendStaleNonce(StunMessage msg) {
    _generateNonce();
    _sendError(
        msg,
        438,
        [
          const StunAttribute(StunAttr.errorCode, 438),
          StunAttribute(StunAttr.realm, context.realm),
          StunAttribute(StunAttr.nonce, context.nonce),
          StunAttribute(StunAttr.passwordAlgorithms, _md5Only),
        ],
        null);
  }

  // --------------------------------------------------------- responses --

  void _sendMessage(int method, int cls, Uint8List tid,
      List<StunAttribute> attributes, List<int>? key, String? integrity) {
    var finalAttrs = attributes;
    if (context.software != null && cls != StunClass.indication) {
      finalAttrs = [
        ...attributes,
        StunAttribute(StunAttr.software, context.software)
      ];
    }
    final buf = encodeMessage(
      method: method,
      cls: cls,
      transactionId: tid,
      attributes: finalAttrs,
      key: key,
      integrity: integrity ?? 'sha1',
      fingerprint: context.useFingerprint,
    ).buf;
    context.lastTransactionId = tid;
    context.lastResponse = buf;
    _ev.emit('message', [buf]);
  }

  void _sendSuccess(
          StunMessage msg, List<StunAttribute> attributes, List<int>? key) =>
      _sendMessage(msg.method, StunClass.success, msg.transactionId, attributes,
          key, _integrityOf[msg]);

  void _sendError(StunMessage msg, int code, List<StunAttribute>? attributes,
          List<int>? key) =>
      _sendMessage(
          msg.method,
          StunClass.error,
          msg.transactionId,
          attributes ?? [StunAttribute(StunAttr.errorCode, code)],
          key,
          _integrityOf[msg]);

  /// Indications go without FINGERPRINT: Data indications are the hot path.
  void _sendIndication(int method, List<StunAttribute> attributes) {
    final buf = encodeMessage(
            method: method,
            cls: StunClass.indication,
            attributes: attributes,
            fingerprint: false)
        .buf;
    _ev.emit('message', [buf]);
  }

  void _sendRedirect(StunMessage msg, StunAddress alternateServer) =>
      _sendError(
          msg,
          300,
          [
            const StunAttribute(StunAttr.errorCode, 300),
            StunAttribute(StunAttr.alternateServer, alternateServer),
          ],
          null);

  bool _isRetransmission(StunMessage msg) {
    final a = context.lastTransactionId;
    return a != null && constantTimeEquals(a, msg.transactionId);
  }

  // -------------------------------------------------------- allocation --

  /// The Socket layer binds the real port and confirms; this picks a
  /// placeholder.
  Allocation _createAllocation(StunMessage msg, int transport, int lifetime) {
    final (minPort, maxPort) = context.portRange;
    final port = minPort + _random.nextInt(max(1, maxPort - minPort));
    var ip = context.externalIp ?? context.relayIp ?? '0.0.0.0';
    if (ip == '0.0.0.0' || ip == '::' || ip == '0:0:0:0:0:0:0:0') {
      final l = context.localAddress;
      if (l != null &&
          l.ip != '0.0.0.0' &&
          l.ip != '::' &&
          !l.ip.startsWith('127.') &&
          l.ip != '::1') {
        ip = l.ip;
      }
    }
    if (lifetime > context.maxAllocateLifetime) {
      lifetime = context.maxAllocateLifetime;
    }
    if (lifetime < context.defaultAllocateLifetime) {
      lifetime = context.defaultAllocateLifetime;
    }
    final u = msg.getAttribute(StunAttr.username);
    final alloc = Allocation(
        StunAddress(ip, port),
        lifetime,
        _now() + lifetime * 1000,
        transport,
        u is String && u.isNotEmpty ? u : null);
    alloc.timer = Timer(Duration(seconds: lifetime), _expireAllocation);
    context.allocation = alloc;
    context.state = 'ready';
    return alloc;
  }

  void _refreshAllocation(int lifetime) {
    final alloc = context.allocation;
    if (alloc == null) return;
    alloc.timer?.cancel();
    if (lifetime == 0) {
      _expireAllocation();
      return;
    }
    if (lifetime > context.maxAllocateLifetime) {
      lifetime = context.maxAllocateLifetime;
    }
    if (lifetime > 0 && lifetime < context.defaultAllocateLifetime) {
      lifetime = context.defaultAllocateLifetime;
    }
    alloc.lifetime = lifetime;
    alloc.expiresAt = _now() + lifetime * 1000;
    alloc.timer = Timer(Duration(seconds: lifetime), _expireAllocation);
    _ev.emit('refresh', [alloc]);
  }

  /// Drop [alloc] if it is still current (the Socket layer could not set it
  /// up).
  void dropAllocation(Allocation alloc) {
    if (identical(context.allocation, alloc)) _expireAllocation();
  }

  void _expireAllocation() {
    final alloc = context.allocation;
    if (alloc == null) return;
    alloc.timer?.cancel();
    context.allocation = null;
    context.state = 'new';
    _ev.emit('allocate:expired', [alloc]);
  }

  /// The policy, except that this server's own relays are never blocked
  /// (relay-to-relay), and its own addresses always are.
  bool isBlockedPeer(String ip) {
    final own = context.isOwnRelayIp;
    if (own != null && own(ip)) return false;
    if (_peerPolicy.isBlocked(ip)) return true;
    final self = context.isSelfServiceIp;
    return self != null && self(ip);
  }

  /// The policy alone, without the own-relay exemption.
  bool isPolicyBlocked(String ip) => _peerPolicy.isBlocked(ip);

  bool _addPermission(String ip) {
    final alloc = context.allocation;
    if (alloc == null) return false;
    if (isBlockedPeer(ip)) return false;
    alloc.permissions[ip] = _now() + 300000;
    _ev.emit('permission', [(ip: ip, allocation: alloc)]);
    return true;
  }

  bool hasPermission(String ip) {
    final alloc = context.allocation;
    if (alloc == null) return false;
    final exp = alloc.permissions[ip];
    if (exp == null) return false;
    if (_now() > exp) {
      alloc.permissions.remove(ip);
      return false;
    }
    return true;
  }

  bool _bindChannel(int number, StunAddress peer) {
    final alloc = context.allocation;
    if (alloc == null) return false;
    // A channel is a permission too (RFC 8656 §12).
    if (isBlockedPeer(peer.ip)) return false;
    if (number < 0x4000 || number > 0x4FFF) return false;
    // An expired binding holds its number 5 more minutes, then is gone.
    var existing = alloc.channels[number];
    if (existing != null && _now() > existing.expiresAt + 300000) {
      alloc.peerToChannel.remove('${existing.peer.ip}:${existing.peer.port}');
      alloc.channels.remove(number);
      existing = null;
    }
    if (existing != null &&
        (existing.peer.ip != peer.ip || existing.peer.port != peer.port)) {
      return false;
    }
    final other = _getChannelByPeer(peer.ip, peer.port);
    if (other != null && other != number) return false;
    alloc.channels[number] = ChannelBinding(peer, _now() + 600000);
    alloc.peerToChannel['${peer.ip}:${peer.port}'] = number;
    if (!_addPermission(peer.ip)) return false;
    _ev.emit('channel', [(number: number, peer: peer, allocation: alloc)]);
    return true;
  }

  int? _getChannelByPeer(String ip, int port) {
    final alloc = context.allocation;
    if (alloc == null) return null;
    final key = '$ip:$port';
    final n = alloc.peerToChannel[key];
    if (n == null) return null;
    final ch = alloc.channels[n];
    if (ch == null) {
      alloc.peerToChannel.remove(key);
      return null;
    }
    if (_now() > ch.expiresAt) {
      // Expired: no longer relays; the number stays reserved 5 minutes.
      if (_now() > ch.expiresAt + 300000) {
        alloc.channels.remove(n);
        alloc.peerToChannel.remove(key);
      }
      return null;
    }
    return n;
  }

  StunAddress? _getPeerByChannel(int number) {
    final alloc = context.allocation;
    if (alloc == null) return null;
    final ch = alloc.channels[number];
    if (ch == null) return null;
    if (_now() > ch.expiresAt) {
      if (_now() > ch.expiresAt + 300000) alloc.channels.remove(number);
      return null;
    }
    return ch.peer;
  }

  // ---------------------------------------------------------- incoming --

  /// Feed bytes received from the remote side.
  void message(Uint8List data) {
    try {
      if (isChannelData(data)) {
        _processChannelData(data);
        return;
      }
      if (!isStun(data)) return;
      final msg = decodeMessage(data);
      if (msg == null) return;
      _ev.emit('raw', [msg]);
      if (_isRetransmission(msg) && context.lastResponse != null) {
        _ev.emit('message', [context.lastResponse]);
        return;
      }
      if (!checkFingerprint(data, msg)) return;
      if (context.isServer) {
        _processServerMessage(msg, data);
      } else {
        _processClientMessage(msg, data);
      }
    } catch (e) {
      _ev.emit('error', [e]);
    }
  }

  void _processChannelData(Uint8List data) {
    final parsed = decodeChannelData(data);
    // RFC 8656 §12.4: a truncated message is discarded.
    if (parsed == null) return;
    if (!context.isServer) {
      final p = _getClientChannelPeer(parsed.channel);
      if (p == null) return;
      _ev.emit('data', [p, parsed.data, parsed.channel]);
      return;
    }
    final peer = _getPeerByChannel(parsed.channel);
    if (peer == null) return;
    // Only while the peer's permission (5 min) is live.
    if (!hasPermission(peer.ip)) return;
    if (_ev.listenerCount('beforeRelay') > 0 &&
        !_checkHookSync(
            'beforeRelay',
            RelayInfo(context.allocation?.username, context.source, peer,
                parsed.channel, parsed.data.length, 'outbound'))) {
      return;
    }
    context.bytesOut += parsed.data.length;
    context.packetsOut++;
    _ev.emit('data', [peer, parsed.data, parsed.channel]);
  }

  // ------------------------------------------------------- server side --

  /// Comprehension-required attributes (< 0x8000) this codec doesn't know.
  List<int> _unknownComprehension(StunMessage msg) => [
        for (final a in msg.attributes)
          if (a.type < 0x8000 &&
              a.type != StunAttr.messageIntegrity &&
              a.type != StunAttr.fingerprint &&
              !hasAttributeCodec(a.type))
            a.type,
      ];

  void _processServerMessage(StunMessage msg, Uint8List raw) {
    // Mirror the client's use of FINGERPRINT (coturn does the same).
    if (msg.cls == StunClass.request) {
      context.useFingerprint = msg.fingerprintOffset != null;
    }
    // 420 for requests comes after authentication (RFC 8489 §6.3), see
    // _rejectUnknown; indications with unknown ones are dropped.
    if (msg.cls == StunClass.indication &&
        _unknownComprehension(msg).isNotEmpty) {
      return;
    }
    if (msg.method == StunMethod.binding && msg.cls == StunClass.indication) {
      return; // keep-alive
    }
    if (context.checkOriginConsistency) {
      final origin = msg.getAttribute(StunAttr.origin);
      if (origin is String && origin.isNotEmpty) {
        if (context.sessionOrigin == null) {
          context.sessionOrigin = origin;
        } else if (origin != context.sessionOrigin) {
          if (msg.cls == StunClass.request) _sendError(msg, 403, null, null);
          return;
        }
      }
    }
    if (msg.method == StunMethod.binding && msg.cls == StunClass.request) {
      if (context.secureStun && context.authMech != 'none') {
        _authenticateAndHandle(msg, raw);
      } else if (!_rejectUnknown(msg, null)) {
        _handleBinding(msg, null);
      }
      return;
    }
    if (msg.method == StunMethod.send && msg.cls == StunClass.indication) {
      _handleSendIndication(msg);
      return;
    }
    // Only requests from here on: an Allocate or Refresh sent as an
    // indication or response must not get past authentication.
    if (msg.cls != StunClass.request) return;
    if (context.authMech != 'none') {
      _authenticateAndHandle(msg, raw);
      return;
    }
    _routeServerRequest(msg, null);
  }

  void _authenticateAndHandle(StunMessage msg, Uint8List raw) {
    switch (context.authMech) {
      case 'long-term':
        _authenticateLongTerm(msg, raw);
      case 'short-term':
        _authenticateShortTerm(msg, raw);
      case 'oauth':
        _authenticateOauth(msg, raw);
    }
  }

  void _authFailure(String? username, int code, String reason) =>
      _ev.emit('auth:failure', [AuthFailure(username, code, reason)]);

  /// RFC 7635: ACCESS-TOKEN, validated by the 'authenticate_oauth' hook
  /// (`cb(err, key)`); MESSAGE-INTEGRITY is required.
  void _authenticateOauth(StunMessage msg, Uint8List raw) {
    final token = msg.getAttribute(StunAttr.accessToken);
    if (token == null) {
      _sendError(
          msg,
          401,
          [
            const StunAttribute(StunAttr.errorCode, 401),
            if (context.realm != null)
              StunAttribute(StunAttr.realm, context.realm),
            if (context.thirdPartyAuthUrl != null)
              StunAttribute(
                  StunAttr.thirdPartyAuthorization, context.thirdPartyAuthUrl),
          ],
          null);
      return;
    }
    if (_ev.listenerCount('authenticate_oauth') == 0) {
      _sendError(msg, 401, null, null);
      return;
    }
    _ev.emit('authenticate_oauth', [
      token,
      context.realm,
      (Object? err, [Object? key]) {
        if (err != null || key is! List<int>) {
          _authFailure(null, 401, 'invalid-token');
          _sendError(msg, 401, null, null);
          return;
        }
        if (msg.integrityOffset == null) {
          _authFailure(null, 401, 'no-integrity');
          _sendError(msg, 401, null, null);
          return;
        }
        if (!validateIntegrity(raw, msg.integrityOffset!, key)) {
          _authFailure(null, 401, 'bad-integrity');
          _sendError(msg, 401, null, null);
          return;
        }
        _routeServerRequest(msg, key);
      },
    ]);
  }

  /// RFC 5389 §10: USERNAME + MESSAGE-INTEGRITY, no REALM/NONCE.
  void _authenticateShortTerm(StunMessage msg, Uint8List raw) {
    final u = msg.getAttribute(StunAttr.username);
    final username = u is String ? u : null;
    if (username == null || msg.integrityOffset == null) {
      _authFailure(username, 400, 'missing-credentials');
      _sendError(msg, 400, null, null);
      return;
    }
    void finish(Object? passwordOrKey) {
      final List<int>? key = switch (passwordOrKey) {
        String() => computeShortTermKey(passwordOrKey),
        List<int>() => passwordOrKey,
        _ => null,
      };
      if (key == null) {
        _authFailure(username, 401, 'unknown-user');
        _sendError(msg, 401, null, null);
        return;
      }
      if (!validateIntegrity(raw, msg.integrityOffset!, key)) {
        _authFailure(username, 401, 'bad-integrity');
        _sendError(msg, 401, null, null);
        return;
      }
      final alloc = context.allocation;
      if (alloc != null &&
          alloc.username != null &&
          alloc.username != username) {
        _authFailure(username, 441, 'wrong-credentials');
        _sendError(msg, 441, null, key);
        return;
      }
      _routeServerRequest(msg, key);
    }

    if (_ev.listenerCount('authenticate') > 0) {
      _ev.emit('authenticate', [username, null, _makeAuthCb(finish)]);
    } else {
      // ICE uses one shared password with USERNAME "remote:local".
      final c = context.credentials[username];
      finish((c != null && c.isNotEmpty ? c : null) ??
          (context.password != null && context.password!.isNotEmpty
              ? context.password
              : null));
    }
  }

  /// RFC 8489 §9.2.4, in its order: no integrity → 401; missing USERNAME,
  /// REALM or NONCE → 400; the nonce cookie's algorithm checks → 400; unknown
  /// user → 401; bad integrity → 401; stale nonce → 438.
  void _authenticateLongTerm(StunMessage msg, Uint8List raw) {
    final u = msg.getAttribute(StunAttr.username);
    final username = u is String ? u : null;
    final realm = msg.getAttribute(StunAttr.realm);
    final nonce = msg.getAttribute(StunAttr.nonce);
    if (msg.integrityOffset == null && msg.integritySha256Offset == null) {
      _sendChallenge(msg);
      return;
    }
    if (username == null || realm == null || nonce == null) {
      _authFailure(username, 400, 'missing-credentials');
      _sendError(msg, 400, null, null);
      return;
    }
    final features = nonceSecurityFeatures(nonce);
    if (features != null && features.passwordAlgorithms) {
      final algo = msg.getAttribute(StunAttr.passwordAlgorithm);
      final algos = msg.getAttribute(StunAttr.passwordAlgorithms);
      if (algo != null || algos != null) {
        final offered = algos is List<PasswordAlgorithm> &&
            algos.length == 1 &&
            algos[0].algorithm == PasswordAlgorithmId.md5 &&
            algos[0].params.isEmpty;
        if (!(algo is PasswordAlgorithm &&
            offered &&
            algo.algorithm == PasswordAlgorithmId.md5)) {
          _authFailure(username, 400, 'algorithm-mismatch');
          _sendError(msg, 400, null, null);
          return;
        }
      }
    }
    _getKeyForUser(username, (key) {
      if (key == null) {
        _authFailure(username, 401, 'unknown-user');
        _sendChallenge(msg);
        return;
      }
      // Answer with the integrity variant the request used.
      if (msg.integritySha256Offset != null) _integrityOf[msg] = 'sha256';
      final valid = msg.integritySha256Offset != null
          ? validateIntegritySha256(raw, msg.integritySha256Offset!, key)
          : validateIntegrity(raw, msg.integrityOffset!, key);
      if (!valid) {
        _authFailure(username, 401, 'bad-integrity');
        _sendChallenge(msg);
        return;
      }
      if (!_validateNonce(nonce as String) && !_validControlNonce(msg, nonce)) {
        _sendStaleNonce(msg);
        return;
      }
      final alloc = context.allocation;
      if (alloc != null &&
          alloc.username != null &&
          alloc.username != username) {
        _authFailure(username, 441, 'wrong-credentials');
        _sendError(msg, 441, null, key);
        return;
      }
      _routeServerRequest(msg, key);
    });
  }

  /// 420 for unknown comprehension-required attributes; true if answered.
  bool _rejectUnknown(StunMessage msg, List<int>? key) {
    final unknown = _unknownComprehension(msg);
    if (unknown.isEmpty) return false;
    _sendError(
        msg,
        420,
        [
          const StunAttribute(StunAttr.errorCode, 420),
          StunAttribute(StunAttr.unknownAttributes, unknown),
        ],
        key);
    return true;
  }

  void _routeServerRequest(StunMessage msg, List<int>? key) {
    if (_rejectUnknown(msg, key)) return;
    final u = msg.getAttribute(StunAttr.username);
    _checkHook('authorize', [
      AuthorizeInfo(msg.method, methodNames[msg.method], u is String ? u : null,
          context.source)
    ], (ok, code, reason) {
      if (!ok) {
        _sendHookError(msg, code, reason, key, 403);
        return;
      }
      switch (msg.method) {
        case StunMethod.binding:
          _handleBinding(msg, key);
        case StunMethod.allocate:
          _handleAllocate(msg, key);
        case StunMethod.refresh:
          _handleRefresh(msg, key);
        case StunMethod.createPermission:
          _handleCreatePermission(msg, key);
        case StunMethod.channelBind:
          _handleChannelBind(msg, key);
        case StunMethod.connect:
          _handleConnect(msg, key);
        case StunMethod.connectionBind:
          _handleConnectionBind(msg, key);
        default:
          _sendError(msg, 400, null, key);
      }
    });
  }

  // ----------------------------------------------------------- handlers --

  void _handleBinding(StunMessage msg, List<int>? key) {
    final source = context.source;
    if (source == null) {
      _sendError(msg, 400, null, key);
      return;
    }
    // A Binding response is bigger than its (spoofable) request: a hook may
    // drop it silently to close the amplification vector.
    _checkHook(
        'beforeBindingResponse', [BindingInfo(source, context.transportType)],
        (ok, _, __) {
      if (!ok) return;
      final attrs = [
        StunAttribute(StunAttr.xorMappedAddress, source),
        if (context.localAddress != null)
          StunAttribute(StunAttr.responseOrigin, context.localAddress),
        if (context.secondaryAddress != null)
          StunAttribute(StunAttr.otherAddress, context.secondaryAddress),
      ];
      final change = msg.getAttribute(StunAttr.changeRequest);
      if (change is ChangeRequest) {
        // RFC 5780 §6.1: no alternate address → 420.
        if (context.secondaryAddress == null) {
          _sendError(
              msg,
              420,
              [
                const StunAttribute(StunAttr.errorCode, 420),
                const StunAttribute(
                    StunAttr.unknownAttributes, [StunAttr.changeRequest]),
              ],
              key);
          return;
        }
        if (change.changeIp || change.changePort) {
          // The Socket layer answers from the alternate address.
          _ev.emit('change_request', [msg, change, attrs]);
          return;
        }
      }
      _sendSuccess(msg, attrs, key);
    });
  }

  static bool _sameTid(Uint8List? a, Uint8List? b) =>
      a != null && b != null && constantTimeEquals(a, b);

  void _handleAllocate(StunMessage msg, List<int>? key) {
    final cur = context.allocation;
    if (cur != null) {
      // RFC 8656 §7.2: a retransmitted Allocate gets the same success.
      if (_sameTid(cur._tid, msg.transactionId)) {
        if (cur._successBuf != null) _ev.emit('message', [cur._successBuf]);
        return;
      }
      _sendError(msg, 437, null, key);
      return;
    }
    if (_sameTid(context.allocateInFlight, msg.transactionId)) return;

    final transport = msg.getAttribute(StunAttr.requestedTransport);
    if (transport == null) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (transport != StunTransport.udp && transport != StunTransport.tcp) {
      _sendError(msg, 442, null, key);
      return;
    }
    if (transport == StunTransport.tcp && !context.allowTcpRelay) {
      _sendError(msg, 442, null, key);
      return;
    }
    final token = msg.getAttribute(StunAttr.reservationToken) as Uint8List?;
    final evenPort = msg.getAttribute(StunAttr.evenPort) as EvenPort?;
    final dontFragment = msg.has(StunAttr.dontFragment);
    // RFC 6062 §5.1: TCP allocations only over TCP/TLS, and without
    // DONT-FRAGMENT, EVEN-PORT or RESERVATION-TOKEN.
    if (transport == StunTransport.tcp) {
      if (!_isStreamTransport()) {
        _sendError(msg, 400, null, key);
        return;
      }
      if (token != null || evenPort != null || dontFragment) {
        _sendError(msg, 400, null, key);
        return;
      }
    }
    final requestedFamily =
        msg.getAttribute(StunAttr.requestedAddressFamily) as int?;
    final additionalFamily =
        msg.getAttribute(StunAttr.additionalAddressFamily) as int?;
    // RFC 8656 §7.2 (5): a token with EVEN-PORT or a family → 400.
    if (token != null &&
        (evenPort != null ||
            requestedFamily != null ||
            additionalFamily != null)) {
      _sendError(msg, 400, null, key);
      return;
    }
    // We can't set the DF bit: DONT-FRAGMENT is an unknown attribute.
    if (dontFragment && !context.supportsDontFragment) {
      _sendError(
          msg,
          420,
          [
            const StunAttribute(StunAttr.errorCode, 420),
            const StunAttribute(
                StunAttr.unknownAttributes, [StunAttr.dontFragment]),
          ],
          key);
      return;
    }
    if (requestedFamily != null && additionalFamily != null) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (requestedFamily != null &&
        requestedFamily != StunFamily.ipv4 &&
        requestedFamily != StunFamily.ipv6) {
      _sendError(msg, 440, null, key);
      return;
    }
    if (additionalFamily != null) {
      if (evenPort != null && evenPort.reserve) {
        _sendError(msg, 400, null, key);
        return;
      }
      if (additionalFamily != StunFamily.ipv6) {
        _sendError(msg, 400, null, key);
        return;
      }
    }

    final u = msg.getAttribute(StunAttr.username);
    final username = u is String ? u : null;
    context.allocateInFlight = msg.transactionId;
    void doneInFlight() {
      if (_sameTid(context.allocateInFlight, msg.transactionId)) {
        context.allocateInFlight = null;
      }
    }

    _checkHook('quota', [username], (qok, qcode, qreason) {
      if (!qok) {
        doneInFlight();
        _sendHookError(msg, qcode, qreason, key, 486);
        return;
      }
      final lifetime = msg.getAttribute(StunAttr.lifetime) as int? ??
          context.defaultAllocateLifetime;
      final info = AllocateInfo(username, context.source, transport as int,
          lifetime, requestedFamily, evenPort, token, dontFragment);
      _checkHook('beforeAllocate', [info], (ok, code, reason) {
        doneInFlight();
        if (!ok) {
          _sendHookError(msg, code, reason, key, 403);
          return;
        }
        // Another Allocate won while the hooks were pending.
        if (context.allocation != null || context.state == 'closed') {
          _sendError(msg, 437, null, key);
          return;
        }
        _finishAllocate(msg, key, transport, info.lifetime, requestedFamily,
            evenPort, token, additionalFamily, dontFragment);
      });
    });
  }

  void _finishAllocate(
      StunMessage msg,
      List<int>? key,
      int transport,
      int lifetime,
      int? requestedFamily,
      EvenPort? evenPort,
      Uint8List? token,
      int? additionalFamily,
      bool dontFragment) {
    final alloc = _createAllocation(msg, transport, lifetime)
      .._tid = msg.transactionId
      ..evenPort = evenPort
      ..reservationToken = token
      ..dontFragment = dontFragment
      ..requestedFamily = requestedFamily
      ..additionalFamily = additionalFamily;
    alloc._confirm = (addr, {reservationToken}) {
      if (alloc._responseSent) return;
      alloc._responseSent = true;
      alloc._confirmed = true;
      alloc.relayAddress = addr;
      _sendSuccess(
          msg,
          [
            StunAttribute(StunAttr.xorRelayedAddress, alloc.relayAddress),
            StunAttribute(StunAttr.xorMappedAddress, context.source),
            StunAttribute(StunAttr.lifetime, alloc.lifetime),
            // RFC 8656 §7.2 (9): one relay, no IPv6 one — say why.
            if (alloc.additionalFamily != null)
              StunAttribute(StunAttr.addressErrorCode,
                  AddressErrorCode(StunFamily.ipv6, 440, errorReasons[440]!)),
            if (reservationToken != null)
              StunAttribute(StunAttr.reservationToken, reservationToken),
          ],
          key);
      alloc._successBuf = context.lastResponse;
    };
    alloc._reject = ([err]) {
      if (alloc._responseSent) return;
      alloc._responseSent = true;
      alloc._confirmed = true;
      _expireAllocation();
      _sendError(msg, err is StunCodeException ? err.stunCode : 508, null, key);
    };
    // The Socket layer confirms (maybe later); without one, confirm now.
    _ev.emit('allocate', [alloc]);
    if (!alloc._confirmed) alloc.confirm(alloc.relayAddress);
  }

  int _relayFamily() {
    final ra = context.allocation?.relayAddress;
    return ra != null && ra.ip.contains(':')
        ? StunFamily.ipv6
        : StunFamily.ipv4;
  }

  void _handleRefresh(StunMessage msg, List<int>? key) {
    final alloc = context.allocation;
    if (alloc == null) {
      _sendError(msg, 437, null, key);
      return;
    }
    final family = msg.getAttribute(StunAttr.requestedAddressFamily);
    if (family != null && family != _relayFamily()) {
      _sendError(msg, 443, null, key);
      return;
    }
    // §8.2: no LIFETIME means the default, not the current one.
    final lifetime = msg.getAttribute(StunAttr.lifetime) as int? ??
        context.defaultAllocateLifetime;
    final info =
        RefreshInfo(alloc.username, context.source, lifetime, alloc.lifetime);
    _checkHook('beforeRefresh', [info], (ok, code, reason) {
      if (!ok) {
        _sendHookError(msg, code, reason, key, 403);
        return;
      }
      if (context.allocation == null) {
        _sendError(msg, 437, null, key);
        return;
      }
      final granted = info.lifetime;
      _refreshAllocation(granted);
      final now = context.allocation;
      _sendSuccess(
          msg,
          [
            StunAttribute(StunAttr.lifetime,
                granted == 0 || now == null ? 0 : now.lifetime)
          ],
          key);
    });
  }

  void _handleCreatePermission(StunMessage msg, List<int>? key) {
    if (context.allocation == null) {
      _sendError(msg, 437, null, key);
      return;
    }
    final peers = <StunAddress?>[
      for (final a in msg.attributes)
        if (a.type == StunAttr.xorPeerAddress) a.value as StunAddress?,
    ];
    if (peers.isEmpty || peers.any((p) => p == null)) {
      _sendError(msg, 400, null, key);
      return;
    }
    final ps = peers.cast<StunAddress>();
    if (ps.any((p) => p.family != _relayFamily())) {
      _sendError(msg, 443, null, key);
      return;
    }
    // All-or-nothing: a forbidden peer → 403, nothing installed.
    for (final p in ps) {
      if (isBlockedPeer(p.ip)) {
        _ev.emit('peer:blocked',
            [PeerBlocked(p, context.source, 'CreatePermission')]);
        _sendError(msg, 403, null, key);
        return;
      }
    }
    var j = 0;
    void next() {
      final alloc = context.allocation;
      if (alloc == null) {
        _sendError(msg, 437, null, key);
        return;
      }
      if (j >= ps.length) {
        for (final p in ps) {
          if (!_addPermission(p.ip)) {
            _sendError(msg, 403, null, key);
            return;
          }
        }
        _sendSuccess(msg, const [], key);
        return;
      }
      final peer = ps[j++];
      _checkHook('beforePermission', [
        PermissionInfo(alloc.username, context.source, peer, ps)
      ], (ok, code, reason) {
        if (!ok) {
          _sendHookError(msg, code, reason, key, 403);
          return;
        }
        next();
      });
    }

    next();
  }

  void _handleChannelBind(StunMessage msg, List<int>? key) {
    final alloc = context.allocation;
    if (alloc == null) {
      _sendError(msg, 437, null, key);
      return;
    }
    final number = msg.getAttribute(StunAttr.channelNumber) as int?;
    final peer = msg.getAttribute(StunAttr.xorPeerAddress) as StunAddress?;
    if (number == null || peer == null) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (alloc.transport == StunTransport.tcp) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (peer.family != _relayFamily()) {
      _sendError(msg, 443, null, key);
      return;
    }
    if (number < 0x4000 || number > 0x4FFF) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (isBlockedPeer(peer.ip)) {
      _ev.emit(
          'peer:blocked', [PeerBlocked(peer, context.source, 'ChannelBind')]);
      _sendError(msg, 403, null, key);
      return;
    }
    _checkHook('beforeChannelBind', [
      ChannelBindInfo(alloc.username, context.source, number, peer)
    ], (ok, code, reason) {
      if (!ok) {
        _sendHookError(msg, code, reason, key, 403);
        return;
      }
      if (context.allocation == null) {
        _sendError(msg, 437, null, key);
        return;
      }
      if (!_bindChannel(number, peer)) {
        _sendError(msg, 400, null, key);
        return;
      }
      _sendSuccess(msg, const [], key);
    });
  }

  void _handleSendIndication(StunMessage msg) {
    final alloc = context.allocation;
    if (alloc == null || alloc.transport == StunTransport.tcp) return;
    final peer = msg.getAttribute(StunAttr.xorPeerAddress);
    final data = msg.getAttribute(StunAttr.data);
    if (peer is! StunAddress || data is! Uint8List) return;
    if (!hasPermission(peer.ip)) return;
    if (_ev.listenerCount('beforeRelay') > 0 &&
        !_checkHookSync(
            'beforeRelay',
            RelayInfo(alloc.username, context.source, peer, null, data.length,
                'outbound'))) {
      return;
    }
    context.bytesOut += data.length;
    context.packetsOut++;
    _ev.emit('relay', [peer, data]);
  }

  bool _isStreamTransport() =>
      context.transportType == 'tcp' || context.transportType == 'tls';

  /// RFC 6062 §5.2. The Socket layer answers 446, its per-allocation 403 and
  /// 447 through 'connect_peer' (`cb(err, connectionId)`).
  void _handleConnect(StunMessage msg, List<int>? key) {
    final alloc = context.allocation;
    if (alloc == null) {
      _sendError(msg, 437, null, key);
      return;
    }
    if (alloc.transport != StunTransport.tcp) {
      _sendError(msg, 400, null, key);
      return;
    }
    final peer = msg.getAttribute(StunAttr.xorPeerAddress) as StunAddress?;
    if (peer == null || peer.port <= 0) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (peer.family != _relayFamily()) {
      _sendError(msg, 443, null, key);
      return;
    }
    if (isBlockedPeer(peer.ip)) {
      _ev.emit('peer:blocked', [PeerBlocked(peer, context.source, 'Connect')]);
      _sendError(msg, 403, null, key);
      return;
    }
    _checkHook(
        'beforeConnect', [ConnectInfo(alloc.username, context.source, peer)],
        (ok, code, reason) {
      if (!ok) {
        _sendHookError(msg, code, reason, key, 403);
        return;
      }
      if (context.allocation == null) {
        _sendError(msg, 437, null, key);
        return;
      }
      if (_ev.listenerCount('connect_peer') == 0) {
        _sendError(msg, 447, null, key);
        return;
      }
      final a = context.allocation;
      _ev.emit('connect_peer', [
        peer,
        (Object? err, [int? connectionId]) {
          if (!identical(context.allocation, a)) return;
          if (err != null) {
            _sendError(
                msg, err is StunCodeException ? err.stunCode : 447, null, key);
            return;
          }
          _sendSuccess(
              msg, [StunAttribute(StunAttr.connectionId, connectionId)], key);
        },
      ]);
    });
  }

  /// RFC 6062 §5.4: on a new connection; the connection id belongs to
  /// another session's allocation ('connection_bind', `cb(err, done)`).
  void _handleConnectionBind(StunMessage msg, List<int>? key) {
    if (!_isStreamTransport()) {
      _sendError(msg, 400, null, key);
      return;
    }
    final id = msg.getAttribute(StunAttr.connectionId);
    if (id == null) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (context.allocation != null) {
      _sendError(msg, 400, null, key);
      return;
    }
    if (_ev.listenerCount('connection_bind') == 0) {
      _sendError(msg, 400, null, key);
      return;
    }
    final u = msg.getAttribute(StunAttr.username);
    _ev.emit('connection_bind', [
      id,
      ConnectionBindInfo(u is String ? u : null, context.realm, context.source),
      (Object? err, [void Function()? done]) {
        if (err != null) {
          _sendError(
              msg, err is StunCodeException ? err.stunCode : 400, null, key);
          return;
        }
        _sendSuccess(msg, const [], key);
        if (done != null) done();
      },
    ]);
  }

  // ------------------------------------------------------- client side --

  var _clientChannels = <int, _ClientChannel>{};

  void _noteClientChannel(List<StunAttribute> attributes) {
    int? number;
    StunAddress? peer;
    for (final a in attributes) {
      if (a.type == StunAttr.channelNumber) number = a.value as int?;
      if (a.type == StunAttr.xorPeerAddress) peer = a.value as StunAddress?;
    }
    if (number == null || peer == null) return;
    _clientChannels[number] = _ClientChannel(peer, _now() + 600000);
  }

  StunAddress? _getClientChannelPeer(int number) {
    final ch = _clientChannels[number];
    if (ch == null) return null;
    if (_now() > ch.expiresAt) {
      _clientChannels.remove(number);
      return null;
    }
    return ch.peer;
  }

  int? _getClientChannelByPeer(String ip, int port) {
    for (final n in _clientChannels.keys.toList()) {
      final p = _getClientChannelPeer(n);
      if (p != null && p.ip == ip && p.port == port) return n;
    }
    return null;
  }

  _PendingRequest? _pendingRequest;
  Uint8List? _pendingTransactionId;
  _PendingAuth? _pendingAuth;
  bool _integrityDiscarded = false;

  void _endTransaction() {
    _pendingRequest = null;
    _pendingTransactionId = null;
    _pendingAuth = null;
    _integrityDiscarded = false;
    _stopRetransmission();
  }

  static int? _firstSupportedAlgorithm(List<PasswordAlgorithm> list) {
    for (final a in list) {
      if (a.algorithm == PasswordAlgorithmId.md5 ||
          a.algorithm == PasswordAlgorithmId.sha256) {
        return a.algorithm;
      }
    }
    return null;
  }

  /// RFC 8489 §9.2.5 / §9.1.4: take this response? false discards it.
  bool _responseAuthentic(StunMessage msg, Uint8List raw, int? code) {
    final hasMi =
        msg.integrityOffset != null || msg.integritySha256Offset != null;
    if (context.authMech == 'long-term' && code != 401 && code != 438) {
      final f = nonceSecurityFeatures(msg.getAttribute(StunAttr.nonce));
      if (f != null &&
          f.passwordAlgorithms &&
          msg.getAttribute(StunAttr.passwordAlgorithms) == null) {
        return false;
      }
    }
    final a = _pendingAuth;
    if (a == null) return true;
    if (a.mech == 'long-term') {
      if (code == 400 && !hasMi) return false;
      if ((code == 401 || code == 438) && !hasMi) return true;
    }
    final off = a.integrity == 'sha256'
        ? msg.integritySha256Offset
        : msg.integrityOffset;
    if (off != null &&
        (a.integrity == 'sha256'
            ? validateIntegritySha256(raw, off, a.key)
            : validateIntegrity(raw, off, a.key))) {
      return true;
    }
    // Violated: over UDP discard and go on retransmitting; over a reliable
    // transport the transaction ends now.
    if (_rtoBase != null) {
      _integrityDiscarded = true;
      return false;
    }
    _endTransaction();
    _ev.emit('integrity_violation');
    return false;
  }

  void _processClientMessage(StunMessage msg, Uint8List raw) {
    // Responses must match the transaction in progress (§6.3).
    if (msg.cls == StunClass.success || msg.cls == StunClass.error) {
      final pending = _pendingTransactionId;
      if (pending == null || !constantTimeEquals(msg.transactionId, pending)) {
        return;
      }
      final e = msg.cls == StunClass.error
          ? msg.getAttribute(StunAttr.errorCode) as StunErrorValue?
          : null;
      if (!_responseAuthentic(msg, raw, e?.code)) return;
    }

    if (msg.cls == StunClass.success) {
      if (msg.method == StunMethod.channelBind && _pendingRequest != null) {
        _noteClientChannel(_pendingRequest!.attributes);
      }
      _endTransaction();
      _ev.emit('success', [msg]);
      _ev.emit('${methodNames[msg.method] ?? 'unknown'}:success', [msg]);
      return;
    }

    if (msg.cls == StunClass.error) {
      final err = msg.getAttribute(StunAttr.errorCode) as StunErrorValue?;
      if (err != null && err.code == 300) {
        _endTransaction();
        _ev.emit('redirect', [
          (
            server: msg.getAttribute(StunAttr.alternateServer) as StunAddress?,
            domain: msg.getAttribute(StunAttr.alternateDomain) as String?,
          )
        ]);
        return;
      }
      final pending = _pendingRequest;
      if (err != null &&
          err.code == 401 &&
          pending != null &&
          pending.retries < 1) {
        final realm = msg.getAttribute(StunAttr.realm);
        final nonce = msg.getAttribute(StunAttr.nonce);
        if (realm is String &&
            realm.isNotEmpty &&
            nonce is String &&
            nonce.isNotEmpty &&
            (context.username?.isNotEmpty ?? false) &&
            (context.password?.isNotEmpty ?? false)) {
          // §9.2.5: the first supported algorithm of the list, the list
          // echoed; no retry on a bid-down, an unsupported list, or the same
          // credentials as the attempt that drew this 401.
          final features = nonceSecurityFeatures(nonce);
          final algos = msg.getAttribute(StunAttr.passwordAlgorithms)
              as List<PasswordAlgorithm>?;
          final chosen = algos != null ? _firstSupportedAlgorithm(algos) : null;
          final userhash = features != null && features.usernameAnonymity;
          final prev = _pendingAuth;
          final unchanged = prev != null &&
              prev.username == context.username &&
              prev.userhash == userhash &&
              prev.realm == realm &&
              prev.password == context.password;
          final bidDown =
              features != null && features.passwordAlgorithms && algos == null;
          if ((algos == null || chosen != null) && !bidDown && !unchanged) {
            context.realm = realm;
            context.nonce = nonce;
            _clientKeyInputs = null;
            context.passwordAlgorithm = chosen;
            context.passwordAlgorithms = chosen != null ? algos : null;
            pending.retries++;
            _sendClientRequest(pending.method, pending.attributes, null, true);
            return;
          }
        }
      }
      if (err != null &&
          err.code == 438 &&
          pending != null &&
          pending.retries < 1) {
        final nonce = msg.getAttribute(StunAttr.nonce);
        if (nonce is String && nonce.isNotEmpty) {
          final f = nonceSecurityFeatures(nonce);
          final algos = msg.getAttribute(StunAttr.passwordAlgorithms)
              as List<PasswordAlgorithm>?;
          final chosen = algos != null ? _firstSupportedAlgorithm(algos) : null;
          if (!(f != null && f.passwordAlgorithms && algos == null) &&
              (algos == null || chosen != null)) {
            context.nonce = nonce;
            if (algos != null) {
              _clientKeyInputs = null;
              context.passwordAlgorithm = chosen;
              context.passwordAlgorithms = algos;
            }
            pending.retries++;
            _sendClientRequest(pending.method, pending.attributes, null, true);
            return;
          }
        }
      }
      _endTransaction();
      _ev.emit('error_response', [msg, err]);
      _ev.emit('${methodNames[msg.method] ?? 'unknown'}:error', [msg, err]);
      return;
    }

    if (msg.method == StunMethod.connectionAttempt &&
        msg.cls == StunClass.indication) {
      final peer = msg.getAttribute(StunAttr.xorPeerAddress);
      final cid = msg.getAttribute(StunAttr.connectionId);
      if (peer is StunAddress && cid is int) {
        _ev.emit('connection_attempt', [peer, cid]);
      }
      return;
    }
    if (msg.method == StunMethod.data && msg.cls == StunClass.indication) {
      final peer = msg.getAttribute(StunAttr.xorPeerAddress);
      final data = msg.getAttribute(StunAttr.data);
      final icmp = msg.getAttribute(StunAttr.icmp);
      // RFC 8656 §11.5: an ICMP-carrying Data indication has no DATA.
      if (peer is StunAddress && icmp is IcmpValue) {
        _ev.emit('icmp', [peer, icmp]);
      } else if (peer is StunAddress && data is Uint8List) {
        _ev.emit('data', [peer, data, null]);
      }
    }
  }

  // --------------------------------------------------------- client send --

  Uint8List? _clientKey;
  String? _clientKeyInputs;

  List<int>? _getClientKey() {
    final u = context.username, r = context.realm, p = context.password;
    if (context.authMech == 'long-term' &&
        u != null &&
        u.isNotEmpty &&
        r != null &&
        r.isNotEmpty &&
        p != null &&
        p.isNotEmpty) {
      // RFC 8489 §18.5.1.2: SHA-256 chosen → SHA-256 key.
      final sha256 = context.passwordAlgorithm == PasswordAlgorithmId.sha256;
      final inputs = '${sha256 ? 'sha256' : 'md5'}:$u:$r:$p';
      if (_clientKeyInputs != inputs) {
        _clientKey = sha256
            ? computeLongTermKeySha256(u, r, p)
            : computeLongTermKey(u, r, p);
        _clientKeyInputs = inputs;
      }
      return _clientKey;
    }
    if (context.authMech == 'short-term' && p != null && p.isNotEmpty) {
      return computeShortTermKey(p);
    }
    return null;
  }

  Timer? _rtoTimer;
  int _rtoAttempt = 0;
  Uint8List? _rtoLastBuf;
  static const _rtoMaxRetries = 7; // Rc
  static const _rtoRm = 16; // Rm
  int? _rtoBase;

  void _startRetransmission(Uint8List buf) {
    _stopRetransmission();
    _rtoLastBuf = buf;
    if (_rtoBase != null) {
      _rtoAttempt = 0;
      _scheduleRetransmit();
    } else {
      // Reliable transport: one transaction timeout Ti (§6.2.2).
      _rtoTimer = Timer(
          Duration(milliseconds: options.tcpTimeout), _transactionTimeout);
    }
  }

  void _transactionTimeout() {
    _rtoTimer = null;
    final violated = _integrityDiscarded;
    _endTransaction();
    _ev.emit(violated ? 'integrity_violation' : 'timeout');
  }

  /// RFC 8489 §6.2.1: Rc requests at RTO, 2 RTO, 4 RTO … then Rm × RTO
  /// after the last (500 ms: 0, .5, 1.5, 3.5, 7.5, 15.5, 31.5, fail 39.5 s).
  void _scheduleRetransmit() {
    final base = _rtoBase!;
    if (_rtoAttempt >= _rtoMaxRetries - 1) {
      _rtoTimer =
          Timer(Duration(milliseconds: _rtoRm * base), _transactionTimeout);
      return;
    }
    _rtoTimer = Timer(Duration(milliseconds: base * (1 << _rtoAttempt)), () {
      _rtoAttempt++;
      _ev.emit('message', [_rtoLastBuf]);
      _scheduleRetransmit();
    });
  }

  void _stopRetransmission() {
    _rtoTimer?.cancel();
    _rtoTimer = null;
    _rtoLastBuf = null;
    _rtoAttempt = 0;
  }

  void _sendClientRequest(int method, List<StunAttribute> attributes,
      void Function(Object? err, Uint8List? tid)? cb,
      [bool isAuthRetry = false]) {
    if (!isAuthRetry) _pendingRequest = _PendingRequest(method, attributes);

    // A Binding goes without long-term credentials unless challenged.
    var finalAttrs = attributes;
    var authenticated = false;
    var userhash = false;
    final u = context.username, r = context.realm, n = context.nonce;
    if (context.authMech == 'long-term' &&
        u != null &&
        u.isNotEmpty &&
        r != null &&
        r.isNotEmpty &&
        n != null &&
        n.isNotEmpty &&
        (method != StunMethod.binding || isAuthRetry)) {
      authenticated = true;
      final f = nonceSecurityFeatures(n);
      userhash = f != null && f.usernameAnonymity;
      finalAttrs = [
        ...attributes,
        userhash
            ? StunAttribute(StunAttr.userhash, computeUserhash(u, r))
            : StunAttribute(StunAttr.username, u),
        StunAttribute(StunAttr.realm, r),
        StunAttribute(StunAttr.nonce, n),
      ];
    } else if (context.authMech == 'short-term' && u != null && u.isNotEmpty) {
      finalAttrs = [...attributes, StunAttribute(StunAttr.username, u)];
    }
    final algo = context.passwordAlgorithm;
    if (authenticated && algo != null && algo != 0) {
      finalAttrs = [
        ...finalAttrs,
        if (context.passwordAlgorithms != null)
          StunAttribute(
              StunAttr.passwordAlgorithms, context.passwordAlgorithms),
        StunAttribute(StunAttr.passwordAlgorithm, PasswordAlgorithm(algo)),
      ];
    }
    if (context.software != null) {
      finalAttrs = [
        ...finalAttrs,
        StunAttribute(StunAttr.software, context.software)
      ];
    }
    // §9.2.1/§9.2.5: once the server sent PASSWORD-ALGORITHMS (or SHA-256 was
    // chosen), MESSAGE-INTEGRITY-SHA256 only.
    var integrity = 'sha1';
    if (context.authMech == 'long-term' &&
        (context.passwordAlgorithm == PasswordAlgorithmId.sha256 ||
            (authenticated && context.passwordAlgorithms != null))) {
      integrity = 'sha256';
    }
    final key = authenticated ||
            (context.authMech == 'short-term' && u != null && u.isNotEmpty)
        ? _getClientKey()
        : null;
    final result = encodeMessage(
      method: method,
      cls: StunClass.request,
      attributes: finalAttrs,
      key: key,
      integrity: integrity,
      fingerprint: context.useFingerprint,
    );
    // In progress before it is sent: a synchronous answer finds it.
    _pendingTransactionId = result.transactionId;
    _pendingAuth = key == null
        ? null
        : _PendingAuth(
            context.authMech,
            key,
            integrity,
            authenticated ? u : null,
            userhash,
            authenticated ? r : null,
            context.password);
    _integrityDiscarded = false;
    _startRetransmission(result.buf);
    _ev.emit('message', [result.buf]);
    cb?.call(null, result.transactionId);
  }

  // -------------------------------------------------------- setContext --

  /// Update the context: keys as in the JS `set_context` (`source`, `realm`,
  /// `nonce`, `username`, `password`, `authMech`, `secret`, `software`,
  /// `relayIp`, `externalIp`, `credentials`, `relayAddress`, and the peer
  /// policy keys). A key present with null sets null.
  void setContext(Map<String, Object?> o) {
    var changed = false;
    var policyChanged = false;
    void policy<T>(String k, T current, void Function(T) set) {
      if (o.containsKey(k) && o[k] != current) {
        set(o[k] as T);
        policyChanged = true;
      }
    }

    policy<bool>('allowLoopback', context.allowLoopback,
        (v) => context.allowLoopback = v);
    policy<bool>('allowMulticast', context.allowMulticast,
        (v) => context.allowMulticast = v);
    policy<bool>('allowPrivatePeers', context.allowPrivatePeers,
        (v) => context.allowPrivatePeers = v);
    policy<List<String>?>(
        'allowedPeers', context.allowedPeers, (v) => context.allowedPeers = v);
    policy<List<String>?>(
        'deniedPeers', context.deniedPeers, (v) => context.deniedPeers = v);
    if (policyChanged) _peerPolicy = _makePolicy();

    void field<T>(String k, T current, void Function(T) set) {
      if (o.containsKey(k) && o[k] != current) {
        set(o[k] as T);
        changed = true;
      }
    }

    field<StunAddress?>('source', context.source, (v) => context.source = v);
    field<String?>('realm', context.realm, (v) => context.realm = v);
    field<String?>('nonce', context.nonce, (v) => context.nonce = v);
    field<String?>('username', context.username, (v) => context.username = v);
    field<String?>('password', context.password, (v) => context.password = v);
    field<String>('authMech', context.authMech, (v) => context.authMech = v);
    field<String?>('secret', context.secret, (v) => context.secret = v);
    field<String?>('software', context.software, (v) => context.software = v);
    field<String?>('relayIp', context.relayIp, (v) => context.relayIp = v);
    field<String?>(
        'externalIp', context.externalIp, (v) => context.externalIp = v);
    if (o.containsKey('credentials')) {
      context.credentials = {...?(o['credentials'] as Map<String, String>?)};
      changed = true;
    }
    final alloc = context.allocation;
    if (o.containsKey('relayAddress') && alloc != null) {
      alloc.relayAddress = o['relayAddress'] as StunAddress;
      changed = true;
    }
    if (changed) _ev.emit('contextChanged', [context]);
  }

  // ------------------------------------------------------ auto-refresh --

  Timer? _refreshTimer;
  var _permissionTimers = <String, Timer>{};
  var _channelTimers = <int, Timer>{};
  bool _autoRefresh = false;

  /// Refresh allocations (lifetime − 60 s, at least 30 s) automatically.
  void enableAutoRefresh() => _autoRefresh = true;

  void _scheduleAllocationRefresh(int lifetime) {
    if (!_autoRefresh || context.isServer) return;
    _refreshTimer?.cancel();
    final delay = max((lifetime - 60) * 1000, 30000);
    _refreshTimer = Timer(Duration(milliseconds: delay), () {
      if (context.state == 'closed') return;
      _sendClientRequest(StunMethod.refresh,
          [StunAttribute(StunAttr.lifetime, lifetime)], null);
    });
  }

  /// Re-create permissions for [peers] every 4 minutes (they last 5).
  void schedulePermissionRefresh(List<Object> peers) {
    if (!_autoRefresh || context.isServer) return;
    final ps = peers.map(_peer).toList();
    final key = ps.map((p) => p.ip).join(',');
    _permissionTimers[key]?.cancel();
    _permissionTimers[key] = Timer(const Duration(minutes: 4), () {
      if (context.state == 'closed') return;
      _sendClientRequest(
          StunMethod.createPermission,
          [for (final p in ps) StunAttribute(StunAttr.xorPeerAddress, p)],
          null);
      schedulePermissionRefresh(peers);
    });
  }

  /// Re-bind [channel] every 9 minutes (bindings last 10).
  void scheduleChannelRefresh(int channel, Object peer) {
    if (!_autoRefresh || context.isServer) return;
    _channelTimers[channel]?.cancel();
    _channelTimers[channel] = Timer(const Duration(minutes: 9), () {
      if (context.state == 'closed') return;
      _sendClientRequest(
          StunMethod.channelBind,
          [
            StunAttribute(StunAttr.channelNumber, channel),
            StunAttribute(StunAttr.xorPeerAddress, _peer(peer)),
          ],
          null);
      scheduleChannelRefresh(channel, peer);
    });
  }

  void _clearRefreshTimers() {
    _refreshTimer?.cancel();
    _refreshTimer = null;
    for (final t in _permissionTimers.values) {
      t.cancel();
    }
    _permissionTimers = {};
    for (final t in _channelTimers.values) {
      t.cancel();
    }
    _channelTimers = {};
  }

  void close() {
    _stopRetransmission();
    _clearRefreshTimers();
    _clientChannels = {};
    if (context.allocation != null) _expireAllocation();
    context.state = 'closed';
    _ev.emit('close');
  }

  // --------------------------------------------------------------- API --

  void addUser(String username, String password) =>
      context.credentials[username] = password;
  void removeUser(String username) => context.credentials.remove(username);

  /// Server: relay [data] from [peer] in a Data indication.
  void sendData(StunAddress peer, List<int> data) =>
      _sendIndication(StunMethod.data, [
        StunAttribute(StunAttr.xorPeerAddress, peer),
        StunAttribute(StunAttr.data, Uint8List.fromList(data)),
      ]);

  /// RFC 8656 §11.5: relaying to [peer] hit an ICMP error.
  void sendIcmpError(StunAddress peer, IcmpValue icmp) =>
      _sendIndication(StunMethod.data, [
        StunAttribute(StunAttr.xorPeerAddress, peer),
        StunAttribute(StunAttr.icmp, icmp),
      ]);

  void sendChannelData(int channel, List<int> data) =>
      _ev.emit('message', [encodeChannelData(channel, data)]);

  StunAddress? getPeerByChannel(int n) =>
      context.isServer ? _getPeerByChannel(n) : _getClientChannelPeer(n);

  int? getChannelByPeer(String ip, int port) => context.isServer
      ? _getChannelByPeer(ip, port)
      : _getClientChannelByPeer(ip, port);

  Allocation? getAllocation() => context.allocation;

  ({int bytesIn, int bytesOut, int packetsIn, int packetsOut}) getBandwidth() =>
      (
        bytesIn: context.bytesIn,
        bytesOut: context.bytesOut,
        packetsIn: context.packetsIn,
        packetsOut: context.packetsOut,
      );

  /// Answer [msg] with 300 Try Alternate.
  void redirect(StunMessage msg, StunAddress alternateServer) =>
      _sendRedirect(msg, alternateServer);

  /// RFC 6062 §5.3: a peer connected to the client's TCP relay.
  void connectionAttempt(StunAddress peer, int connectionId) =>
      _sendIndication(StunMethod.connectionAttempt, [
        StunAttribute(StunAttr.xorPeerAddress, peer),
        StunAttribute(StunAttr.connectionId, connectionId),
      ]);

  static StunAddress _peer(Object p) =>
      p is StunAddress ? p : StunAddress(p as String, 0);

  // Client requests; cb(err, transactionId) once sent.
  void binding(
          [List<StunAttribute> attrs = const [],
          void Function(Object?, Uint8List?)? cb]) =>
      _sendClientRequest(StunMethod.binding, attrs, cb);

  void allocate(
      {int transport = StunTransport.udp,
      int? lifetime,
      bool dontFragment = false,
      Object? evenPort,
      Uint8List? reservationToken,
      int? requestedAddressFamily,
      void Function(Object?, Uint8List?)? cb}) {
    _sendClientRequest(
        StunMethod.allocate,
        [
          StunAttribute(StunAttr.requestedTransport, transport),
          if (lifetime != null && lifetime != 0)
            StunAttribute(StunAttr.lifetime, lifetime),
          if (dontFragment) const StunAttribute(StunAttr.dontFragment, true),
          if (evenPort != null && evenPort != false)
            StunAttribute(StunAttr.evenPort, evenPort),
          if (reservationToken != null)
            StunAttribute(StunAttr.reservationToken, reservationToken),
          if (requestedAddressFamily != null && requestedAddressFamily != 0)
            StunAttribute(
                StunAttr.requestedAddressFamily, requestedAddressFamily),
        ],
        cb);
  }

  void refresh([int? lifetime, void Function(Object?, Uint8List?)? cb]) =>
      _sendClientRequest(
          StunMethod.refresh,
          [if (lifetime != null) StunAttribute(StunAttr.lifetime, lifetime)],
          cb);

  void createPermission(Object peers,
      [void Function(Object?, Uint8List?)? cb]) {
    final list = peers is List ? peers.cast<Object>() : [peers];
    _sendClientRequest(
        StunMethod.createPermission,
        [
          for (final p in list) StunAttribute(StunAttr.xorPeerAddress, _peer(p))
        ],
        cb);
  }

  void channelBind(int channel, Object peer,
          [void Function(Object?, Uint8List?)? cb]) =>
      _sendClientRequest(
          StunMethod.channelBind,
          [
            StunAttribute(StunAttr.channelNumber, channel),
            StunAttribute(StunAttr.xorPeerAddress, _peer(peer)),
          ],
          cb);

  /// Client: a Send indication.
  void send(Object peer, List<int> data) => _sendIndication(StunMethod.send, [
        StunAttribute(StunAttr.xorPeerAddress, _peer(peer)),
        StunAttribute(StunAttr.data, Uint8List.fromList(data)),
      ]);

  void connect(Object peer, [void Function(Object?, Uint8List?)? cb]) =>
      _sendClientRequest(StunMethod.connect,
          [StunAttribute(StunAttr.xorPeerAddress, _peer(peer))], cb);

  void connectionBind(int connectionId,
          [void Function(Object?, Uint8List?)? cb]) =>
      _sendClientRequest(StunMethod.connectionBind,
          [StunAttribute(StunAttr.connectionId, connectionId)], cb);
}
