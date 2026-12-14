// Port of src/ice_mdns.js: the mDNS <-> ICE bridge
// (draft-ietf-mmusic-mdns-ice-candidates). Everything the ICE agent needs to
// know about mDNS lives here:
//
//   resolve(name)  - inbound: a peer sent a ".local" candidate; turn it into
//                    an IP under the draft's rules.
//   register(ip)   - outbound: conceal one of OUR host addresses behind a
//                    fresh UUID ".local" name.
//
// Port 5353 is a per-process resource, so every caller gets a handle onto ONE
// lazily created backend; the last release destroys it (unless it was
// injected - an injected instance belongs to the application).
//
// Draft rules enforced here:
//   * only strict UUID ".local" names are resolved (isResolvableMdnsCandidate:
//     hostile peers must not aim our checks at "printer.local");
//   * a resolution yielding more than one address is discarded;
//   * one registered name per local address, reused across candidates;
//   * registration skips the RFC 6762 probe (§3.1.1 permits it for UUIDs).
//
// Differences from the JS: Futures instead of callbacks; a backend factory
// stands in for the lazily imported mdns-local module (and its mdnsOptions).

import 'dart:async';
import 'dart:math';

import 'candidate.dart';
import 'mdns_backend.dart';

export 'mdns_backend.dart'
    show MdnsBackend, MdnsException, MdnsRegistration, UdpMdnsBackend;

typedef MdnsBackendFactory = Future<MdnsBackend> Function();

const defaultMdnsTimeout = Duration(seconds: 3);

/// A random (version 4) UUID, RFC 9562 §5.4.
String randomMdnsUuid([Random? random]) {
  final r = random ?? _secureRandom;
  final b = [for (var i = 0; i < 16; i++) r.nextInt(256)];
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  final h = b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
  return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-'
      '${h.substring(16, 20)}-${h.substring(20)}';
}

final _secureRandom = Random.secure();

class _Shared {
  MdnsBackend? instance;
  bool owned = false; // did WE create it (so destroy it at refs == 0)?
  int refs = 0;
  Future<void>? creating;
}

final _shared = _Shared();

// hostname -> waiters. Deduped here too: an injected backend may not.
var _pendingResolves = <String, List<Completer<String>>>{};

// ip -> one outbound registration.
var _registrations = <String, _Registration>{};

class _Registration {
  final String name;
  MdnsRegistration? handle;
  int refs = 1;

  _Registration(this.name);
}

/// Handles currently holding the shared backend.
int get mdnsActiveHandles => _shared.refs;

/// Acquire a handle on the process-wide mDNS backend.
///
/// [instance] - an injected backend (not owned; never destroyed here).
/// [factory] - creates the backend when none is live (default:
///   [UdpMdnsBackend.bind]); concurrent acquires share one creation.
/// [timeout] - per-resolve timeout; null or zero means 3 s.
/// [unicast] - set the QU bit on resolve queries.
Future<MdnsHandle> acquireMdns(
    {MdnsBackend? instance,
    MdnsBackendFactory? factory,
    Duration? timeout,
    bool unicast = false}) async {
  final t = timeout == null || timeout == Duration.zero
      ? defaultMdnsTimeout
      : timeout;
  if (instance != null) {
    // Joins a live backend if there is one (the JS does the same, though its
    // comment says the injected one would serve this handle).
    if (_shared.instance == null) {
      _shared.instance = instance;
      _shared.owned = false;
    }
  } else {
    // Loop: a backend created for us can be forgotten again before we resume.
    while (_shared.instance == null) {
      await (_shared.creating ??= _create(factory ?? UdpMdnsBackend.bind));
    }
  }
  _shared.refs++;
  return MdnsHandle._(t, unicast);
}

Future<void> _create(MdnsBackendFactory factory) async {
  try {
    // Future.sync: a factory that throws synchronously must still suspend
    // first, or `creating` is cleared before it is set.
    final b = await Future.sync(factory);
    if (_shared.instance == null) {
      _shared.instance = b;
      _shared.owned = true;
    } else {
      // An injected instance arrived while we were creating; JS cannot race
      // here (its construction is synchronous), so ours is surplus.
      unawaited(_destroyQuietly(b));
    }
  } finally {
    _shared.creating = null;
  }
}

Future<void> _destroyQuietly(MdnsBackend b) async {
  try {
    await b.destroy();
  } catch (_) {}
}

MdnsException _stateError() =>
    MdnsException('ice_mdns: handle released', 'EMDNSRELEASED');

class MdnsHandle {
  final Duration timeout;
  final bool unicast;
  bool _released = false;

  // Addresses this handle registered (with multiplicity): it may give back
  // only its own (the JS let any handle drop any registration).
  final _mine = <String, int>{};

  MdnsHandle._(this.timeout, this.unicast);

  bool get released => _released;

  /// Resolve an inbound ".local" candidate address to a single IP. Fails with
  /// [MdnsException] code EMDNSFORMAT (not a strict UUID .local name),
  /// EMDNSAMBIGUOUS (more than one address), EMDNSRELEASED, or the backend's
  /// own error.
  Future<String> resolve(String hostname) {
    if (_released) return Future.error(_stateError());
    if (!isResolvableMdnsCandidate(hostname)) {
      return Future.error(MdnsException(
          'mDNS candidate rejected: not a single UUID label + .local '
              '(draft-ietf-mmusic-mdns-ice-candidates §3.1/§3.2): $hostname',
          'EMDNSFORMAT'));
    }
    final c = Completer<String>();
    final pending = _pendingResolves[hostname];
    if (pending != null) {
      pending.add(c);
      return c.future;
    }
    final waiters = [c];
    _pendingResolves[hostname] = waiters;

    Future<List<String>> f;
    try {
      f = _shared.instance!
          .resolveHostname(hostname, timeout: timeout, unicast: unicast);
    } catch (e, st) {
      f = Future.error(e, st);
    }
    void finish(Object? err, List<String>? addresses) {
      // Only our own waiters: after a last release these were already failed
      // and a new generation may be waiting on the same name (the JS takes
      // whatever list is there, delivering a stale result).
      if (!identical(_pendingResolves[hostname], waiters)) return;
      _pendingResolves.remove(hostname);
      Object? out;
      String? ip;
      if (err != null) {
        out = err;
      } else if (addresses == null || addresses.isEmpty) {
        out = MdnsException('mDNS resolution returned no addresses: $hostname');
      } else if (addresses.length > 1) {
        out = MdnsException(
            'mDNS candidate rejected: resolved to multiple addresses '
                '(draft: SHOULD ignore): $hostname',
            'EMDNSAMBIGUOUS');
      } else {
        ip = addresses[0];
      }
      for (final w in waiters) {
        if (out != null) {
          w.completeError(out);
        } else {
          w.complete(ip);
        }
      }
    }

    f.then((a) => finish(null, a), onError: (Object e) => finish(e, null));
    return c.future;
  }

  /// Register (or reuse) a concealment name for one of OUR addresses:
  /// "`<uuid>`.local", announced already.
  Future<String> register(String ip) async {
    if (_released) throw _stateError();
    final existing = _registrations[ip];
    if (existing != null) {
      existing.refs++;
      _mine[ip] = (_mine[ip] ?? 0) + 1;
      return existing.name;
    }
    final uuid = randomMdnsUuid();
    final entry = _Registration('$uuid.local');
    _registrations[ip] = entry;
    try {
      entry.handle =
          _shared.instance!.claimHost(uuid, addresses: [ip], skipProbe: true);
    } catch (_) {
      _registrations.remove(ip);
      rethrow;
    }
    _mine[ip] = (_mine[ip] ?? 0) + 1;
    return entry.name;
  }

  /// Drop one reference to a registered address; goodbye at zero.
  void unregister(String ip) {
    final n = _mine[ip];
    if (_released || n == null) return;
    if (n <= 1) {
      _mine.remove(ip);
    } else {
      _mine[ip] = n - 1;
    }
    final entry = _registrations[ip];
    if (entry == null) return;
    entry.refs--;
    if (entry.refs > 0) return;
    _registrations.remove(ip);
    try {
      entry.handle?.stop();
    } catch (_) {}
  }

  /// Release this handle's hold on the shared backend. Idempotent. The state
  /// changes at once; the Future waits for an owned backend's destroy.
  Future<void> release() async {
    if (_released) return;
    _released = true;
    _shared.refs--;
    if (_shared.refs > 0) return;

    for (final r in _registrations.values) {
      try {
        r.handle?.stop();
      } catch (_) {}
    }
    _registrations = {};

    final pending = _pendingResolves;
    _pendingResolves = {};
    for (final ws in pending.values) {
      for (final w in ws) {
        w.completeError(_stateError());
      }
    }

    final inst = _shared.instance;
    final owned = _shared.owned;
    _shared.instance = null;
    _shared.owned = false;
    if (owned && inst != null) await _destroyQuietly(inst);
  }
}
