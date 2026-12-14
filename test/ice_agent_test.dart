// The ICE agent (port of ice_agent.js) on a fake network driven by
// fake_async: the libwebrtc check scheduler and pair state machine, the
// selection rules, nomination, role conflicts, peer-reflexive candidates,
// lite liveness, restart, the per-phase candidate policy, gathering (host,
// srflx, relay, mDNS, port mapping through fakes) and the bug fixes the
// JavaScript's comments record. Real sockets: ice_agent_e2e_test.dart.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:fake_async/fake_async.dart';
import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

/* ============================ Fake network ============================ */

class Sent {
  final String fromIp, toIp;
  final int fromPort, toPort;
  final Uint8List data;
  Sent(this.fromIp, this.fromPort, this.toIp, this.toPort, this.data);
  StunMessage? get stun => isStun(data) ? decodeMessage(data) : null;
}

class FakeNet {
  final _bound = <String, FakeSocket>{};

  /// Source NAT: private IP -> public IP (same port).
  final nat = <String, String>{};
  int latency = 5;
  int Function(Sent s)? latencyOf;
  bool Function(Sent s)? blocked;
  final failBind = <String>{};
  int _nextPort = 40000;
  final sent = <Sent>[];

  FakeSocket socket(String ip, {int? port, String? family}) {
    final s = FakeSocket(
        this, ip, port ?? _nextPort++, family ?? addressFamilyOf(ip));
    _bound['${s.ip}:${s.port}'] = s;
    return s;
  }

  Future<IceSocket> bind(String ip, String family, IcePacketHandler onMessage,
      void Function(Object) onError, int bufferSize) async {
    if (failBind.contains(ip)) {
      throw SocketException('EADDRNOTAVAIL', address: InternetAddress(ip));
    }
    return socket(ip, family: family)..onMessage = onMessage;
  }

  List<FakeSocket> get sockets => _bound.values.toList();

  void deliver(FakeSocket from, String toIp, int toPort, Uint8List data) {
    final s = Sent(nat[from.ip] ?? from.ip, from.port, toIp, toPort, data);
    sent.add(s);
    if (blocked?.call(s) ?? false) return;
    Timer(Duration(milliseconds: latencyOf?.call(s) ?? latency), () {
      var dst = _bound['$toIp:$toPort'];
      if (dst == null) {
        for (final e in nat.entries) {
          if (e.value == toIp) dst ??= _bound['${e.key}:$toPort'];
        }
      }
      if (dst == null || dst.closed) return;
      dst.onMessage
          ?.call(data, IceRemoteInfo(s.fromIp, s.fromPort, size: data.length));
    });
  }

  /// A STUN server answering Binding with the source it saw.
  FakeSocket stunServer(String ip, [int port = 3478]) {
    final s = socket(ip, port: port);
    s.onMessage = (d, r) {
      final m = decodeMessage(d);
      if (m == null || m.cls != StunClass.request) return;
      s.send(
          encodeMessage(
              cls: StunClass.success,
              transactionId: m.transactionId,
              attributes: [
                StunAttribute(
                    StunAttr.xorMappedAddress, StunAddress(r.address, r.port))
              ]).buf,
          r.port,
          r.address);
    };
    return s;
  }
}

class FakeSocket implements IceSocket {
  final FakeNet net;
  final String ip;
  final int port;
  final String family;
  IcePacketHandler? onMessage;
  bool closed = false;
  FakeSocket(this.net, this.ip, this.port, this.family);

  @override
  IceSocketAddress address() {
    if (closed) throw StateError('closed');
    return IceSocketAddress(ip, port, family);
  }

  @override
  void send(Uint8List data, int port, String ip,
      [void Function(Object error)? onError]) {
    if (closed) return;
    net.deliver(this, ip, port, data);
  }

  @override
  void close() => closed = true;
}

/// A TURN client over the fake network: the relayed address is a socket of
/// its own; data reaches it only from peers with a permission.
class FakeTurn implements IceTurnClient {
  final FakeNet net;
  final String relayIp;
  FakeSocket? relay;
  Object? connectError;
  Object? allocateError;
  Completer<void>? holdAllocate;
  bool closed = false;
  final permissions = <String>[];
  final sends = <(String, int, Uint8List)>[];
  void Function(String ip, int port, Uint8List data)? _onData;
  FakeTurn(this.net, this.relayIp);

  @override
  Future<void> connect() async {
    if (connectError != null) throw connectError!;
  }

  @override
  Future<StunAddress> allocate({int lifetime = 600}) async {
    if (holdAllocate != null) await holdAllocate!.future;
    if (allocateError != null) throw allocateError!;
    final r = relay = net.socket(relayIp);
    r.onMessage = (d, ri) {
      if (!permissions.contains(ri.address)) return;
      _onData?.call(ri.address, ri.port, d);
    };
    return StunAddress(r.ip, r.port);
  }

  @override
  set onData(void Function(String ip, int port, Uint8List data)? cb) =>
      _onData = cb;

  @override
  void createPermission(String ip, int port, void Function(Object? err) cb) {
    permissions.add(ip);
    cb(null);
  }

  @override
  int? getChannelByPeer(String ip, int port) => null;

  @override
  void send(String ip, int port, Uint8List data) {
    sends.add((ip, port, data));
    relay?.send(data, port, ip);
  }

  @override
  void sendChannel(int channel, Uint8List data) {}

  @override
  void close() {
    closed = true;
    relay?.close();
  }
}

/// A hand-driven ICE peer on one fake socket: crafts checks, answers the
/// agent's.
class RawPeer {
  final FakeSocket sock;
  final String ufrag;
  final String pwd;
  final requests = <(StunMessage, IceRemoteInfo)>[];
  final times = <int>[];
  final responses = <StunMessage>[];
  final other = <Uint8List>[];

  /// Answer the agent's checks: null - success; an int - that error code.
  bool answer = true;
  int dropNext = 0;
  int? errorCode;
  bool signErrors = true;
  bool noMapped = false;

  /// XOR-MAPPED-ADDRESS to report instead of the true source.
  StunAddress? mappedOverride;
  String? agentUfrag;
  String? agentPwd;

  RawPeer(FakeNet net, String ip,
      {this.ufrag = 'peer', this.pwd = 'peerpasswordpeerpassword'})
      : sock = net.socket(ip) {
    sock.onMessage = _on;
  }

  String get ip => sock.ip;
  int get port => sock.port;

  IceCandidate get candidate => IceCandidate(
      foundation: 'f1',
      component: 1,
      protocol: 'udp',
      priority: computeCandidatePriority('host'),
      ip: ip,
      port: port,
      type: 'host');

  /// Point at [agent]: credentials both ways and our candidate.
  void attach(IceAgent agent, {bool iceLite = false, bool candidate = true}) {
    agentUfrag = agent.localParameters.ufrag;
    agentPwd = agent.localParameters.pwd;
    agent.setRemoteParameters(ufrag: ufrag, pwd: pwd, iceLite: iceLite);
    if (candidate) agent.addRemoteCandidate(this.candidate);
  }

  void addCandidateTo(IceAgent agent) => agent.addRemoteCandidate(candidate);

  void _on(Uint8List d, IceRemoteInfo r) {
    final m = decodeMessage(d);
    if (m == null) {
      other.add(d);
      return;
    }
    if (m.cls != StunClass.request) {
      responses.add(m);
      return;
    }
    requests.add((m, r));
    times.add(clock.now().millisecondsSinceEpoch);
    if (!answer) return;
    if (dropNext > 0) {
      dropNext--;
      return;
    }
    final code = errorCode;
    sock.send(
        encodeMessage(
                cls: code == null ? StunClass.success : StunClass.error,
                transactionId: m.transactionId,
                attributes: [
                  if (code == null && !noMapped)
                    StunAttribute(StunAttr.xorMappedAddress,
                        mappedOverride ?? StunAddress(r.address, r.port))
                  else if (code != null)
                    StunAttribute(StunAttr.errorCode, StunErrorValue(code)),
                ],
                key: code == null || signErrors
                    ? computeShortTermKey(pwd)
                    : null)
            .buf,
        r.port,
        r.address);
  }

  /// Send a check to the agent at ([ip], [port]).
  Uint8List check(String ip, int port,
      {bool? controlling,
      List<int>? tieBreaker,
      bool useCandidate = false,
      bool integrity = true,
      String? username,
      String? key,
      int? priority}) {
    final enc = encodeMessage(
      attributes: [
        StunAttribute(StunAttr.username, username ?? '$agentUfrag:$ufrag'),
        StunAttribute(
            StunAttr.priority, priority ?? computeCandidatePriority('prflx')),
        if (controlling == true)
          StunAttribute(StunAttr.iceControlling,
              Uint8List.fromList(tieBreaker ?? List.filled(8, 0))),
        if (controlling == false)
          StunAttribute(StunAttr.iceControlled,
              Uint8List.fromList(tieBreaker ?? List.filled(8, 0))),
        if (useCandidate) const StunAttribute(StunAttr.useCandidate, true),
      ],
      key: integrity ? computeShortTermKey(key ?? agentPwd!) : null,
    );
    sock.send(enc.buf, port, ip);
    return enc.transactionId;
  }

  StunMessage? responseTo(Uint8List tid) {
    for (final r in responses) {
      if (_eq(r.transactionId, tid)) return r;
    }
    return null;
  }
}

bool _eq(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

int? errorCodeOf(StunMessage? m) {
  final e = m?.getAttribute(StunAttr.errorCode);
  return e is StunErrorValue ? e.code : null;
}

/* ============================== Harness ============================== */

/// Agents of one test, their events, and the fake network.
class World {
  final net = FakeNet();
  final agents = <IceAgent>[];
  final errors = <Object>[];
  final turns = <FakeTurn>[];

  IceAgent agent({
    String? ip = '10.0.0.1',
    List<NetIf>? ifaces,
    String mode = 'full',
    bool? controlling,
    bool trickle = true,
    List<IceServer> iceServers = const [],
    String policy = 'all',
    IceMdnsOptions? mdns,
    IcePortMappingOptions? portMapping,
    String turnRelayIp = '192.0.2.50',
    IceHostResolver? resolveHost,
    int? liteDisconnectMs,
    int? liteFailedMs,
    int? liteTickMs,
  }) {
    final a = IceAgent(IceAgentOptions(
      mode: mode,
      controlling: controlling,
      trickle: trickle,
      iceServers: iceServers,
      iceTransportPolicy: policy,
      mdns: mdns,
      portMapping: portMapping,
      listInterfaces: () async =>
          ifaces ?? [if (ip != null) NetIf(ip, v4: !ip.contains(':'))],
      bindSocket: net.bind,
      resolveHost: resolveHost ?? (h, f) async => null,
      turnClientFactory: (s) {
        final t = FakeTurn(net, turnRelayIp);
        turns.add(t);
        return t;
      },
      liteDisconnectMs: liteDisconnectMs,
      liteFailedMs: liteFailedMs,
      liteLivenessTickMs: liteTickMs,
    ));
    a.on('error', (Object e) => errors.add(e));
    agents.add(a);
    return a;
  }

  /// A lite agent on a shared fake socket (the server scenario).
  IceAgent lite(String ip,
      {List<IceAnnouncedAddress>? announced,
      FakeSocket? tcp,
      int? liteDisconnectMs,
      int? liteFailedMs,
      int? liteTickMs}) {
    final s = net.socket(ip);
    final a = IceAgent(IceAgentOptions(
      socket: s,
      tcpSocket: tcp,
      announcedAddresses: announced,
      liteDisconnectMs: liteDisconnectMs,
      liteFailedMs: liteFailedMs,
      liteLivenessTickMs: liteTickMs,
    ));
    s.onMessage = a.handlePacket;
    a.on('error', (Object e) => errors.add(e));
    agents.add(a);
    return a;
  }

  /// Signal [a] and [b] to each other: credentials, trickled candidates.
  void link(IceAgent a, IceAgent b) {
    a.on('candidate', (IceAgentCandidate? c) => b.addRemoteCandidate(c));
    b.on('candidate', (IceAgentCandidate? c) => a.addRemoteCandidate(c));
    final pa = a.localParameters, pb = b.localParameters;
    a.setRemoteParameters(ufrag: pb.ufrag!, pwd: pb.pwd!, iceLite: pb.iceLite);
    b.setRemoteParameters(ufrag: pa.ufrag!, pwd: pa.pwd!, iceLite: pa.iceLite);
  }

  void closeAll() {
    for (final a in agents) {
      a.close();
    }
  }
}

/// Run [body] in fake time; every agent is closed after, and no 'error'
/// may have been swallowed.
void fake(void Function(FakeAsync async, World w) body) {
  fakeAsync((async) {
    final w = World();
    body(async, w);
    w.closeAll();
    async.flushTimers(flushPeriodicTimers: false);
    expect(w.errors, isEmpty, reason: 'agent errors');
  });
}

void ms(FakeAsync async, int n) => async.elapse(Duration(milliseconds: n));

/// Records an agent's events.
class Rec {
  final states = <String>[];
  final gathering = <String>[];
  final candidates = <IceAgentCandidate?>[];
  final selected = <IcePair>[];
  final roles = <String>[];
  final packets = <(Uint8List, IceRemoteInfo)>[];
  final candidateErrors = <IceCandidateError>[];
  final restarts = <IceParameters>[];
  final localParams = <IceParameters>[];
  Rec(IceAgent a) {
    a.on('statechange', (String s, String _) => states.add(s));
    a.on('gatheringstatechange', (String s, String _) => gathering.add(s));
    a.on('candidate', (IceAgentCandidate? c) => candidates.add(c));
    a.on('selectedpair', (IcePair p, IcePair? _) => selected.add(p));
    a.on('rolechange', (String r) => roles.add(r));
    a.on('packet',
        (Uint8List b, IceRemoteInfo r, PacketKind _) => packets.add((b, r)));
    a.on('candidateerror', (IceCandidateError e) => candidateErrors.add(e));
    a.on('restart', (IceParameters p) => restarts.add(p));
    a.on('localparameters', (IceParameters p) => localParams.add(p));
  }
}

final media = Uint8List.fromList([0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);

void main() {
  group('construction', () {
    test('credentials: a 4-char ufrag and a 22-char pwd of ice-chars', () {
      for (var i = 0; i < 20; i++) {
        final a = IceAgent(const IceAgentOptions());
        final p = a.localParameters;
        expect(p.ufrag, hasLength(4));
        expect(p.pwd, hasLength(22));
        expect(RegExp(r'^[A-Za-z0-9+/]+$').hasMatch(p.ufrag! + p.pwd!), isTrue);
        a.close();
      }
    });

    test('given credentials are kept', () {
      final a = IceAgent(IceAgentOptions(ufrag: 'abcd', pwd: 'p' * 22));
      expect(a.localParameters.ufrag, 'abcd');
      expect(a.localParameters.pwd, 'p' * 22);
      a.close();
    });

    test(
        'mode and role defaults: full controlling, lite (shared socket) '
        'controlled; explicit values win', () {
      final net = FakeNet();
      final full = IceAgent(const IceAgentOptions());
      expect((full.context.mode, full.role), ('full', 'controlling'));
      final lite = IceAgent(IceAgentOptions(socket: net.socket('10.0.0.1')));
      expect((lite.context.mode, lite.role), ('lite', 'controlled'));
      expect(lite.localParameters.iceLite, isTrue);
      final fullShared = IceAgent(
          IceAgentOptions(socket: net.socket('10.0.0.1'), mode: 'full'));
      expect(
          (fullShared.context.mode, fullShared.role), ('full', 'controlling'));
      final ctl = IceAgent(const IceAgentOptions(controlling: false));
      expect(ctl.role, 'controlled');
      for (final a in [full, lite, fullShared, ctl]) {
        a.close();
      }
    });

    test('a shared socket must be bound', () {
      final s = FakeNet().socket('10.0.0.1')..closed = true;
      expect(() => IceAgent(IceAgentOptions(socket: s)), throwsArgumentError);
      expect(() => IceAgent(IceAgentOptions(socket6: s)), throwsArgumentError);
    });

    test('socketBufferSize is checked', () {
      expect(() => IceAgent(const IceAgentOptions(socketBufferSize: -1)),
          throwsRangeError);
    });

    test('tie-breakers compare as 8-byte big-endian numbers', () {
      expect(
          compareIceTieBreakers(
              [1, 0, 0, 0, 0, 0, 0, 0], [0, 9, 9, 9, 9, 9, 9, 9]),
          1);
      expect(
          compareIceTieBreakers(
              [0, 0, 0, 0, 0, 0, 0, 1], [0, 0, 0, 0, 0, 0, 0, 2]),
          -1);
      expect(compareIceTieBreakers(List.filled(8, 7), List.filled(8, 7)), 0);
      expect(compareIceTieBreakers(null, List.filled(8, 7)), 0);
    });

    test('ICE server URIs: wire.parseUri, then the scheme:host:port fallback',
        () {
      expect(parseIceServerUri('stun:Example.ORG')!.host, 'example.org');
      expect(parseIceServerUri('turns:h.example:5350')!.port, 5350);
      final f = parseIceServerUri('TURN:relay.example:3479:junk')!;
      expect((f.scheme, f.host, f.port, f.isTurn),
          ('turn', 'relay.example', 3479, true));
      expect(parseIceServerUri('http://x'), isNull);
      expect(parseIceServerUri(''), isNull);
    });
  });

  group('connectivity', () {
    test(
        'full <-> full: both connect on the same pair and carry packets both '
        'ways', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        final b = w.agent(ip: '10.0.0.2', controlling: false);
        final ra = Rec(a), rb = Rec(b);
        w.link(a, b);
        a.gather();
        b.gather();
        ms(async, 300);
        expect(a.state, 'connected');
        expect(b.state, 'connected');
        expect(ra.states, ['checking', 'connected']);
        expect(rb.states, ['checking', 'connected']);
        expect(a.selectedPair!.nominated, isTrue);
        expect(b.selectedPair!.nominated, isTrue);
        expect(a.selectedPair!.remote.port, b.selectedPair!.local.port);
        expect(a.send(media), isTrue);
        expect(b.send(Uint8List.fromList([0x81, 0xc8, 1, 2])), isTrue);
        ms(async, 20);
        expect(rb.packets.single.$1, media);
        expect(rb.packets.single.$2.address, '10.0.0.1');
        expect(ra.packets.single.$1, [0x81, 0xc8, 1, 2]);
        expect(a.gatheringState, 'complete');
        expect(ra.candidates.last, isNull);
      });
    });

    test(
        '"connected" is emitted once the selected pair is set: send() works '
        'inside the statechange listener (DTLS first flight)', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        final b = w.agent(ip: '10.0.0.2', controlling: false);
        final sentOnConnect = <bool>[];
        for (final x in [a, b]) {
          x.on('statechange', (String s, String _) {
            if (s == 'connected') {
              sentOnConnect.add(x.selectedPair != null && x.send(media));
            }
          });
        }
        w.link(a, b);
        a.gather();
        b.gather();
        ms(async, 300);
        expect(sentOnConnect, [true, true]);
      });
    });

    test('full controlling <-> lite: the lite side selects the nominated pair',
        () {
      fake((async, w) {
        final l = w.lite('10.0.0.9');
        final a = w.agent(ip: '10.0.0.1', controlling: false);
        final ra = Rec(a), rl = Rec(l);
        w.link(a, l);
        // A lite peer: we MUST be controlling (RFC 8445 §6.1.1).
        expect(a.role, 'controlling');
        expect(ra.roles, ['controlling']);
        l.gather();
        a.gather();
        ms(async, 400);
        expect(l.state, 'connected');
        expect(a.state, 'connected');
        expect(rl.selected, hasLength(1));
        expect(l.selectedPair!.nominated, isTrue);
        expect(l.context.checkList.every((p) => p.pingsSent == 0), isTrue,
            reason: 'lite never checks');
        expect(a.send(media), isTrue);
        expect(l.send(media), isTrue);
        ms(async, 20);
        expect(rl.packets, hasLength(1));
        expect(ra.packets, hasLength(1));
      });
    });

    test('USE-CANDIDATE toward a lite peer only on the selected, working pair',
        () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a, iceLite: true);
        ms(async, 10);
        final first = peer.requests.first.$1;
        expect(first.has(StunAttr.useCandidate), isFalse,
            reason: 'nothing selected yet');
        ms(async, 100);
        expect(a.selectedPair, isNotNull);
        final later = peer.requests.last.$1;
        expect(later.has(StunAttr.useCandidate), isTrue);
        expect(a.selectedPair!.nominated, isTrue);
      });
    });

    test(
        'semi-aggressive nomination: USE-CANDIDATE on every check until a '
        'pair works', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 500);
        expect(peer.requests.length, greaterThan(3));
        expect(peer.requests.every((r) => r.$1.has(StunAttr.useCandidate)),
            isTrue);
        // Controlled side never sends it.
        final b = w.agent(ip: '10.0.0.2', controlling: false);
        final peer2 = RawPeer(w.net, '10.0.0.8')..answer = false;
        b.gather();
        ms(async, 1);
        peer2.attach(b);
        ms(async, 200);
        expect(peer2.requests, isNotEmpty);
        expect(peer2.requests.any((r) => r.$1.has(StunAttr.useCandidate)),
            isFalse);
        expect(peer2.requests.first.$1.getAttribute(StunAttr.iceControlled),
            isA<IceTiebreaker>());
      });
    });

    test('every check is a new transaction (never a retransmission)', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 300);
        final ids =
            peer.requests.map((r) => r.$1.transactionId.join(',')).toSet();
        expect(ids.length, peer.requests.length);
        expect(peer.requests.length, greaterThanOrEqualTo(5));
      });
    });

    test(
        'a check carries USERNAME remote:local, PRIORITY of a prflx '
        'candidate, the tie-breaker, integrity and fingerprint', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 10);
        final (m, _) = peer.requests.first;
        expect(m.getAttribute(StunAttr.username),
            'peer:${a.localParameters.ufrag}');
        expect(m.getAttribute(StunAttr.priority),
            computeCandidatePriority('prflx', 65535, 1));
        expect((m.getAttribute(StunAttr.iceControlling) as IceTiebreaker).raw,
            a.context.tieBreaker);
        expect(verifyStunIntegrity(m.raw, m, computeShortTermKey(peer.pwd)),
            isTrue);
      });
    });
  });

  group('check scheduler and pair states (libwebrtc)', () {
    // One local candidate, one answering peer: a single pair.
    (IceAgent, RawPeer) single(FakeAsync async, World w,
        {bool controlling = true}) {
      final peer = RawPeer(w.net, '10.0.0.9');
      final a = w.agent(ip: '10.0.0.1', controlling: controlling);
      a.gather();
      ms(async, 1);
      peer.attach(a);
      return (a, peer);
    }

    test(
        'intervals: 3 checks at 48 ms, then 900 ms until the RTT settles '
        '(> 4 samples), then 2500 ms', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        ms(async, 10000);
        expect(a.state, 'connected');
        final t0 = peer.times.first;
        final d = [for (final t in peer.times) t - t0];
        expect(d.take(7), [0, 48, 96, 1096, 2096, 4596, 7096]);
        final p = a.selectedPair!;
        expect(p.consentRequestsSent, greaterThan(0));
        expect(p.requestsSent, peer.requests.length);
        expect(p.responsesReceived, peer.requests.length);
      });
    });

    test('a check transaction unanswered for 60 s is forgotten', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        ms(async, 3000);
        peer.dropNext = 1;
        while (peer.dropNext > 0) {
          ms(async, 10);
        }
        final sentAt = clock.now().millisecondsSinceEpoch;
        final lost = a.context.pendingTransactions.keys.toList();
        expect(lost, hasLength(1));
        ms(async, 59990 - (clock.now().millisecondsSinceEpoch - sentAt));
        expect(a.context.pendingTransactions.keys, contains(lost.single));
        ms(async, 1100);
        expect(
            a.context.pendingTransactions.keys, isNot(contains(lost.single)));
        expect(a.state, 'connected');
      });
    });

    test('receiving: lost 2.5 s after the last response', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        ms(async, 3000);
        final p = a.selectedPair!;
        expect(p.receiving, isTrue);
        peer.answer = false;
        final last = p.lastReceivedAt;
        while (p.receiving) {
          ms(async, 10);
        }
        final lost = clock.now().millisecondsSinceEpoch - last;
        expect(lost, inInclusiveRange(2500, 2760));
      });
    });

    test(
        'writable -> unreliable after 5 unanswered checks over 5 s '
        '(disconnected), -> timeout after 15 s (failed)', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        final r = Rec(a);
        ms(async, 3000);
        final p = a.selectedPair!;
        peer.answer = false;
        int? unreliableAt, timeoutAt;
        var firstAt = 0;
        for (var i = 0; i < 2000 && timeoutAt == null; i++) {
          ms(async, 10);
          if (firstAt == 0 && p.unanswered > 0) firstAt = p.unansweredFirstAt;
          if (unreliableAt == null && p.writeState == 'unreliable') {
            unreliableAt = clock.now().millisecondsSinceEpoch;
            expect(p.unanswered, greaterThanOrEqualTo(5));
            expect(a.state, 'disconnected');
          }
          if (p.writeState == 'timeout') {
            timeoutAt = clock.now().millisecondsSinceEpoch;
          }
        }
        expect(unreliableAt! - firstAt, inInclusiveRange(5000, 6000));
        expect(timeoutAt! - firstAt, inInclusiveRange(15000, 15300));
        expect(p.state, 'failed');
        expect(a.state, 'failed');
        expect(r.states, ['connected', 'disconnected', 'failed']);
        // RFC 7675 §5.1: no media once consent is gone.
        expect(a.send(media), isFalse);
        // 'failed' latches: the scheduler stops.
        final n = peer.requests.length;
        ms(async, 5000);
        expect(peer.requests.length, n);
      });
    });

    test('an answer restores an unreliable pair (connected again)', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        final r = Rec(a);
        ms(async, 3000);
        peer.answer = false;
        while (a.state != 'disconnected') {
          ms(async, 10);
        }
        peer.answer = true;
        ms(async, 1500);
        expect(a.state, 'connected');
        expect(r.states, ['connected', 'disconnected', 'connected']);
      });
    });

    test('a pair never answered fails after 15 s of checks', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        peer.answer = false;
        final r = Rec(a);
        ms(async, 14900);
        expect(a.state, 'checking');
        ms(async, 400);
        expect(a.state, 'failed');
        expect(r.states, ['failed']);
      });
    });

    test(
        'RTT: first sample as is (clamped to 100 ms), then rtt = (3 rtt + '
        'sample) / 4', () {
      fake((async, w) {
        w.net.latency = 2;
        final (a, peer) = single(async, w);
        ms(async, 30);
        final p = a.selectedPair!;
        expect(p.rttSamples, 1);
        expect(p.rttEstMs, 100, reason: '4 ms clamped up to MIN_RTT');
        expect(p.roundTripTime, closeTo(0.004, 1e-9));
        w.net.latency = 150;
        final before = p.rttSamples;
        while (p.rttSamples == before) {
          ms(async, 10);
        }
        expect(p.rttEstMs, closeTo((3 * 100 + 300) / 4, 0.01));
      });
    });

    test(
        'the transport state is checking while pairs are alive and none '
        'works', () {
      fake((async, w) {
        final (a, peer) = single(async, w);
        peer.answer = false;
        ms(async, 100);
        expect(a.state, 'checking');
        expect(a.context.checkList.single.state, 'in-progress');
      });
    });
  });

  group('selection', () {
    // Two local interfaces, one peer: two pairs of equal priority on
    // different networks.
    (IceAgent, RawPeer) twoPaths(FakeAsync async, World w,
        {bool controlling = true}) {
      final peer = RawPeer(w.net, '10.0.0.9');
      final a = w.agent(ifaces: const [
        NetIf('10.0.0.1', v4: true),
        NetIf('10.0.1.1', v4: true)
      ], controlling: controlling);
      a.gather();
      ms(async, 1);
      peer.attach(a);
      ms(async, 3000);
      return (a, peer);
    }

    IcePair other(IceAgent a) =>
        a.context.checkList.firstWhere((p) => !identical(p, a.selectedPair));

    test('an RTT-only switch must gain at least 10 ms', () {
      fake((async, w) {
        final (a, _) = twoPaths(async, w);
        final r = Rec(a);
        final sel = a.selectedPair!, o = other(a);
        expect(o.writeState, 'writable');
        expect(o.priority, sel.priority);
        o.rttEstMs = sel.rttEstMs - 9;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(sel));
        o.rttEstMs = sel.rttEstMs - 10;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(o));
        expect(r.selected, [o]);
      });
    });

    test('a working pair beats a better-priority pair that does not work', () {
      fake((async, w) {
        final (a, _) = twoPaths(async, w);
        final sel = a.selectedPair!, o = other(a);
        o.priority = sel.priority + 1000;
        o.writeState = 'unreliable';
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(sel));
        sel.writeState = 'unreliable';
        o.writeState = 'writable';
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(o));
      });
    });

    test('priority decides between two working pairs', () {
      fake((async, w) {
        final (a, _) = twoPaths(async, w);
        final o = other(a);
        o.priority += 1;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(o));
      });
    });

    test('receiving counts once it has held for a second on both pairs', () {
      fake((async, w) {
        final (a, _) = twoPaths(async, w);
        final sel = a.selectedPair!, o = other(a);
        final now = clock.now().millisecondsSinceEpoch;
        o.priority = sel.priority - 1; // worse, but receiving
        sel.receiving = false;
        sel.receivingChangedAt = now - 999;
        o.receiving = true;
        o.receivingChangedAt = now - 2000;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(sel), reason: 'changed 999 ms ago');
        sel.receivingChangedAt = now - 1000;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(o));
      });
    });

    test(
        'controlled: a pair the peer nominated outranks a better one it did '
        'not', () {
      fake((async, w) {
        final (a, _) = twoPaths(async, w, controlling: false);
        final sel = a.selectedPair!, o = other(a);
        o.priority = sel.priority - 5;
        o.peerNominated = true;
        o.receiving = sel.receiving = true;
        o.receivingChangedAt = sel.receivingChangedAt;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(o));
        // Controlling: nomination does not rank - priority does.
        a.context.controlling = true;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(sel));
      });
    });

    test('a working backup on another network is checked every 25 s', () {
      fake((async, w) {
        final (a, peer) = twoPaths(async, w);
        final o = other(a);
        final times = <int>[];
        var last = o.pingsSent;
        for (var i = 0; i < 8000; i++) {
          ms(async, 10);
          if (o.pingsSent != last) {
            last = o.pingsSent;
            times.add(clock.now().millisecondsSinceEpoch);
          }
        }
        expect(times.length, greaterThanOrEqualTo(2));
        for (var i = 1; i < times.length; i++) {
          expect(times[i] - times[i - 1], inInclusiveRange(25000, 25300));
        }
        expect(o.pruned, isFalse, reason: 'another network: a backup');
      });
    });

    test(
        'pruning: pairs the selected one dominates on its network stop being '
        'checked; a role change unprunes one that now outranks it', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final quiet = RawPeer(w.net, '10.0.0.8')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        a.addRemoteCandidate(IceCandidate(
            foundation: 'q',
            component: 1,
            protocol: 'udp',
            priority: computeCandidatePriority('srflx'),
            ip: quiet.ip,
            port: quiet.port,
            type: 'srflx'));
        ms(async, 3000);
        final low =
            a.context.checkList.firstWhere((p) => p.remote.ip == quiet.ip);
        expect(low.pruned, isTrue);
        expect(low.writeState, 'timeout');
        final n = quiet.requests.length;
        ms(async, 5000);
        expect(quiet.requests.length, n, reason: 'pruned: not checked');
        // A check from the peer on a pruned pair does not revive it.
        quiet
          ..agentUfrag = a.localParameters.ufrag
          ..agentPwd = a.localParameters.pwd;
        final tid = quiet.check('10.0.0.1', low.local.port, controlling: false);
        ms(async, 300);
        expect(quiet.responseTo(tid)!.cls, StunClass.success);
        expect(low.writeState, 'timeout');
        expect(quiet.requests.length, n);
        // Still active pairs remain -> the state does not fail.
        expect(a.state, 'connected');
        // Equal priority after a role change: still dominated.
        low.remote.priority = a.selectedPair!.remote.priority;
        a.setRole(false);
        expect(low.priority, a.selectedPair!.priority);
        expect(low.pruned, isTrue);
        a.setRole(true);
        low.remote.priority = computeCandidatePriority('host') + 10;
        a.setRole(false);
        expect(low.pruned, isFalse);
        expect(low.writeState, 'init');
        // An errorFailed one stays dead.
      });
    });
  });

  group('incoming checks', () {
    (IceAgent, RawPeer, int) setup(FakeAsync async, World w,
        {bool controlling = true}) {
      final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
      final a = w.agent(ip: '10.0.0.1', controlling: controlling);
      a.gather();
      ms(async, 1);
      peer.attach(a, candidate: false);
      final port = a.context.localCandidates.single.port;
      return (a, peer, port);
    }

    test(
        'an authenticated check: success with XOR-MAPPED-ADDRESS, signed '
        'with our password', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w);
        final tid = peer.check('10.0.0.1', port, controlling: false);
        ms(async, 20);
        final r = peer.responseTo(tid)!;
        expect(r.cls, StunClass.success);
        expect(r.getAttribute(StunAttr.xorMappedAddress),
            StunAddress(peer.ip, peer.port));
        expect(
            verifyStunIntegrity(r.raw, r, computeShortTermKey(peer.agentPwd!)),
            isTrue);
        final p = a.context.checkList.single;
        expect((p.requestsReceived, p.responsesSent), (1, 1));
      });
    });

    test(
        'no MESSAGE-INTEGRITY: 400; wrong password: 401; USERNAME without a '
        'colon: 400; another ufrag: 401 - all unsigned', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w);
        final t1 = peer.check('10.0.0.1', port, integrity: false);
        final t2 = peer.check('10.0.0.1', port, key: 'wrong-password-wrong');
        final t3 = peer.check('10.0.0.1', port, username: 'nocolon');
        final t4 = peer.check('10.0.0.1', port, username: 'xxxx:peer');
        ms(async, 20);
        expect([
          for (final t in [t1, t2, t3, t4]) errorCodeOf(peer.responseTo(t))
        ], [
          400,
          401,
          400,
          401
        ]);
        for (final t in [t1, t2, t3, t4]) {
          expect(peer.responseTo(t)!.integrityOffset, isNull);
        }
        expect(a.context.remoteCandidates, isEmpty,
            reason: 'nothing learned from unauthenticated checks');
      });
    });

    test(
        'a check from an unknown address: a peer-reflexive remote candidate '
        'with the PRIORITY it carries, and a triggered check to it', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w);
        peer.check('10.0.0.1', port, controlling: false, priority: 12345);
        ms(async, 6);
        final r = a.context.remoteCandidates.single;
        expect((r.type, r.priority, r.ip, r.port),
            ('prflx', 12345, peer.ip, peer.port));
        expect(a.remoteCandidates.single.type, 'prflx');
        ms(async, 60);
        expect(peer.requests, isNotEmpty, reason: 'triggered check');
      });
    });

    test('a signalled candidate upgrades the peer-reflexive one in place', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w);
        peer.check('10.0.0.1', port, controlling: false, priority: 100);
        ms(async, 6);
        final known = a.context.remoteCandidates.single;
        final pair = a.context.checkList.single;
        final before = pair.priority;
        a.addRemoteCandidate(peer.candidate
          ..relatedAddress = '1.1.1.1'
          ..relatedPort = 7);
        expect(a.context.remoteCandidates.single, same(known));
        expect(known.type, 'host');
        expect(known.foundation, 'f1');
        expect(known.priority, computeCandidatePriority('host'));
        expect(known.relatedAddress, '1.1.1.1');
        expect(known.relatedPort, 7);
        expect(pair.priority, isNot(before));
        expect(pair.priority,
            computePairPriority(true, pair.local.priority, known.priority));
      });
    });

    test(
        'role conflict, both controlling: the larger tie-breaker (ties '
        'included) answers 487, signed; the smaller switches to controlled',
        () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w);
        final r = Rec(a);
        a.context.tieBreaker.setAll(0, [5, 5, 5, 5, 5, 5, 5, 5]);
        final t1 = peer.check('10.0.0.1', port,
            controlling: true, tieBreaker: [5, 5, 5, 5, 5, 5, 5, 4]);
        final t2 = peer.check('10.0.0.1', port,
            controlling: true, tieBreaker: [5, 5, 5, 5, 5, 5, 5, 5]);
        ms(async, 20);
        for (final t in [t1, t2]) {
          final m = peer.responseTo(t)!;
          expect(errorCodeOf(m), 487);
          expect(
              verifyStunIntegrity(
                  m.raw, m, computeShortTermKey(peer.agentPwd!)),
              isTrue);
        }
        expect(a.role, 'controlling');
        final t3 = peer.check('10.0.0.1', port,
            controlling: true, tieBreaker: [5, 5, 5, 5, 5, 5, 5, 6]);
        ms(async, 20);
        expect(peer.responseTo(t3)!.cls, StunClass.success);
        expect(a.role, 'controlled');
        expect(r.roles, ['controlled']);
      });
    });

    test(
        'role conflict, both controlled: the SMALLER tie-breaker answers 487 '
        'and stays controlled; the larger takes controlling', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w, controlling: false);
        a.context.tieBreaker.setAll(0, [5, 5, 5, 5, 5, 5, 5, 5]);
        final t1 = peer.check('10.0.0.1', port,
            controlling: false, tieBreaker: [5, 5, 5, 5, 5, 5, 5, 6]);
        ms(async, 20);
        expect(errorCodeOf(peer.responseTo(t1)), 487);
        expect(a.role, 'controlled');
        final t2 = peer.check('10.0.0.1', port,
            controlling: false, tieBreaker: [5, 5, 5, 5, 5, 5, 5, 5]);
        ms(async, 20);
        expect(peer.responseTo(t2)!.cls, StunClass.success);
        expect(a.role, 'controlling');
      });
    });

    test('a pair priority follows the role (recomputed on switch)', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w);
        peer.check('10.0.0.1', port, controlling: false, priority: 999);
        ms(async, 6);
        final p = a.context.checkList.single;
        expect(p.priority, computePairPriority(true, p.local.priority, 999));
        a.context.tieBreaker.setAll(0, List.filled(8, 0));
        peer.check('10.0.0.1', port,
            controlling: true, tieBreaker: List.filled(8, 1));
        ms(async, 6);
        expect(a.role, 'controlled');
        expect(p.priority, computePairPriority(false, p.local.priority, 999));
      });
    });

    test(
        'USE-CANDIDATE from the peer: nominated once our own check works '
        '(controlled side)', () {
      fake((async, w) {
        final (a, peer, port) = setup(async, w, controlling: false);
        peer.addCandidateTo(a);
        peer.check('10.0.0.1', port, controlling: true, useCandidate: true);
        ms(async, 6);
        final p = a.context.checkList.single;
        expect(p.peerNominated, isTrue);
        expect(p.nominated, isFalse, reason: 'not valid yet');
        peer.answer = true;
        ms(async, 200);
        expect(p.nominated, isTrue);
        expect(a.selectedPair, same(p));
        expect(a.state, 'connected');
      });
    });
  });

  group('responses to our checks', () {
    (IceAgent, RawPeer) setup(FakeAsync async, World w) {
      final peer = RawPeer(w.net, '10.0.0.9');
      final a = w.agent(ip: '10.0.0.1');
      a.gather();
      ms(async, 1);
      return (a, peer);
    }

    test('487 (signed): take the role opposite to the one the check claimed',
        () {
      fake((async, w) {
        final (a, peer) = setup(async, w);
        peer.errorCode = 487;
        peer.attach(a);
        ms(async, 20);
        expect(a.role, 'controlled');
        peer.errorCode = null;
        ms(async, 50);
        final later = peer.requests[1].$1;
        expect(
            later.getAttribute(StunAttr.iceControlled), isA<IceTiebreaker>());
        expect(later.has(StunAttr.useCandidate), isFalse);
      });
    });

    test(
        'a 487 to an old check does not flip the role back into the '
        'conflict', () {
      fake((async, w) {
        final (a, peer) = setup(async, w);
        peer.answer = false;
        peer.attach(a);
        ms(async, 10);
        final (old, _) = peer.requests.first;
        expect(old.getAttribute(StunAttr.iceControlling), isNotNull);
        // The peer's check makes us controlled (its tie-breaker is larger).
        a.context.tieBreaker.setAll(0, List.filled(8, 0));
        final port = a.context.localCandidates.single.port;
        peer.check('10.0.0.1', port,
            controlling: true, tieBreaker: List.filled(8, 9));
        ms(async, 6);
        expect(a.role, 'controlled');
        // A late 487 to the check that claimed controlling.
        peer.sock.send(
            encodeMessage(
                    cls: StunClass.error,
                    transactionId: old.transactionId,
                    attributes: [
                      StunAttribute(StunAttr.errorCode, StunErrorValue(487))
                    ],
                    key: computeShortTermKey(peer.pwd))
                .buf,
            port,
            '10.0.0.1');
        ms(async, 6);
        expect(a.role, 'controlled');
      });
    });

    test('an unsigned 487 is dropped (a spoof must not swap our role)', () {
      fake((async, w) {
        final (a, peer) = setup(async, w);
        final r = Rec(a);
        peer
          ..errorCode = 487
          ..signErrors = false;
        peer.attach(a);
        ms(async, 200);
        expect(a.role, 'controlling');
        expect(r.roles, isEmpty);
      });
    });

    test('401 / 420 / 500 are recoverable; any other error kills the pair', () {
      for (final code in [401, 420, 500]) {
        fake((async, w) {
          final (a, peer) = setup(async, w);
          peer.errorCode = code;
          peer.attach(a);
          ms(async, 300);
          final p = a.context.checkList.single;
          expect(p.errorFailed, isFalse, reason: '$code');
          expect(peer.requests.length, greaterThan(3), reason: '$code');
        });
      }
      fake((async, w) {
        final (a, peer) = setup(async, w);
        final checks = <bool>[];
        a.on('paircheck', (IcePair _, bool ok) => checks.add(ok));
        peer.errorCode = 400;
        peer.attach(a);
        ms(async, 300);
        final p = a.context.checkList.single;
        expect((p.errorFailed, p.state, p.writeState),
            (true, 'failed', 'timeout'));
        expect(checks, [false]);
        expect(a.state, 'failed');
        expect(peer.requests, hasLength(1));
      });
    });

    test('a success with a bad MESSAGE-INTEGRITY is dropped', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9', pwd: 'the-real-pwd-is-other');
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        // The agent believes another password.
        a.setRemoteParameters(ufrag: peer.ufrag, pwd: 'not-the-peer-password');
        a.addRemoteCandidate(peer.candidate);
        ms(async, 300);
        expect(peer.requests, isNotEmpty);
        expect(a.context.checkList.single.writeState, 'init');
        expect(a.selectedPair, isNull);
      });
    });

    test('a success without a mapped address fails the pair', () {
      fake((async, w) {
        final (a, peer) = setup(async, w);
        peer.noMapped = true;
        peer.attach(a);
        ms(async, 30);
        expect(a.context.checkList.single.errorFailed, isTrue);
      });
    });

    test(
        'an unknown mapped address: a peer-reflexive local candidate and its '
        'pair, both working (RFC 8445 §7.2.5.3)', () {
      fake((async, w) {
        final (a, peer) = setup(async, w);
        final r = Rec(a);
        peer.mappedOverride = StunAddress('203.0.113.7', 5555);
        peer.attach(a);
        ms(async, 100);
        final prflx =
            a.context.localCandidates.firstWhere((c) => c.type == 'prflx');
        expect((prflx.ip, prflx.port, prflx.relatedAddress),
            ('203.0.113.7', 5555, '10.0.0.1'));
        expect(prflx.socket, same(a.context.localCandidates.first.socket));
        expect(a.context.checkList, hasLength(2));
        expect(a.context.checkList.every((p) => p.writeState == 'writable'),
            isTrue);
        expect(r.candidates.whereType<IceAgentCandidate>().map((c) => c.type),
            contains('prflx'));
        // The host pair outranks it (host type preference 126 > 110).
        expect(a.selectedPair!.local.type, 'host');
        expect(a.send(media), isTrue);
        ms(async, 10);
        expect(peer.other, [media]);
      });
    });

    test('NAT on one side: peer-reflexive candidates on both, connected', () {
      fake((async, w) {
        w.net.nat['10.0.0.1'] = '203.0.113.1';
        final a = w.agent(ip: '10.0.0.1');
        final b = w.agent(ip: '10.0.0.2', controlling: false);
        w.link(a, b);
        a.gather();
        b.gather();
        ms(async, 400);
        expect(a.state, 'connected');
        expect(b.state, 'connected');
        expect(a.context.localCandidates.map((c) => c.type), contains('prflx'));
        expect(
            b.context.remoteCandidates.map((c) => c.type), contains('prflx'));
      });
    });
  });

  group('lite', () {
    (IceAgent, RawPeer, int) setup(FakeAsync async, World w,
        {int? disconnect, int? failed, int? tick}) {
      final l = w.lite('10.0.0.5',
          liteDisconnectMs: disconnect, liteFailedMs: failed, liteTickMs: tick);
      final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
      l.gather();
      peer.attach(l, candidate: false);
      return (l, peer, l.context.localCandidates.single.port);
    }

    void keepChecking(FakeAsync async, RawPeer peer, int port, int forMs,
        {bool useCandidate = true, int every = 2500}) {
      for (var t = 0; t < forMs; t += every) {
        peer.check('10.0.0.5', port,
            controlling: true, useCandidate: useCandidate);
        ms(async, every);
      }
    }

    test('a check makes the pair valid; it is selected once nominated', () {
      fake((async, w) {
        final (l, peer, port) = setup(async, w);
        peer.check('10.0.0.5', port, controlling: true);
        ms(async, 10);
        final p = l.context.checkList.single;
        expect((p.valid, p.state, p.nominated), (true, 'succeeded', false));
        expect(l.selectedPair, isNull);
        expect(l.state, 'new');
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 10);
        expect(l.selectedPair, same(p));
        expect(l.state, 'connected');
        expect(peer.requests, isEmpty, reason: 'lite never checks');
      });
    });

    test(
        'liveness: disconnected after 15 s without a check, failed at 30 s '
        '(clock not reseeded by the disconnect), on the dot', () {
      fake((async, w) {
        final (l, peer, port) = setup(async, w);
        final r = Rec(l);
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 5);
        final t0 = clock.now().millisecondsSinceEpoch;
        expect(l.state, 'connected');
        final at = <String, int>{};
        l.on(
            'statechange',
            (String s, String _) =>
                at[s] = clock.now().millisecondsSinceEpoch - t0);
        ms(async, 40000);
        expect(at, {'disconnected': 15000, 'failed': 30000});
        expect(r.states, ['connected', 'disconnected', 'failed']);
        expect(l.send(media), isFalse);
      });
    });

    test('liveness: a check after the disconnect brings it back', () {
      fake((async, w) {
        final (l, peer, port) = setup(async, w);
        keepChecking(async, peer, port, 10000);
        expect(l.state, 'connected');
        ms(async, 16000);
        expect(l.state, 'disconnected');
        peer.check('10.0.0.5', port, controlling: true);
        ms(async, 5000);
        expect(l.state, 'connected');
        // Steady checks keep it there.
        keepChecking(async, peer, port, 60000);
        expect(l.state, 'connected');
      });
    });

    test('liveness: failed latches - a late check does not revive it', () {
      fake((async, w) {
        final (l, peer, port) = setup(async, w);
        keepChecking(async, peer, port, 1);
        ms(async, 31000);
        expect(l.state, 'failed');
        keepChecking(async, peer, port, 20000);
        expect(l.state, 'failed');
        expect(l.context.liteLivenessActive, isTrue);
        expect(l.context.liteLivenessTimer, isNull);
      });
    });

    test('a "disconnected" set from outside is not undone by the cascade', () {
      fake((async, w) {
        final (l, peer, port) = setup(async, w);
        keepChecking(async, peer, port, 1);
        l.setContext({'state': 'disconnected'});
        expect(l.state, 'disconnected');
        l.setContext({'pair_tick': true});
        expect(l.state, 'disconnected');
      });
    });

    test('liveness thresholds are injectable', () {
      fake((async, w) {
        final (l, peer, port) =
            setup(async, w, disconnect: 300, failed: 600, tick: 100);
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 5);
        expect(l.state, 'connected');
        ms(async, 290);
        expect(l.state, 'connected');
        ms(async, 20);
        expect(l.state, 'disconnected');
        ms(async, 300);
        expect(l.state, 'failed');
      });
    });

    test(
        'follows the path the peer uses: a newer nomination on a receiving '
        'pair wins once the selected one goes quiet; a backup ping does not '
        'pull it back', () {
      fake((async, w) {
        final (l, p1, port) = setup(async, w);
        final p2 = RawPeer(w.net, '10.0.0.10', ufrag: p1.ufrag, pwd: p1.pwd)
          ..answer = false
          ..agentUfrag = p1.agentUfrag
          ..agentPwd = p1.agentPwd;
        p1.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 200);
        ms(async, 10);
        final pair1 = l.selectedPair!;
        // A lower-priority pair nominated while the selected one still
        // receives (its last check 1.5 s ago): ignored.
        ms(async, 1500);
        p2.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 100);
        ms(async, 10);
        expect(l.selectedPair, same(pair1));
        // pair1 goes quiet; p2 keeps nominating: switch.
        ms(async, 2500);
        p2.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 100);
        ms(async, 10);
        final pair2 = l.selectedPair!;
        expect(pair2, isNot(same(pair1)));
        expect(pair2.remote.ip, '10.0.0.10');
        // A backup ping (no USE-CANDIDATE) on pair1: stays.
        ms(async, 2500);
        p1.check('10.0.0.5', port, controlling: true, priority: 200);
        ms(async, 10);
        expect(l.selectedPair, same(pair2));
        // A higher-priority pair newly nominated while pair2 receives: wins.
        p2.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 100);
        ms(async, 10);
        p1.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 200);
        ms(async, 10);
        expect(l.selectedPair, same(pair1));
        expect(l.state, 'connected');
      });
    });

    test('without a nomination history: the highest-priority nominated pair',
        () {
      fake((async, w) {
        final (l, p1, port) = setup(async, w);
        final p2 = RawPeer(w.net, '10.0.0.10', ufrag: p1.ufrag, pwd: p1.pwd)
          ..answer = false
          ..agentUfrag = p1.agentUfrag
          ..agentPwd = p1.agentPwd;
        p1.check('10.0.0.5', port, controlling: true, priority: 100);
        p2.check('10.0.0.5', port, controlling: true, priority: 200);
        ms(async, 10);
        for (final p in l.context.validList) {
          p.nominated = true;
        }
        l.setContext({'pair_tick': true});
        expect(l.selectedPair!.remote.ip, '10.0.0.10');
      });
    });

    test('lite ignores the checks of nothing: no scheduler, no consent', () {
      fake((async, w) {
        final (l, peer, port) = setup(async, w);
        keepChecking(async, peer, port, 1);
        ms(async, 10000);
        expect(l.context.pingTimer, isNull);
        expect(peer.requests, isEmpty);
      });
    });
  });

  group('restart and recheck', () {
    (IceAgent, IceAgent) connected(FakeAsync async, World w) {
      final a = w.agent(ip: '10.0.0.1');
      final b = w.agent(ip: '10.0.0.2', controlling: false);
      w.link(a, b);
      a.gather();
      b.gather();
      ms(async, 300);
      expect(a.state, 'connected');
      return (a, b);
    }

    test(
        'restart: new credentials, the old pair keeps carrying media, the '
        'state stays connected, a new pair takes over', () {
      fake((async, w) {
        final (a, b) = connected(async, w);
        final ra = Rec(a), rb = Rec(b);
        final oldPair = a.selectedPair!;
        final oldCreds = a.localParameters;
        final pa = a.restart()!;
        expect(pa.ufrag, isNot(oldCreds.ufrag));
        expect(a.localParameters.ufrag, pa.ufrag);
        expect(ra.restarts.single.pwd, pa.pwd);
        expect(a.selectedPair, isNull);
        expect(a.context.previousPair, same(oldPair));
        expect(a.remoteParameters, isNull);
        expect(a.gatheringState, 'new');
        expect(a.send(media), isTrue, reason: 'previous pair');
        ms(async, 10);
        expect(rb.packets, hasLength(1));
        expect(
            a.hasValidatedPair(
                IceRemoteInfo(oldPair.remote.ip, oldPair.remote.port)),
            isTrue);

        final pb = b.restart()!;
        a.setRemoteParameters(ufrag: pb.ufrag!, pwd: pb.pwd!);
        b.setRemoteParameters(ufrag: pa.ufrag!, pwd: pa.pwd!);
        final hostPort = a.context.localCandidates.single.port;
        a.gather();
        b.gather();
        // The kept candidates are announced again, no new socket.
        expect(
            ra.candidates.whereType<IceAgentCandidate>().single.port, hostPort);
        ms(async, 300);
        expect(a.selectedPair, isNotNull);
        expect(a.context.previousPair, isNull);
        expect(a.state, 'connected');
        expect(b.state, 'connected');
        expect(ra.states, isEmpty, reason: 'never left connected');
        expect(w.net.sockets.where((s) => s.ip == '10.0.0.1'), hasLength(1));
      });
    });

    test('restart from failed starts over at new, then checking', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 16000);
        expect(a.state, 'failed');
        final r = Rec(a);
        final p = a.restart()!;
        expect(a.state, 'new');
        peer
          ..answer = true
          ..agentUfrag = p.ufrag
          ..agentPwd = p.pwd;
        peer.attach(a);
        a.gather();
        ms(async, 300);
        expect(r.states, ['new', 'checking', 'connected']);
      });
    });

    test('restart while closed returns null', () {
      final a = IceAgent(const IceAgentOptions())..close();
      expect(a.restart(), isNull);
    });

    test(
        'recheck with the new transport\'s candidates: no pair until one is '
        'chosen, checking, then connected to the new address', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 300);
        expect(a.state, 'connected');
        final r = Rec(a);
        final moved =
            RawPeer(w.net, '10.0.0.9', ufrag: peer.ufrag, pwd: peer.pwd);
        a.recheck([moved.candidate]);
        expect(a.selectedPair, isNull);
        expect(a.send(media), isFalse);
        expect(a.state, 'checking');
        ms(async, 300);
        expect(a.state, 'connected');
        expect(a.selectedPair!.remote.port, moved.port);
        expect(r.states, ['checking', 'connected']);
        expect(a.context.checkList, hasLength(1));
      });
    });

    test('recheck without candidates re-checks the existing pairs', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 300);
        final pair = a.context.checkList.single;
        a.recheck();
        expect((pair.state, pair.writeState, pair.pingsSent),
            ('waiting', 'init', 0));
        ms(async, 300);
        expect(a.selectedPair, same(pair));
        expect(a.state, 'connected');
      });
    });

    test('lite recheck stops liveness; the next nomination starts it again',
        () {
      fake((async, w) {
        final l = w.lite('10.0.0.5');
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        l.gather();
        peer.attach(l, candidate: false);
        final port = l.context.localCandidates.single.port;
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 10);
        l.recheck();
        expect(l.context.liteLivenessActive, isFalse);
        expect(l.state, 'checking');
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 10);
        expect(l.state, 'connected');
        expect(l.context.liteLivenessActive, isTrue);
        ms(async, 16000);
        expect(l.state, 'disconnected');
      });
    });
  });

  group('candidate policy per phase', () {
    test(
        'setConfiguration: an unknown policy throws; values apply to the next '
        'phase only', () {
      final a = IceAgent(const IceAgentOptions());
      expect(() => a.setConfiguration(iceTransportPolicy: 'none'),
          throwsArgumentError);
      a.setConfiguration(iceTransportPolicy: 'relay');
      expect(a.iceTransportPolicy, 'relay');
      expect(a.phasePolicy, 'all');
      a.close();
    });

    test(
        'relay: only relay candidates are announced, raddr scrubbed; a check '
        'on the host socket is dropped unanswered', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', policy: 'relay', iceServers: const [
          IceServer(
              urls: ['turn:192.0.2.40:3478'], username: 'u', credential: 'p')
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 50);
        final announced = r.candidates.whereType<IceAgentCandidate>().toList();
        expect(announced.map((c) => c.type), ['relay']);
        expect((announced.single.relatedAddress, announced.single.relatedPort),
            ('0.0.0.0', 9));
        expect(a.context.localCandidates.single.relatedAddress, '10.0.0.1',
            reason: 'internal state keeps the real address');
        expect(a.localCandidates.single.relatedAddress, '0.0.0.0');
        expect(r.candidates.last, isNull);
        // A check to the host socket.
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        peer.attach(a, candidate: false);
        final host = a.context.sockets.values.single.address();
        final tid = peer.check(host.address, host.port, controlling: false);
        ms(async, 20);
        expect(peer.responseTo(tid), isNull);
        expect(a.context.remoteCandidates, isEmpty);
      });
    });

    test(
        'relay: a host-only peer candidate never pairs; no candidate at all '
        'fails once gathering and the peer\'s candidates ended', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', policy: 'relay');
        a.gather();
        ms(async, 10);
        expect(a.context.localCandidates, isEmpty);
        final peer = RawPeer(w.net, '10.0.0.9');
        peer.attach(a);
        expect(a.context.checkList, isEmpty);
        expect(a.state, 'new');
        a.addRemoteCandidate(null);
        expect(a.state, 'failed', reason: 'zero local candidates');
      });
    });

    test('pairless with candidates: failed when the PAC timer (15 s) expires',
        () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 10);
        a.setRemoteParameters(ufrag: 'peer', pwd: 'peerpasswordpeerpassword');
        // An IPv6 candidate: no IPv4 pair.
        a.addRemoteCandidate(
            'candidate:1 1 udp 2130706431 2001:db8::9 5000 typ host');
        a.addRemoteCandidate(null);
        expect(a.context.checkList, isEmpty);
        ms(async, 14900);
        expect(a.state, 'new');
        ms(async, 200);
        expect(a.state, 'failed');
      });
    });

    test(
        'the policy latches at the gather() after restart(): kept host '
        'candidates are not re-announced under relay; announced again under '
        'all', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', iceServers: const [
          IceServer(
              urls: ['turn:192.0.2.40:3478'], username: 'u', credential: 'p')
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 50);
        expect(r.candidates.whereType<IceAgentCandidate>().map((c) => c.type),
            ['host', 'relay']);
        a.setConfiguration(iceTransportPolicy: 'relay');
        a.gather();
        ms(async, 50);
        expect(a.phasePolicy, 'all', reason: 'no restart: same phase');
        r.candidates.clear();
        a.restart();
        a.gather();
        ms(async, 50);
        expect(a.phasePolicy, 'relay');
        expect(r.candidates.whereType<IceAgentCandidate>().map((c) => c.type),
            ['relay']);
        expect(w.turns, hasLength(1), reason: 'the allocation is reused');
        r.candidates.clear();
        a.setConfiguration(iceTransportPolicy: 'all');
        a.restart();
        a.gather();
        ms(async, 50);
        expect(r.candidates.whereType<IceAgentCandidate>().map((c) => c.type),
            ['host', 'relay']);
      });
    });

    test(
        'a TURN server dropped from the configuration: its relay candidate '
        'retires, its allocation closes once no pair uses it', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', policy: 'relay', iceServers: const [
          IceServer(
              urls: ['turn:192.0.2.40:3478'], username: 'u', credential: 'p')
        ]);
        final b = w.agent(ip: '10.0.0.2', controlling: false);
        w.link(a, b);
        a.gather();
        b.gather();
        ms(async, 400);
        expect(a.state, 'connected');
        expect(a.selectedPair!.local.type, 'relay');
        final turn = w.turns.single;
        a.setConfiguration(iceServers: const [], iceTransportPolicy: 'all');
        final pb = b.restart()!;
        final pa = a.restart()!;
        a.setRemoteParameters(ufrag: pb.ufrag!, pwd: pb.pwd!);
        b.setRemoteParameters(ufrag: pa.ufrag!, pwd: pa.pwd!);
        a.gather();
        b.gather();
        expect(turn.closed, isFalse, reason: 'the previous pair still uses it');
        expect(a.send(media), isTrue);
        expect(a.localCandidates.map((c) => c.type), ['host'],
            reason: 'the relay-phase socket gets its host candidate now');
        ms(async, 400);
        expect(a.selectedPair!.local.type, 'host');
        expect(turn.closed, isTrue);
        expect(a.context.localCandidates.map((c) => c.type), ['host']);
        expect(a.context.turnClients, isEmpty);
      });
    });
  });

  group('gathering', () {
    test('trickle: host candidates as found, then end-of-candidates once', () {
      fake((async, w) {
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.1', v4: true),
          NetIf('2001:db8::1', v4: false),
        ]);
        final r = Rec(a);
        a.gather();
        expect(r.gathering, ['gathering']);
        ms(async, 10);
        expect(r.gathering, ['gathering', 'complete']);
        expect(r.candidates, hasLength(3));
        expect(r.candidates.last, isNull);
        final c = r.candidates.first!;
        expect((c.type, c.protocol, c.component), ('host', 'udp', 1));
        expect(c.priority, computeCandidatePriority('host', 65535, 1));
        expect(c.foundation, computeFoundation('host', c.ip, 'udp', ''));
        expect(formatCandidate(c), contains('typ host'));
        a.gather();
        ms(async, 10);
        expect(r.candidates.where((c) => c == null), hasLength(1));
        expect(a.context.localCandidates, hasLength(2),
            reason: 're-gather binds nothing twice');
        expect(w.net.sockets, hasLength(2));
      });
    });

    test(
        'vanilla: nothing until complete, then all in priority order and the '
        'terminator', () {
      fake((async, w) {
        w.net.nat['10.0.0.1'] = '203.0.113.1';
        w.net.stunServer('198.51.100.1');
        final a = w.agent(ip: '10.0.0.1', trickle: false, iceServers: const [
          IceServer(urls: ['stun:198.51.100.1:3478'])
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 1);
        expect(r.candidates, isEmpty);
        ms(async, 50);
        expect(r.candidates.map((c) => c?.type), ['host', 'srflx', null]);
      });
    });

    test(
        'interface filters: loopback only with includeLoopback, never IPv4 or '
        'IPv6 link-local, IPv6 only with ipv6', () {
      fake((async, w) {
        Future<List<NetIf>> ifs() async => const [
              NetIf('127.0.0.1', v4: true, internal: true),
              NetIf('169.254.1.1', v4: true),
              NetIf('fe80::1', v4: false),
              NetIf('100::1', v4: false),
              NetIf('2001:db8::1', v4: false),
              NetIf('10.0.0.1', v4: true),
            ];
        List<String> ips(IceAgentOptions o) {
          final a = IceAgent(o);
          a.gather();
          ms(async, 10);
          final r = a.context.localCandidates.map((c) => c.ip).toList();
          a.close();
          return r;
        }

        expect(
            ips(IceAgentOptions(listInterfaces: ifs, bindSocket: w.net.bind)),
            ['2001:db8::1', '10.0.0.1']);
        expect(
            ips(IceAgentOptions(
                listInterfaces: ifs,
                bindSocket: w.net.bind,
                includeLoopback: true)),
            ['127.0.0.1', '2001:db8::1', '10.0.0.1']);
        expect(
            ips(IceAgentOptions(
                listInterfaces: ifs, bindSocket: w.net.bind, ipv6: false)),
            ['10.0.0.1']);
      });
    });

    test(
        'a failed bind ends that address\'s attempt: error event, gathering '
        'still completes (RFC 8838 §4)', () {
      fake((async, w) {
        w.net.failBind.add('10.0.0.66');
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.66', v4: true),
          NetIf('10.0.0.1', v4: true),
        ]);
        a.gather();
        ms(async, 10);
        expect(a.gatheringState, 'complete');
        expect(a.context.localCandidates.single.ip, '10.0.0.1');
        expect(w.errors.single, isA<SocketException>());
        w.errors.clear();
      });
    });

    test('a socket bound after close() is closed, not leaked', () {
      fake((async, w) {
        final pending = Completer<IceSocket>();
        final a = IceAgent(IceAgentOptions(
          listInterfaces: () async => const [NetIf('10.0.0.1', v4: true)],
          bindSocket: (ip, f, m, e, b) => pending.future,
        ));
        a.gather();
        ms(async, 1);
        a.close();
        final s = w.net.socket('10.0.0.1');
        pending.complete(s);
        ms(async, 1);
        expect(s.closed, isTrue);
        expect(a.context.sockets, isEmpty);
      });
    });

    test(
        'srflx: one per base and STUN server, raddr the base; a mapping equal '
        'to the host address is not a new candidate', () {
      fake((async, w) {
        w.net.nat['10.0.0.1'] = '203.0.113.1';
        w.net.stunServer('198.51.100.1');
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.1', v4: true),
          NetIf('10.0.0.2', v4: true)
        ], iceServers: const [
          IceServer(urls: ['stun:198.51.100.1'])
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 50);
        final srflx = a.context.localCandidates.where((c) => c.type == 'srflx');
        expect(srflx, hasLength(1));
        final s = srflx.single;
        expect((s.ip, s.relatedAddress, s.relatedPort),
            ('203.0.113.1', '10.0.0.1', a.context.localCandidates.first.port));
        expect(s.foundation,
            computeFoundation('srflx', '10.0.0.1', 'udp', '198.51.100.1:3478'));
        expect(s.priority, computeCandidatePriority('srflx', 65535, 1));
        expect(w.net.sent.where((x) => x.toIp == '198.51.100.1'), hasLength(2));
        expect(r.candidateErrors, isEmpty);
        expect(a.gatheringState, 'complete');
      });
    });

    test('srflx: never from a loopback base', () {
      fake((async, w) {
        w.net.stunServer('198.51.100.1');
        final a = IceAgent(IceAgentOptions(
          includeLoopback: true,
          iceServers: const [
            IceServer(urls: ['stun:198.51.100.1'])
          ],
          listInterfaces: () async =>
              const [NetIf('127.0.0.1', v4: true, internal: true)],
          bindSocket: w.net.bind,
        ));
        a.gather();
        ms(async, 50);
        expect(w.net.sent, isEmpty);
        expect(a.gatheringState, 'complete');
        a.close();
      });
    });

    test(
        'srflx: a silent server times out at 5 s (candidateerror), then '
        'gathering completes', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', iceServers: const [
          IceServer(urls: ['stun:198.51.100.99'])
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 4990);
        expect(a.gatheringState, 'gathering');
        ms(async, 20);
        expect(a.gatheringState, 'complete');
        final e = r.candidateErrors.single;
        expect((e.type, e.server, e.base),
            ('srflx', 'stun:198.51.100.99', '10.0.0.1'));
        expect('${e.error}', contains('STUN timeout'));
        expect(a.context.pendingTransactions, isEmpty);
      });
    });

    test(
        'srflx: an IPv4 server from an IPv6 base fails at once and gathering '
        'still completes (the JavaScript threw out of gather() here)', () {
      fake((async, w) {
        final a = w.agent(ifaces: const [
          NetIf('2001:db8::1', v4: false)
        ], iceServers: const [
          IceServer(urls: ['stun:198.51.100.1'])
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 1);
        expect(a.gatheringState, 'complete');
        expect(
            '${r.candidateErrors.single.error}', contains('family mismatch'));
        expect(a.context.gatherTimers, isEmpty);
      });
    });

    test(
        'srflx: a name resolves with the base\'s family; no answer is a DNS '
        'error', () {
      fake((async, w) {
        w.net.stunServer('198.51.100.1');
        final asked = <(String, int)>[];
        w.net.nat['10.0.0.1'] = '203.0.113.1';
        final a = w.agent(
            ip: '10.0.0.1',
            iceServers: const [
              IceServer(urls: ['stun:stun.example', 'stun:nowhere.example'])
            ],
            resolveHost: (h, f) async {
              asked.add((h, f));
              return h == 'stun.example' ? '198.51.100.1' : null;
            });
        final r = Rec(a);
        a.gather();
        ms(async, 50);
        expect(asked, [('stun.example', 4), ('nowhere.example', 4)]);
        expect(a.context.localCandidates.map((c) => c.type), ['host', 'srflx']);
        expect('${r.candidateErrors.single.error}',
            contains('DNS resolve failed'));
      });
    });

    test('a malformed ICE server URI is a candidateerror, not silence', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', iceServers: const [
          IceServer(urls: ['stun:', 'http://example.org'])
        ]);
        final r = Rec(a);
        a.gather();
        ms(async, 10);
        expect(r.candidateErrors.map((e) => (e.type, e.server)),
            [('config', 'stun:'), ('config', 'http://example.org')]);
        expect(a.gatheringState, 'complete');
      });
    });

    test('relay: a candidate from the TURN allocation, raddr the primary base',
        () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', iceServers: const [
          IceServer(
              urls: ['turn:192.0.2.40?transport=udp'],
              username: 'u',
              credential: 'p')
        ]);
        a.gather();
        ms(async, 10);
        final relay =
            a.context.localCandidates.firstWhere((c) => c.type == 'relay');
        expect(relay.ip, '192.0.2.50');
        expect(relay.relatedAddress, '10.0.0.1');
        expect(relay.turnKey, '192.0.2.40:3478');
        expect(relay.priority, computeCandidatePriority('relay', 65535, 1));
        expect(a.context.turnClients['192.0.2.40:3478'], same(w.turns.single));
        expect(a.gatheringState, 'complete');
      });
    });

    test(
        'relay: a failed allocation closes the client (leak fix) and reports '
        'base and port', () {
      fake((async, w) {
        final a = IceAgent(IceAgentOptions(
          iceServers: const [
            IceServer(urls: ['turn:192.0.2.40'])
          ],
          listInterfaces: () async => const [NetIf('10.0.0.1', v4: true)],
          bindSocket: w.net.bind,
          turnClientFactory: (s) {
            final t = FakeTurn(w.net, '192.0.2.50')
              ..allocateError = StateError('401 forever');
            w.turns.add(t);
            return t;
          },
        ));
        final r = Rec(a);
        a.gather();
        ms(async, 10);
        expect(w.turns.single.closed, isTrue);
        final e = r.candidateErrors.single;
        expect((
          e.type,
          e.server,
          e.base,
          e.port
        ), (
          'relay',
          'turn:192.0.2.40',
          '10.0.0.1',
          a.context.localCandidates.single.port
        ));
        expect(a.context.turnClients, isEmpty);
        expect(a.gatheringState, 'complete');
        a.close();
      });
    });

    test('relay: a silent server times out at 8 s; the client is closed', () {
      fake((async, w) {
        final hold = Completer<void>();
        final a = IceAgent(IceAgentOptions(
          iceServers: const [
            IceServer(urls: ['turn:192.0.2.40'])
          ],
          listInterfaces: () async => const [NetIf('10.0.0.1', v4: true)],
          bindSocket: w.net.bind,
          turnClientFactory: (s) {
            final t = FakeTurn(w.net, '192.0.2.50')..holdAllocate = hold;
            w.turns.add(t);
            return t;
          },
        ));
        final r = Rec(a);
        a.gather();
        ms(async, 7990);
        expect(a.gatheringState, 'gathering');
        ms(async, 20);
        expect(a.gatheringState, 'complete');
        expect(w.turns.single.closed, isTrue);
        expect('${r.candidateErrors.single.error}', contains('TURN timeout'));
        hold.complete();
        ms(async, 10);
        expect(a.context.localCandidates.map((c) => c.type), ['host']);
        a.close();
      });
    });

    test('relay: closing during the allocation closes the client', () {
      fake((async, w) {
        final hold = Completer<void>();
        final a = IceAgent(IceAgentOptions(
          iceServers: const [
            IceServer(urls: ['turn:192.0.2.40'])
          ],
          listInterfaces: () async => const [NetIf('10.0.0.1', v4: true)],
          bindSocket: w.net.bind,
          turnClientFactory: (s) {
            final t = FakeTurn(w.net, '192.0.2.50')..holdAllocate = hold;
            w.turns.add(t);
            return t;
          },
        ));
        final r = Rec(a);
        a.gather();
        ms(async, 10);
        a.close();
        hold.complete();
        ms(async, 10);
        expect(w.turns.single.closed, isTrue);
        expect(r.candidates.whereType<IceAgentCandidate>().map((c) => c.type),
            ['host']);
      });
    });

    test('relay: no host socket, no relay attempt', () {
      fake((async, w) {
        final a = w.agent(ip: null, iceServers: const [
          IceServer(urls: ['turn:192.0.2.40'], username: 'u', credential: 'p')
        ]);
        a.gather();
        ms(async, 10);
        expect(w.turns, isEmpty);
        expect(a.gatheringState, 'complete');
      });
    });

    test('lite gathers host candidates only', () {
      fake((async, w) {
        final s = w.net.socket('10.0.0.5');
        final l = IceAgent(IceAgentOptions(
          socket: s,
          iceServers: const [
            IceServer(urls: ['stun:198.51.100.1']),
            IceServer(urls: ['turn:192.0.2.40'], username: 'u', credential: 'p')
          ],
          turnClientFactory: (_) => throw StateError('no relay in lite'),
        ));
        l.gather();
        expect(l.gatheringState, 'complete', reason: 'synchronously');
        expect(l.context.localCandidates.map((c) => c.type), ['host']);
        expect(w.net.sent, isEmpty);
        l.close();
        expect(s.closed, isFalse, reason: 'a shared socket is the caller\'s');
      });
    });

    test('shared socket: announced addresses replace the bound one', () {
      fake((async, w) {
        final l = w.lite('0.0.0.0', announced: const [
          IceAnnouncedAddress('203.0.113.5'),
          IceAnnouncedAddress('203.0.113.6', port: 4444),
          IceAnnouncedAddress('2001:db8::5'),
        ]);
        l.gather();
        final port = l.context.externalSocket!.address().port;
        expect(l.context.localCandidates.map((c) => '${c.ip}:${c.port}'),
            ['203.0.113.5:$port', '203.0.113.6:4444'],
            reason: 'no IPv6 socket: its address is skipped');
      });
    });
  });

  group('TURN relay pairs', () {
    test(
        'a check through the relay installs the permission first; refreshed '
        'every 4 minutes (the JavaScript\'s refresh found it valid and did '
        'nothing)', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', policy: 'relay', iceServers: const [
          IceServer(urls: ['turn:192.0.2.40'], username: 'u', credential: 'p')
        ]);
        final b = w.agent(ip: '10.0.0.2', controlling: false);
        w.link(a, b);
        a.gather();
        b.gather();
        ms(async, 400);
        expect(a.state, 'connected');
        expect(b.state, 'connected');
        final turn = w.turns.single;
        expect(turn.permissions, ['10.0.0.2']);
        expect(a.context.turnPermissions.keys, ['192.0.2.40:3478|10.0.0.2']);
        ms(async, 239000);
        expect(turn.permissions, hasLength(1));
        ms(async, 2000);
        expect(turn.permissions, hasLength(2));
        // Media flows both ways through the relay.
        final rb = Rec(b), ra = Rec(a);
        expect(a.send(media), isTrue);
        expect(b.send(media), isTrue);
        ms(async, 20);
        expect(rb.packets.single.$2.address, '192.0.2.50');
        expect(ra.packets.single.$1, media);
        expect(turn.sends.last.$3, media);
      });
    });

    test(
        'a peer-reflexive local candidate learned through the relay sends '
        'its media through the TURN client', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9')
          ..mappedOverride = StunAddress('192.0.2.77', 7777);
        final a = w.agent(ip: '10.0.0.1', policy: 'relay', iceServers: const [
          IceServer(urls: ['turn:192.0.2.40'], username: 'u', credential: 'p')
        ]);
        a.gather();
        ms(async, 10);
        peer.attach(a);
        ms(async, 300);
        final turn = w.turns.single;
        final prflx =
            a.context.localCandidates.firstWhere((c) => c.type == 'prflx');
        expect(prflx.turnClient, same(turn));
        final p =
            a.context.checkList.firstWhere((p) => identical(p.local, prflx));
        expect(p.writeState, 'writable');
        p.priority = a.selectedPair!.priority + 1;
        a.setContext({'pair_tick': true});
        expect(a.selectedPair, same(p));
        turn.sends.clear();
        expect(a.send(media), isTrue);
        expect(turn.sends.single.$3, media);
        ms(async, 10);
        expect(peer.other, [media]);
      });
    });

    test('closing releases the allocations and permission timers', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', iceServers: const [
          IceServer(urls: ['turn:192.0.2.40'], username: 'u', credential: 'p')
        ]);
        a.gather();
        ms(async, 10);
        a.close();
        expect(w.turns.single.closed, isTrue);
        expect(a.context.turnClients, isEmpty);
        expect(a.context.turnPermissions, isEmpty);
      });
    });
  });

  group('shared socket and TCP carriers', () {
    test(
        'RFC 6544: a passive TCP host candidate per address, below UDP; a '
        'check over TCP is answered over the carrier', () {
      fake((async, w) {
        final tcp = w.net.socket('10.0.0.5', port: 443);
        final l = w.lite('10.0.0.5', tcp: tcp);
        final r = Rec(l);
        l.gather();
        final tc =
            l.context.localCandidates.firstWhere((c) => c.protocol == 'tcp');
        expect((tc.tcpType, tc.port), ('passive', 443));
        expect(tc.priority, computeCandidatePriority('host', 40959, 1));
        expect(tc.priority, lessThan(l.context.localCandidates.first.priority));
        expect(
            r.candidates.whereType<IceAgentCandidate>().map((c) => c.protocol),
            ['udp', 'tcp']);
        // A check that came over a TCP connection (rinfo.protocol 'tcp').
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        peer.attach(l, candidate: false);
        final out = <Sent>[];
        w.net.blocked = (s) {
          out.add(s);
          return false;
        };
        final req = encodeMessage(
          attributes: [
            StunAttribute(StunAttr.username, '${peer.agentUfrag}:peer'),
            StunAttribute(StunAttr.iceControlling, Uint8List(8)),
            const StunAttribute(StunAttr.useCandidate, true),
          ],
          key: computeShortTermKey(peer.agentPwd!),
        );
        l.handlePacket(
            req.buf, IceRemoteInfo(peer.ip, peer.port, protocol: 'tcp'));
        final rc = l.context.remoteCandidates.single;
        expect((rc.protocol, rc.tcpType, rc.type), ('tcp', 'active', 'prflx'));
        expect(l.selectedPair!.local, same(tc));
        expect(out.single.fromPort, 443, reason: 'answered over the carrier');
        expect(l.send(media), isTrue);
        expect(out.last.fromPort, 443);
      });
    });

    test(
        'handlePacket without a socket for the family is ignored; '
        'hasValidatedPair answers for the selected pair only', () {
      fake((async, w) {
        final l = w.lite('10.0.0.5');
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        l.gather();
        peer.attach(l, candidate: false);
        final port = l.context.localCandidates.single.port;
        l.handlePacket(Uint8List(30), IceRemoteInfo('2001:db8::9', 5));
        expect(l.hasValidatedPair(IceRemoteInfo(peer.ip, peer.port)), isFalse);
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 10);
        expect(l.hasValidatedPair(IceRemoteInfo(peer.ip, peer.port)), isTrue);
        expect(
            l.hasValidatedPair(IceRemoteInfo(peer.ip, peer.port + 1)), isFalse);
        l.close();
        expect(l.hasValidatedPair(IceRemoteInfo(peer.ip, peer.port)), isFalse);
      });
    });

    test('useSocket attaches a shared socket after construction', () {
      fake((async, w) {
        final a = w.agent(ip: null);
        final s = w.net.socket('10.0.0.7');
        a.useSocket(s);
        expect(a.context.externalSocket, same(s));
        expect(a.context.localCandidates.single.ip, '10.0.0.7');
        final s6 = w.net.socket('2001:db8::7');
        a.useSocket(s6);
        expect(a.context.externalSocket6, same(s6));
      });
    });
  });

  group('signaling and API', () {
    test(
        'object-form remote candidates are lower-cased; strings parsed; null '
        'ends them', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        a.addRemoteCandidate(IceCandidate(
            foundation: 'x',
            component: 1,
            protocol: 'UDP',
            priority: 1,
            ip: '10.0.0.9',
            port: 9,
            type: 'HOST'));
        a.addRemoteCandidate('candidate:y 1 udp 1 10.0.0.8 8 typ host');
        a.addRemoteCandidate('garbage');
        expect(a.remoteCandidates.map((c) => (c.protocol, c.type)),
            [('udp', 'host'), ('udp', 'host')]);
        expect(a.context.checkList, hasLength(2));
        expect(a.context.remoteCandidatesEnded, isFalse);
        a.addRemoteCandidate(null);
        expect(a.context.remoteCandidatesEnded, isTrue);
      });
    });

    test('pairs only over the same component, protocol and address family', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        a.addRemoteCandidate('candidate:1 2 udp 1 10.0.0.9 9 typ host');
        a.addRemoteCandidate(
            'candidate:2 1 tcp 1 10.0.0.9 10 typ host tcptype passive');
        a.addRemoteCandidate('candidate:3 1 udp 1 2001:db8::9 11 typ host');
        expect(a.context.checkList, isEmpty);
        a.addRemoteCandidate('candidate:4 1 udp 1 10.0.0.9 12 typ host');
        expect(a.context.checkList, hasLength(1));
      });
    });

    test('the check list stays sorted by priority, ties in arrival order', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        for (final (port, prio) in [(1, 5), (2, 9), (3, 5), (4, 7), (5, 9)]) {
          a.addRemoteCandidate(
              'candidate:$port 1 udp $prio 10.0.0.9 $port typ host');
        }
        expect(a.context.checkList.map((p) => p.remote.port), [2, 5, 4, 1, 3]);
        a.setRole(false);
        expect(a.context.checkList.map((p) => p.remote.port), [2, 5, 4, 1, 3]);
      });
    });

    test('local credentials set from outside: localparameters event', () {
      final a = IceAgent(const IceAgentOptions());
      final r = Rec(a);
      a.setLocalParameters(ufrag: 'zzzz', pwd: 'q' * 22);
      expect(r.localParams.single.ufrag, 'zzzz');
      a.setLocalParameters(ufrag: 'zzzz', pwd: 'q' * 22);
      a.setLocalParameters(ufrag: '', pwd: null);
      expect(r.localParams, hasLength(1));
      expect(a.localParameters.pwd, 'q' * 22);
      a.close();
    });

    test('setRole is idempotent and emits rolechange on a change', () {
      final a = IceAgent(const IceAgentOptions());
      final r = Rec(a);
      a.setRole(true);
      a.setRole(false);
      a.setRole(false);
      expect(r.roles, ['controlled']);
      a.close();
    });

    test('PAC timer starts with the remote password', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        ms(async, 1234);
        expect(a.context.pacStartedAt, 0);
        a.setRemoteParameters(ufrag: 'peer', pwd: 'x' * 22);
        expect(a.context.pacStartedAt, clock.now().millisecondsSinceEpoch);
      });
    });

    test(
        'a candidate trickled in after failed reopens the session '
        '(failed -> checking) and can connect', () {
      fake((async, w) {
        final quiet = RawPeer(w.net, '10.0.0.8')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        quiet.attach(a);
        ms(async, 16000);
        expect(a.state, 'failed');
        final r = Rec(a);
        final late =
            RawPeer(w.net, '10.0.0.9', ufrag: quiet.ufrag, pwd: quiet.pwd);
        a.addRemoteCandidate(late.candidate);
        expect(a.state, 'checking');
        ms(async, 300);
        expect(r.states, ['checking', 'connected']);
        // Lite or no new pair: stays failed.
      });
    });

    test('after a path once worked, a reopen reports disconnected', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.8');
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 300);
        peer.answer = false;
        ms(async, 20000);
        expect(a.state, 'failed');
        final r = Rec(a);
        final late =
            RawPeer(w.net, '10.0.0.9', ufrag: peer.ufrag, pwd: peer.pwd)
              ..answer = false;
        a.addRemoteCandidate(late.candidate);
        expect(a.state, 'disconnected');
        expect(r.states, ['disconnected'], reason: 'straight there');
        // A known candidate again: no new pair, nothing reopens.
      });
    });

    test('close: terminal, sockets closed, events stop', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 300);
        final r = Rec(a);
        a.close();
        expect(r.states, ['closed']);
        expect(a.state, 'closed');
        expect(w.net.sockets.where((s) => s.ip == '10.0.0.1').single.closed,
            isTrue);
        expect(a.send(media), isFalse);
        a.setContext({'state': 'connected'});
        a.gather();
        a.close();
        expect(r.states, ['closed']);
        final n = peer.requests.length;
        ms(async, 5000);
        expect(peer.requests.length, n);
        expect(a.context.pingTimer, isNull);
      });
    });
  });

  group('mDNS (through an injected handle)', () {
    const uuidName = '1f2e3d4c-5b6a-4789-a012-3456789abcde.local';

    IceCandidate mdnsCand(String name, [int port = 9]) => IceCandidate(
        foundation: 'm',
        component: 1,
        protocol: 'udp',
        priority: computeCandidatePriority('host'),
        ip: name,
        port: port,
        type: 'host');

    test('without mDNS a ".local" candidate is dropped with a candidateerror',
        () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1');
        final r = Rec(a);
        a.addRemoteCandidate(mdnsCand(uuidName));
        expect(a.context.remoteCandidates, isEmpty);
        expect(
            (r.candidateErrors.single.type, r.candidateErrors.single.address),
            ('mdns', uuidName));
        expect('${r.candidateErrors.single.error}', contains('not enabled'));
      });
    });

    test('a name that is not one UUID label is never resolved', () {
      fake((async, w) {
        final m = FakeMdns();
        final a =
            w.agent(ip: '10.0.0.1', mdns: IceMdnsOptions(acquire: m.acquire));
        final r = Rec(a);
        a.addRemoteCandidate(mdnsCand('printer.local'));
        ms(async, 10);
        expect(m.resolved, isEmpty);
        expect('${r.candidateErrors.single.error}', contains('UUID'));
      });
    });

    test('ignored silently under relay and in lite', () {
      fake((async, w) {
        final m = FakeMdns();
        final a = w.agent(
            ip: '10.0.0.1',
            policy: 'relay',
            mdns: IceMdnsOptions(acquire: m.acquire));
        a.gather();
        ms(async, 1);
        final r = Rec(a);
        a.addRemoteCandidate(mdnsCand(uuidName));
        final l = w.lite('10.0.0.5');
        final rl = Rec(l);
        l.addRemoteCandidate(mdnsCand(uuidName));
        ms(async, 10);
        expect(m.resolved, isEmpty);
        expect(r.candidateErrors, isEmpty);
        expect(rl.candidateErrors, isEmpty);
      });
    });

    test(
        'resolved: the candidate enters with the real IP and keeps its name; '
        'one acquire for concurrent resolutions', () {
      fake((async, w) {
        final m = FakeMdns()..names[uuidName] = '10.0.0.9';
        const other = '2f2e3d4c-5b6a-4789-a012-3456789abcde.local';
        m.names[other] = '10.0.0.8';
        final a =
            w.agent(ip: '10.0.0.1', mdns: IceMdnsOptions(acquire: m.acquire));
        a.gather();
        ms(async, 1);
        a.setRemoteParameters(ufrag: 'peer', pwd: 'x' * 22);
        a.addRemoteCandidate(mdnsCand(uuidName));
        a.addRemoteCandidate(mdnsCand(other));
        expect(a.context.mdns.pendingResolves, 2);
        ms(async, 20);
        expect(m.acquires, 1);
        expect(a.context.mdns.pendingResolves, 0);
        final c = a.context.remoteCandidates.first;
        expect((c.ip, c.mdnsName), ('10.0.0.9', uuidName));
        expect(a.context.checkList.map((p) => p.remote.ip),
            ['10.0.0.9', '10.0.0.8']);
      });
    });

    test('a pending resolution holds "failed"; its failure decides it', () {
      fake((async, w) {
        final m = FakeMdns()..delayMs = 20000;
        final a =
            w.agent(ip: '10.0.0.1', mdns: IceMdnsOptions(acquire: m.acquire));
        final r = Rec(a);
        a.gather();
        ms(async, 1);
        a.setRemoteParameters(ufrag: 'peer', pwd: 'x' * 22);
        a.addRemoteCandidate(mdnsCand(uuidName));
        a.addRemoteCandidate(null);
        ms(async, 16000);
        expect(a.state, 'new', reason: 'a resolution can still create pairs');
        ms(async, 5000);
        expect(r.candidateErrors.single.type, 'mdns');
        expect(a.state, 'failed');
      });
    });

    test(
        'register: host candidates announced under a ".local" name, real IP '
        'inside, srflx raddr scrubbed; loopback not registered; goodbye at '
        'close', () {
      fake((async, w) {
        w.net.nat['10.0.0.1'] = '203.0.113.1';
        w.net.stunServer('198.51.100.1');
        final m = FakeMdns()..delayMs = 5;
        final a = IceAgent(IceAgentOptions(
          includeLoopback: true,
          mdns: IceMdnsOptions(register: true, acquire: m.acquire),
          iceServers: const [
            IceServer(urls: ['stun:198.51.100.1'])
          ],
          listInterfaces: () async => const [
            NetIf('10.0.0.1', v4: true),
            NetIf('127.0.0.1', v4: true, internal: true),
          ],
          bindSocket: w.net.bind,
        ));
        final r = Rec(a);
        a.gather();
        ms(async, 1);
        expect(r.candidates.map((c) => c?.ip), ['127.0.0.1'],
            reason: 'the registration is in flight');
        ms(async, 50);
        final ann = r.candidates;
        expect(ann.last, isNull);
        final host = ann.firstWhere((c) => c?.ip.endsWith('.local') ?? false)!;
        expect(m.registered, ['10.0.0.1']);
        expect(
            a.context.localCandidates.map((c) => c.ip), contains('10.0.0.1'));
        final srflx = ann.firstWhere((c) => c?.type == 'srflx')!;
        expect((srflx.relatedAddress, srflx.relatedPort), ('0.0.0.0', 9));
        expect(a.localCandidates.map((c) => c.ip), contains(host.ip));
        a.close();
        expect(m.unregistered, ['10.0.0.1']);
        expect(m.released, 1);
      });
    });

    test('a failed registration reports and falls back to the plain candidate',
        () {
      fake((async, w) {
        final m = FakeMdns()..registerError = StateError('port 5353 busy');
        final a = w.agent(
            ip: '10.0.0.1',
            mdns: IceMdnsOptions(register: true, acquire: m.acquire));
        final r = Rec(a);
        a.gather();
        ms(async, 10);
        expect(r.candidates.map((c) => c?.ip), ['10.0.0.1', null]);
        expect(r.candidateErrors.single.type, 'mdns');
      });
    });

    test('lite never registers', () {
      fake((async, w) {
        final m = FakeMdns();
        final s = w.net.socket('10.0.0.5');
        final l = IceAgent(IceAgentOptions(
            socket: s,
            mdns: IceMdnsOptions(register: true, acquire: m.acquire)));
        l.gather();
        ms(async, 10);
        expect(l.context.localCandidates.single.ip, '10.0.0.5');
        expect(m.acquires, 0);
        l.close();
      });
    });

    test('a handle acquired after close is released', () {
      fake((async, w) {
        final m = FakeMdns()..acquireDelayMs = 50;
        final a =
            w.agent(ip: '10.0.0.1', mdns: IceMdnsOptions(acquire: m.acquire));
        a.addRemoteCandidate(mdnsCand(uuidName));
        a.close();
        ms(async, 100);
        expect(m.released, 1);
        expect(m.resolved, isEmpty);
      });
    });
  });

  group('port mapping', () {
    test(
        'a mapping per base becomes an srflx candidate (foundation '
        '"portmap"); unmapped and released at close', () {
      fake((async, w) {
        final pm = FakePortMap();
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.1', v4: true),
          NetIf('10.0.0.2', v4: true)
        ], portMapping: IcePortMappingOptions(acquire: pm.acquire));
        final r = Rec(a);
        a.gather();
        ms(async, 1);
        expect(a.gatheringState, 'gathering', reason: 'mappings in flight');
        ms(async, 20);
        expect(a.gatheringState, 'complete');
        final s =
            a.context.localCandidates.where((c) => c.type == 'srflx').toList();
        expect(s, hasLength(2));
        expect(s.first.ip, '198.51.100.7');
        expect(s.first.via, 'natpmp');
        expect(
            s.first.foundation,
            computeFoundation(
                'srflx', s.first.relatedAddress!, 'udp', 'portmap'));
        expect(s.first.port, s.first.relatedPort! + 1000);
        expect(pm.acquires, 1);
        expect(r.candidates.last, isNull);
        a.close();
        expect(pm.unmapped, hasLength(2));
        expect(pm.released, 1);
      });
    });

    test('CGNAT: reported once for all bases; other errors per base', () {
      fake((async, w) {
        final pm = FakePortMap()
          ..error = PortMapException('EPORTMAPCGNAT', 'cgnat');
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.1', v4: true),
          NetIf('10.0.0.2', v4: true)
        ], portMapping: IcePortMappingOptions(acquire: pm.acquire));
        final r = Rec(a);
        a.gather();
        ms(async, 20);
        expect(r.candidateErrors, hasLength(1));
        expect(r.candidateErrors.single.type, 'portmap');
        final pm2 = FakePortMap()
          ..error = PortMapException('EPORTMAPBUDGET', 'slow');
        final b = w.agent(ifaces: const [
          NetIf('10.0.1.1', v4: true),
          NetIf('10.0.1.2', v4: true)
        ], portMapping: IcePortMappingOptions(acquire: pm2.acquire));
        final rb = Rec(b);
        b.gather();
        ms(async, 20);
        expect(rb.candidateErrors.map((e) => e.base), ['10.0.1.1', '10.0.1.2']);
      });
    });

    test('not under relay, not in lite', () {
      fake((async, w) {
        final pm = FakePortMap();
        final a = w.agent(
            ip: '10.0.0.1',
            policy: 'relay',
            portMapping: IcePortMappingOptions(acquire: pm.acquire));
        a.gather();
        final s = w.net.socket('10.0.0.5');
        final l = IceAgent(IceAgentOptions(
            socket: s,
            portMapping: IcePortMappingOptions(acquire: pm.acquire)));
        l.gather();
        ms(async, 20);
        expect(pm.acquires, 0);
        expect(l.context.portmap.enabled, isFalse);
        l.close();
      });
    });

    test('the default acquirer drives portmap.dart with an injected mapper',
        () {
      fake((async, w) {
        final mapper = FakeMapper();
        final a = w.agent(
            ip: '10.0.0.1',
            portMapping: IcePortMappingOptions(instance: mapper));
        a.gather();
        ms(async, 20);
        final s =
            a.context.localCandidates.firstWhere((c) => c.type == 'srflx');
        expect((s.ip, s.via), ('198.51.100.8', 'pcp'));
        a.close();
        ms(async, 1);
        expect(mapper.unmapped, [s.relatedPort]);
      });
    });
  });

  group('boundaries (from the mutation check)', () {
    (IceAgent, RawPeer) conn(FakeAsync async, World w,
        {bool controlling = true, bool iceLite = false}) {
      final peer = RawPeer(w.net, '10.0.0.9');
      final a = w.agent(ip: '10.0.0.1', controlling: controlling);
      a.gather();
      ms(async, 1);
      peer.attach(a, iceLite: iceLite);
      ms(async, 10000);
      return (a, peer);
    }

    int now() => clock.now().millisecondsSinceEpoch;

    // Run to just past the scheduler's next wake-up.
    void toNextTick(FakeAsync async, IceAgent a) =>
        ms(async, a.context.pingDueAt - now() + 1);

    bool pingedAfter(FakeAsync async, IceAgent a, IcePair p, int sinceMs) {
      p.lastPingSent = a.context.pingDueAt - sinceMs;
      final n = p.pingsSent;
      toNextTick(async, a);
      return p.pingsSent > n;
    }

    test('keepalive: exactly 2500 ms once the RTT settled, 900 ms before', () {
      fake((async, w) {
        final (a, _) = conn(async, w);
        final p = a.selectedPair!;
        expect(p.rttSamples, greaterThan(4));
        expect(pingedAfter(async, a, p, 2499), isFalse);
        expect(pingedAfter(async, a, p, 2500), isTrue);
        p.rttSamples = 2;
        expect(pingedAfter(async, a, p, 899), isFalse);
        expect(pingedAfter(async, a, p, 900), isTrue);
      });
    });

    test(
        'writable -> unreliable needs 5 unanswered checks, the 5th older '
        'than an RTT, and 5 s', () {
      fake((async, w) {
        final (a, peer) = conn(async, w);
        final p = a.selectedPair!;
        peer.answer = false;
        ms(async, 20);
        void arrange(int unanswered, int fifthAgo) {
          final due = a.context.pingDueAt;
          p
            ..writeState = 'writable'
            ..unanswered = unanswered
            ..unansweredFirstAt = due - 6000
            ..unansweredFifthAt = due - fifthAgo;
          // No keepalive in the way.
          p.lastPingSent = due;
        }

        arrange(4, 1000);
        toNextTick(async, a);
        expect(p.writeState, 'writable', reason: '4 unanswered');
        arrange(5, 50);
        toNextTick(async, a);
        expect(p.writeState, 'writable', reason: 'the 5th within an RTT');
        arrange(5, 1000);
        toNextTick(async, a);
        expect(p.writeState, 'unreliable');
      });
    });

    test('the 5th unanswered check stamps unansweredFifthAt', () {
      fake((async, w) {
        final (a, peer) = conn(async, w);
        final p = a.selectedPair!;
        peer.answer = false;
        while (p.unanswered < 5) {
          ms(async, 10);
        }
        expect(p.unanswered, 5);
        expect(p.unansweredFifthAt, p.lastPingSent);
      });
    });

    test('controlled: no pruning before the peer nominated the selected pair',
        () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final quiet = RawPeer(w.net, '10.0.0.8')..answer = false;
        final a = w.agent(ip: '10.0.0.1', controlling: false);
        a.gather();
        ms(async, 1);
        peer.attach(a);
        a.addRemoteCandidate(IceCandidate(
            foundation: 'q',
            component: 1,
            protocol: 'udp',
            priority: computeCandidatePriority('srflx'),
            ip: quiet.ip,
            port: quiet.port,
            type: 'srflx'));
        ms(async, 3000);
        final low =
            a.context.checkList.firstWhere((p) => p.remote.ip == quiet.ip);
        expect(a.selectedPair, isNotNull);
        expect(low.pruned, isFalse);
        peer.check('10.0.0.1', a.selectedPair!.local.port,
            controlling: true, useCandidate: true);
        ms(async, 300);
        expect(a.selectedPair!.nominated, isTrue);
        expect(low.pruned, isTrue);
      });
    });

    test('a backup pair is re-checked 25 s after its last RESPONSE', () {
      fake((async, w) {
        w.net.latencyOf =
            (s) => s.fromIp == '10.0.1.1' || s.toIp == '10.0.1.1' ? 400 : 5;
        final peer = RawPeer(w.net, '10.0.0.9');
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.1', v4: true),
          NetIf('10.0.1.1', v4: true)
        ]);
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 3000);
        final o = a.context.checkList
            .firstWhere((p) => !identical(p, a.selectedPair));
        expect(o.local.ip, '10.0.1.1');
        final times = <int>[];
        var last = o.pingsSent;
        for (var i = 0; i < 6000; i++) {
          ms(async, 10);
          if (o.pingsSent != last) {
            last = o.pingsSent;
            times.add(now());
          }
        }
        expect(times.length, greaterThanOrEqualTo(2));
        for (var i = 1; i < times.length; i++) {
          expect(times[i] - times[i - 1], inInclusiveRange(25800, 26100));
        }
      });
    });

    test(
        'toward a lite peer: no USE-CANDIDATE while the selected pair is '
        'not working', () {
      fake((async, w) {
        final (a, peer) = conn(async, w, iceLite: true);
        final p = a.selectedPair!;
        peer.answer = false;
        while (p.writeState != 'unreliable') {
          ms(async, 10);
        }
        final n = peer.requests.length;
        ms(async, 1000);
        final later = peer.requests.skip(n).toList();
        expect(later, isNotEmpty);
        expect(later.any((r) => r.$1.has(StunAttr.useCandidate)), isFalse);
      });
    });

    test(
        'semi-aggressive nomination skips a pair that would not beat the '
        'working selected one (equal priority)', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final a = w.agent(ifaces: const [
          NetIf('10.0.0.1', v4: true),
          NetIf('10.0.1.1', v4: true)
        ]);
        a.gather();
        ms(async, 1);
        peer.attach(a);
        ms(async, 3000);
        final selIp = a.selectedPair!.local.ip;
        final n = peer.requests.length;
        ms(async, 30000);
        final backup =
            peer.requests.skip(n).where((r) => r.$2.address != selIp).toList();
        expect(backup, isNotEmpty);
        expect(backup.any((r) => r.$1.has(StunAttr.useCandidate)), isFalse);
      });
    });

    test('lite: nominations in the same millisecond - the selected pair stays',
        () {
      fake((async, w) {
        final l = w.lite('10.0.0.5');
        final p1 = RawPeer(w.net, '10.0.0.9')..answer = false;
        l.gather();
        p1.attach(l, candidate: false);
        final port = l.context.localCandidates.single.port;
        final p2 = RawPeer(w.net, '10.0.0.10', ufrag: p1.ufrag, pwd: p1.pwd)
          ..answer = false
          ..agentUfrag = p1.agentUfrag
          ..agentPwd = p1.agentPwd;
        p1.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 100);
        ms(async, 10);
        final pair1 = l.selectedPair!;
        p1.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 100);
        p2.check('10.0.0.5', port,
            controlling: true, useCandidate: true, priority: 200);
        ms(async, 10);
        expect(l.selectedPair, same(pair1));
      });
    });

    test(
        'no media on a selected pair that timed out, even before the state '
        'says failed', () {
      fake((async, w) {
        final (a, _) = conn(async, w);
        a.selectedPair!.writeState = 'timeout';
        expect(a.state, 'connected');
        expect(a.send(media), isFalse);
      });
    });

    test('lite liveness wakes at the threshold, not at the next tick', () {
      fake((async, w) {
        final l = w.lite('10.0.0.5', liteTickMs: 7000);
        final peer = RawPeer(w.net, '10.0.0.9')..answer = false;
        l.gather();
        peer.attach(l, candidate: false);
        final port = l.context.localCandidates.single.port;
        peer.check('10.0.0.5', port, controlling: true, useCandidate: true);
        ms(async, 5);
        ms(async, 14999);
        expect(l.state, 'connected');
        ms(async, 1);
        expect(l.state, 'disconnected');
      });
    });

    test('a weak channel retries pruned pairs too', () {
      fake((async, w) {
        final peer = RawPeer(w.net, '10.0.0.9');
        final quiet = RawPeer(w.net, '10.0.0.8')..answer = false;
        final a = w.agent(ip: '10.0.0.1');
        a.gather();
        ms(async, 1);
        peer.attach(a);
        a.addRemoteCandidate(IceCandidate(
            foundation: 'q',
            component: 1,
            protocol: 'udp',
            priority: computeCandidatePriority('srflx'),
            ip: quiet.ip,
            port: quiet.port,
            type: 'srflx'));
        ms(async, 3000);
        expect(
            a.context.checkList
                .firstWhere((p) => p.remote.ip == quiet.ip)
                .pruned,
            isTrue);
        final n = quiet.requests.length;
        peer.answer = false;
        ms(async, 4000);
        expect(quiet.requests.length, greaterThan(n));
      });
    });

    test(
        'restart from failed after a path worked: checking, not '
        'disconnected', () {
      fake((async, w) {
        final (a, peer) = conn(async, w);
        // A restart whose new session fails (nothing answers it).
        var p = a.restart()!;
        peer
          ..answer = false
          ..agentUfrag = p.ufrag
          ..agentPwd = p.pwd;
        peer.attach(a);
        a.gather();
        ms(async, 20000);
        expect(a.state, 'failed');
        expect(a.context.hasBeenWritable, isTrue);
        // The restart out of it starts over: checking, not disconnected.
        final r = Rec(a);
        p = a.restart()!;
        peer
          ..answer = true
          ..agentUfrag = p.ufrag
          ..agentPwd = p.pwd;
        peer.attach(a);
        a.gather();
        ms(async, 300);
        expect(r.states, ['new', 'checking', 'connected']);
      });
    });

    test(
        'restart from failed keeps the dead pair as the previous one: the '
        'state goes new -> connected (upstream quirk, kept)', () {
      fake((async, w) {
        final (a, peer) = conn(async, w);
        peer.answer = false;
        ms(async, 20000);
        expect(a.state, 'failed');
        final r = Rec(a);
        final p = a.restart()!;
        expect(a.context.previousPair, isNotNull);
        expect(a.send(media), isFalse, reason: 'the previous pair is dead');
        peer
          ..answer = true
          ..agentUfrag = p.ufrag
          ..agentPwd = p.pwd;
        peer.attach(a);
        a.gather();
        ms(async, 300);
        expect(r.states, ['new', 'connected']);
      });
    });

    test(
        'pairs formed between restart() and gather() with a relay of a '
        'dropped TURN server are discarded when the phase begins', () {
      fake((async, w) {
        final a = w.agent(ip: '10.0.0.1', iceServers: const [
          IceServer(urls: ['turn:192.0.2.40'], username: 'u', credential: 'p')
        ]);
        a.gather();
        ms(async, 10);
        a.setConfiguration(iceServers: const []);
        a.restart();
        a.setRemoteParameters(ufrag: 'peer', pwd: 'x' * 22);
        a.addRemoteCandidate('candidate:1 1 udp 1 10.0.0.9 9 typ host');
        expect(a.context.checkList.map((p) => p.local.type), contains('relay'));
        a.gather();
        expect(a.context.checkList.map((p) => p.local.type), ['host']);
      });
    });

    test(
        'a local candidate without a socket fails its pair at the first '
        'check', () {
      fake((async, w) {
        final a = w.agent(ip: null);
        final checks = <bool>[];
        a.on('paircheck', (IcePair _, bool ok) => checks.add(ok));
        a.setContext({
          'add_local_candidate': IceAgentCandidate(
              foundation: 'x',
              component: 1,
              protocol: 'udp',
              priority: 1,
              ip: '10.0.0.1',
              port: 1,
              type: 'host'),
        });
        a.setRemoteParameters(ufrag: 'peer', pwd: 'x' * 22);
        a.addRemoteCandidate('candidate:1 1 udp 1 10.0.0.9 9 typ host');
        ms(async, 10);
        final p = a.context.checkList.single;
        expect((p.errorFailed, p.state), (true, 'failed'));
        expect(checks, [false]);
      });
    });

    test('vanilla: the batch is sorted by priority, not arrival', () {
      fake((async, w) {
        w.net.nat['10.0.0.1'] = '203.0.113.1';
        w.net.stunServer('198.51.100.1');
        final m = FakeMdns()..delayMs = 50;
        final a = w.agent(
            ip: '10.0.0.1',
            trickle: false,
            mdns: IceMdnsOptions(register: true, acquire: m.acquire),
            iceServers: const [
              IceServer(urls: ['stun:198.51.100.1'])
            ]);
        final r = Rec(a);
        a.gather();
        ms(async, 200);
        expect(a.context.localCandidates.map((c) => c.type), ['srflx', 'host'],
            reason: 'the host candidate waited for its name');
        expect(r.candidates.map((c) => c?.type), ['host', 'srflx', null]);
      });
    });
  });
}

class FakeMdns implements IceMdnsHandle {
  final names = <String, String>{};
  int delayMs = 1;
  int acquireDelayMs = 1;
  Object? registerError;
  int acquires = 0;
  int released = 0;
  final resolved = <String>[];
  final registered = <String>[];
  final unregistered = <String>[];

  void acquire(void Function(Object?, IceMdnsHandle?) cb) {
    acquires++;
    Timer(Duration(milliseconds: acquireDelayMs), () => cb(null, this));
  }

  @override
  void resolve(String name, void Function(Object? err, String? ip) cb) {
    resolved.add(name);
    Timer(Duration(milliseconds: delayMs), () {
      final ip = names[name];
      ip == null ? cb(StateError('no answer for $name'), null) : cb(null, ip);
    });
  }

  @override
  void register(String ip, void Function(Object? err, String? name) cb) {
    Timer(Duration(milliseconds: delayMs), () {
      if (registerError != null) return cb(registerError, null);
      registered.add(ip);
      cb(null,
          '0a1b2c3d-0000-4000-8000-${registered.length.toString().padLeft(12, '0')}.local');
    });
  }

  @override
  void unregister(String ip) => unregistered.add(ip);

  @override
  void release() => released++;
}

class FakePortMap implements IcePortMapHandle {
  int acquires = 0;
  int released = 0;
  Object? error;
  final unmapped = <(int, String)>[];

  void acquire(void Function(Object?, IcePortMapHandle?) cb) {
    acquires++;
    Timer(const Duration(milliseconds: 1), () => cb(null, this));
  }

  @override
  void mapPort(int port, String family,
      void Function(Object? err, PortMapping? mapping) cb) {
    Timer(const Duration(milliseconds: 5), () {
      if (error != null) return cb(error, null);
      cb(
          null,
          PortMapping(
              externalIp: '198.51.100.7',
              externalPort: port + 1000,
              via: 'natpmp',
              lifetime: 3600));
    });
  }

  @override
  void unmapPort(int port, String family) => unmapped.add((port, family));

  @override
  void release() => released++;
}

class _Op implements PortMapOperation {
  @override
  final Future<PortMapperMapping> result;
  _Op(this.result);
  @override
  void cancel([String? reason]) {}
}

class FakeMapper implements PortMapper {
  final unmapped = <int>[];
  @override
  Future<GatewayInfo> start() async => const GatewayInfo(
      via: 'pcp', externalIp: '198.51.100.8', addressKind: 'public');
  @override
  PortMapOperation map(PortMapRequest r) => _Op(Future.value(PortMapperMapping(
      externalIp: '198.51.100.8',
      externalPort: r.internalPort,
      internalPort: r.internalPort,
      lifetime: r.lifetime,
      via: 'pcp')));
  @override
  Future<void> unmap(int internalPort, {String protocol = 'udp'}) async =>
      unmapped.add(internalPort);
  @override
  Future<void> close() async {}
}
