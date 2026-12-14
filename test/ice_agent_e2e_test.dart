// The ICE agent on real loopback sockets: two agents (full <-> full, full
// <-> lite on a shared socket fed through handlePacket) exchanging
// candidates through their events, media both ways, an ICE restart while
// connected, relay-only through a real TurnServer with long-term
// credentials, and srflx gathering against the TurnServer's Binding.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

const lo = '127.0.0.1';
const lo2 = '127.0.0.2';

Future<List<NetIf>> loIfs() async =>
    const [NetIf(lo, v4: true, internal: true)];

const ltAuth = AuthOptions(
    mechanism: 'long-term', realm: 'test', credentials: {'alice': 'pw'});

final media = Uint8List.fromList([0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);

Future<void> waitFor(bool Function() cond,
    {Duration timeout = const Duration(seconds: 5), String? what}) async {
  final end = DateTime.now().add(timeout);
  while (!cond()) {
    if (DateTime.now().isAfter(end)) {
      fail('timed out waiting for ${what ?? 'condition'}');
    }
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
}

void main() {
  final closers = <FutureOr<void> Function()>[];
  var errors = <Object>[];

  setUp(() => errors = []);

  tearDown(() async {
    for (final c in closers.reversed) {
      await c();
    }
    closers.clear();
    expect(errors, isEmpty, reason: 'swallowed errors');
  });

  IceAgent agent(IceAgentOptions o) {
    final a = IceAgent(o);
    a.on('error', (Object e) => errors.add(e));
    closers.add(a.close);
    return a;
  }

  IceAgent loAgent(
          {bool? controlling,
          String policy = 'all',
          List<IceServer> iceServers = const []}) =>
      agent(IceAgentOptions(
        controlling: controlling,
        includeLoopback: true,
        listInterfaces: loIfs,
        iceTransportPolicy: policy,
        iceServers: iceServers,
      ));

  void link(IceAgent a, IceAgent b) {
    a.on('candidate', (IceAgentCandidate? c) => b.addRemoteCandidate(c));
    b.on('candidate', (IceAgentCandidate? c) => a.addRemoteCandidate(c));
    final pa = a.localParameters, pb = b.localParameters;
    a.setRemoteParameters(ufrag: pb.ufrag!, pwd: pb.pwd!, iceLite: pb.iceLite);
    b.setRemoteParameters(ufrag: pa.ufrag!, pwd: pa.pwd!, iceLite: pa.iceLite);
  }

  List<Uint8List> packets(IceAgent a) {
    final l = <Uint8List>[];
    a.on('packet', (Uint8List b, IceRemoteInfo _, PacketKind __) => l.add(b));
    return l;
  }

  Future<TurnServer> turnServer() async {
    final s = TurnServer(ServerOptions(
        auth: ltAuth,
        relay: const RelayOptions(ip: lo),
        allowLoopback: true,
        listInterfaces: loIfs));
    s.on('error', (Object e) => errors.add(e));
    s.on('clientError', (Object e, ClientErrorInfo _) => errors.add(e));
    closers.add(s.stop);
    await s.listen(const ListenConfig(transport: 'udp', address: lo, port: 0));
    return s;
  }

  int portOf(TurnServer s) =>
      s.addresses.firstWhere((a) => a.transport == 'udp').port;

  test(
      'full <-> full on loopback: connected, media both ways, an ICE restart '
      'while connected, close', () async {
    final a = loAgent();
    final b = loAgent(controlling: false);
    final pa = packets(a), pb = packets(b);
    link(a, b);
    a.gather();
    b.gather();
    await waitFor(() => a.state == 'connected' && b.state == 'connected',
        what: 'connected');
    expect(a.gatheringState, 'complete');
    expect(a.selectedPair!.local.ip, lo);
    expect(a.send(media), isTrue);
    expect(b.send(Uint8List.fromList([0x17, 0xfe, 0xfd, 0])), isTrue);
    await waitFor(() => pa.isNotEmpty && pb.isNotEmpty, what: 'media');
    expect(pb.single, media);
    expect(pa.single, [0x17, 0xfe, 0xfd, 0]);

    // ICE restart: the old pair carries media until the new one is chosen.
    final states = <String>[];
    a.on('statechange', (String s, String _) => states.add(s));
    final oldPair = a.selectedPair!;
    final ra = a.restart()!, rb = b.restart()!;
    expect(a.send(media), isTrue);
    a.setRemoteParameters(ufrag: rb.ufrag!, pwd: rb.pwd!);
    b.setRemoteParameters(ufrag: ra.ufrag!, pwd: ra.pwd!);
    a.gather();
    b.gather();
    await waitFor(() => a.selectedPair != null && b.selectedPair != null,
        what: 'new selected pairs');
    expect(a.selectedPair, isNot(same(oldPair)));
    expect(a.context.previousPair, isNull);
    expect(states, isEmpty, reason: 'stays connected across the restart');
    await waitFor(() => pb.length >= 2);
    pb.clear();
    expect(a.send(media), isTrue);
    await waitFor(() => pb.isNotEmpty, what: 'media after restart');

    a.close();
    b.close();
    expect(a.state, 'closed');
    expect(a.context.sockets, isEmpty);
  });

  test(
      'mDNS: one side conceals its host candidates, the other resolves '
      'them (through acquireMdns)', () async {
    final backend = _MemoryMdns();
    final hidden = <String>[];
    // Not 127.0.0.1: loopback and link-local are never concealed (nothing
    // to hide); 127.0.0.2 is reachable on loopback all the same.
    final a = agent(IceAgentOptions(
        listInterfaces: () async => const [NetIf('127.0.0.2', v4: true)],
        mdns: IceMdnsOptions(register: true, instance: backend)));
    final b = agent(IceAgentOptions(
        controlling: false,
        includeLoopback: true,
        listInterfaces: loIfs,
        mdns: IceMdnsOptions(instance: backend)));
    a.on('candidate', (IceAgentCandidate? c) {
      if (c != null && c.type == 'host') hidden.add(c.ip);
    });
    final pb = packets(b);
    link(a, b);
    a.gather();
    b.gather();
    await waitFor(() => a.state == 'connected' && b.state == 'connected',
        what: 'connected over mDNS names');
    // Signalled as UUID .local names, never the address.
    expect(hidden, isNotEmpty);
    expect(hidden.every(isResolvableMdnsCandidate), isTrue, reason: '$hidden');
    expect(backend.resolved, isNotEmpty);
    expect(a.send(media), isTrue);
    await waitFor(() => pb.isNotEmpty, what: 'media');
    a.close();
    b.close();
    // The names are withdrawn when the last agent lets go.
    await waitFor(() => mdnsActiveHandles == 0);
    expect(backend.live, isEmpty);
  });

  test('full controlling <-> lite on a shared socket fed by handlePacket',
      () async {
    final raw = await RawDatagramSocket.bind(lo, 0);
    closers.add(raw.close);
    final shared = UdpIceSocket(raw);
    final l = agent(IceAgentOptions(socket: shared));
    raw.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = raw.receive()) != null) {
        l.handlePacket(d!.data, IceRemoteInfo(d.address.address, d.port));
      }
    });
    final a = loAgent(controlling: false);
    final pa = packets(a), pl = packets(l);
    link(a, l);
    expect(a.role, 'controlling', reason: 'a lite peer');
    l.gather();
    a.gather();
    await waitFor(() => a.state == 'connected' && l.state == 'connected',
        what: 'connected');
    expect(l.selectedPair!.nominated, isTrue);
    expect(l.hasValidatedPair(IceRemoteInfo(lo, a.selectedPair!.local.port)),
        isTrue);
    expect(a.send(media), isTrue);
    expect(l.send(media), isTrue);
    await waitFor(() => pa.isNotEmpty && pl.isNotEmpty, what: 'media');
    l.close();
    expect(raw.port, shared.address().port, reason: 'not closed by the agent');
  });

  test('relay only, through a real TurnServer with long-term credentials',
      () async {
    final s = await turnServer();
    final a = loAgent(policy: 'relay', iceServers: [
      IceServer(
          urls: ['turn:$lo:${portOf(s)}?transport=udp'],
          username: 'alice',
          credential: 'pw')
    ]);
    final b = loAgent(controlling: false);
    final announced = <IceAgentCandidate>[];
    a.on('candidate', (IceAgentCandidate? c) {
      if (c != null) announced.add(c);
    });
    final pa = packets(a), pb = packets(b);
    link(a, b);
    a.gather();
    b.gather();
    await waitFor(() => a.state == 'connected' && b.state == 'connected',
        what: 'connected via the relay');
    expect(announced.map((c) => c.type), ['relay']);
    expect(announced.single.relatedAddress, '0.0.0.0');
    expect(a.selectedPair!.local.type, 'relay');
    expect(a.send(media), isTrue);
    expect(b.send(media), isTrue);
    await waitFor(() => pa.isNotEmpty && pb.isNotEmpty, what: 'relayed media');
    expect(pa.first, media);
    expect(pb.first, media);
    a.close();
    expect(a.context.turnClients, isEmpty);
  });

  test(
      'a TURN server that refuses the credentials: candidateerror, gathering '
      'completes', () async {
    final s = await turnServer();
    final a = loAgent(iceServers: [
      IceServer(
          urls: ['turn:$lo:${portOf(s)}'], username: 'alice', credential: 'bad')
    ]);
    final errs = <IceCandidateError>[];
    a.on('candidateerror', (IceCandidateError e) => errs.add(e));
    a.gather();
    await waitFor(() => a.gatheringState == 'complete', what: 'complete');
    expect(errs.single.type, 'relay');
    expect(errs.single.base, lo);
  });

  test(
      'srflx against the TurnServer\'s Binding (a shared socket on '
      '127.0.0.2 announcing a public address)', () async {
    final s = await turnServer();
    final raw = await RawDatagramSocket.bind(lo2, 0);
    closers.add(raw.close);
    final a = agent(IceAgentOptions(
      mode: 'full',
      socket: UdpIceSocket(raw),
      announcedAddresses: const [IceAnnouncedAddress('203.0.113.5')],
      iceServers: [
        IceServer(urls: ['stun:$lo:${portOf(s)}'])
      ],
    ));
    raw.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = raw.receive()) != null) {
        a.handlePacket(d!.data, IceRemoteInfo(d.address.address, d.port));
      }
    });
    final cands = <IceAgentCandidate?>[];
    a.on('candidate', (IceAgentCandidate? c) => cands.add(c));
    a.gather();
    await waitFor(() => a.gatheringState == 'complete', what: 'complete');
    expect(cands.map((c) => c?.type), ['host', 'srflx', null]);
    final srflx = cands[1]!;
    expect((srflx.ip, srflx.port), (lo2, raw.port));
    expect((srflx.relatedAddress, srflx.relatedPort), (lo2, raw.port));
    expect(cands[0]!.ip, '203.0.113.5');
  });
}

/// An in-memory mDNS: names claimed through one handle resolve through any.
class _MemoryMdns implements MdnsBackend {
  final live = <String, List<String>>{};
  final resolved = <String>[];

  @override
  Future<List<String>> resolveHostname(String hostname,
      {required Duration timeout, bool unicast = false}) async {
    resolved.add(hostname);
    final a = live[hostname.substring(0, hostname.length - '.local'.length)];
    if (a == null) throw MdnsException('no answer: $hostname', 'EMDNSTIMEOUT');
    return a;
  }

  @override
  MdnsRegistration claimHost(String label,
      {required List<String> addresses, bool skipProbe = false}) {
    live[label] = addresses;
    return _Reg(() => live.remove(label));
  }

  @override
  Future<void> destroy() async {}
}

class _Reg implements MdnsRegistration {
  final void Function() _stop;
  _Reg(this._stop);
  @override
  void stop() => _stop();
}
