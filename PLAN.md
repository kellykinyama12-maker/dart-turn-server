# dart-turn-server — porting plan

A pure-Dart port of [turn-server](https://github.com/colocohen/turn-server)
(Node.js, Apache-2.0, v0.10.0; source in `../turn-server`): STUN/TURN server,
client and ICE agent.

## Ground rules

- **Pure Dart, sibling package.** No changes to `../dart-webrtc`. Its TURN
  code (`lib/src/turn`, from work package W14) was the starting point. It is a
  subset of `wire.js` (no RFC 8489 extras, attribute ordering rules or URI
  parsing), so `wire.dart` follows the JavaScript and the dart-webrtc code
  serves as a cross-check.
- **Behaviour of the JS, idioms of Dart.**
  - IPs stay strings in Node's text form, because permissions and allocations are keyed by them.
  - Attribute values are typed classes instead of plain objects.
  - Errors become exceptions or `null`, matching what the JS returns.
- **The JS comments are the spec of its bug fixes.** Each one becomes a test (for example: IPv4-mapped text, UTF-8 cuts, attributes after MESSAGE-INTEGRITY, NAT64 peers).
- **Testing is king.** Code is test-first where a spec exists (the RFC 5769 vectors), and every module is mutation-checked before commit.
- Interop tests against the Node implementation are out of scope, by choice.

## Module map

| JS (lines) | Dart | Phase |
|---|---|---|
| `src/wire.js` (1361) | `lib/src/wire.dart` | 1 ✅ |
| `src/peer_policy.js` (258) | `lib/src/peer_policy.dart` | 1 ✅ |
| `src/random.js`, `udp_buffers.js` | `wire.dart` (`randomBytes`), `lib/src/udp_buffers.dart` | 1, 3 ✅ |
| `src/session.js` (2418) | `lib/src/session.dart` + `lib/src/events.dart` | 2 ✅ |
| `src/server.js` (2501) | `lib/src/server.dart` (+ `net_util.dart`) | 3 ✅ (UDP), 4–6 |
| `src/socket.js` (1709) | `lib/src/socket.dart` (`TurnSocket`) | 3 ✅ (UDP), 4–6 |
| `index.js` (256), `index.d.ts` | `lib/src/client.dart` (`resolveUri`, `connectUri`, `getPublicIP`, `detectNAT`), `lib/turn_server.dart` | 7 ✅ |
| `src/ice_candidate.js` (507) | `lib/src/ice/candidate.dart` | 8 ✅ |
| `src/ice_agent.js` (4076) | `lib/src/ice/agent.dart` + `agent_io.dart` | 8 ✅ |
| `src/ice_mdns.js` (294) | `lib/src/ice/mdns.dart` + `mdns_backend.dart` | 8 ✅ |
| `src/ice_portmap.js` (335) | `lib/src/ice/portmap.dart` + `portmap_backend.dart` (NAT-PMP / PCP) | 8 ✅ |

## Phases

1. **Wire format + peer policy** ✅
   - All attributes, including vendor ones.
   - SHA-1/256/384/512 integrity; SASLprep (RFC 4013 mapping plus NFKC via `unorm_dart`); fingerprints.
   - ChannelData and stream framing; RFC 7983 demux; STUN/TURN URIs.
   - Peer address classes, CIDR allow/deny lists, embedded-IPv4 handling.
   - Tests: RFC 5769 vectors plus 44 others; mutation-checked.
2. **Session (`session.js`)** ✅. One `Session` per 5-tuple, transport-free: bytes go in through `message()`, and replies leave through the `'message'` event.
   - **Server side:**
     - long-term, short-term and OAuth authentication, in RFC 8489 §9.2.4 order;
     - RFC 8489 nonces (cookie, HMAC, bound to the source, renewed at half-life); REST/ephemeral credentials; PASSWORD-ALGORITHM(S) bid-down checks;
     - Allocate, Refresh, CreatePermission, ChannelBind and Send, with every RFC 8656 / RFC 6062 validation;
     - deferred allocation confirm/reject; the retransmission cache; ORIGIN consistency; the RFC 5780 Binding extras.
   - **Client side:** transactions (§6.3 matching), response integrity (§9.2.5), the RFC 8489 §6.2.1/§6.2.2 timers, 401/438 retries (algorithm choice, USERHASH, bid-down and same-credentials rules), and auto-refresh.
   - **Hooks:** the async contract (sync or deferred, fail-closed after `hookTimeout`); `beforeRelay` stays synchronous.
   - **Tests:** 76 session tests with `fake_async`; any exception a session swallows fails the test. Mutation-checked.
   - **Port notes:**
     - Events keep their JS names and arguments through a small Node-style `EventEmitter`. Hook payloads are typed (`AllocateInfo` etc.); `lifetime` stays mutable, as in the JS.
     - `setContext` takes a map, so "key present with null" keeps its JS meaning.
     - `Allocation.defer()` replaces `socket.js` setting `alloc._confirmed = true`.
     - DONT-FRAGMENT is always 420, because nothing sets `supportsDontFragment` (kept as an option).

3. **Server over UDP** ✅ (`server.js` + the UDP half of `socket.js`): `TurnServer` and `TurnSocket`.
   - **Listeners:** UDP on its own sockets (the unspecified address split per interface address), or an external socket shared with another protocol (`handlePacket` / `hasClient`, RFC 9443).
   - **Admission:** stateless Binding answers and 401 challenges for unknown 5-tuples (no client kept), only STUN requests open a client, `maxConnections`, the `accept` hook and `realmCallback` (deferred, fail-closed), drop-not-queue while a decision is pending.
   - **Relay:** ports from the range (random walk, EVEN-PORT and RESERVATION-TOKEN, `relayCallback`, 440 on a family mismatch), relay-to-relay in memory, `relay.local`, the own-address rules (RFC 8656 §21.1.7), ICMP for failed sends.
   - **Limits:** user, IP and total quotas, `maxDataSize`, permission and channel caps (live entries only), idle reaping, drain and stop, statistics, `getConfiguration` / `setConfiguration`.
   - **Tests:** 93 tests over real loopback sockets, failing on any `clientError` or server `error`. Mutation-checked: 79 mutants, 12 survivors in the first run (11 distinct). Nine got tests. Two are equivalent: `hasClient`'s source-port pre-filter is only a speed-up, and its destroyed check guards a table `stop()` has already emptied.
   - **Port notes:**
     - `listen()` and `start()` return a Future that completes once the sockets are bound; `stop()` and `drain()` return Futures.
     - Interface addresses are listed asynchronously in Dart, so the own-address cache is loaded before listening and refreshed in the background every 30 s. `listInterfaces` can be injected (tests use it).
     - `setConfiguration` takes a map, as in the JS; a malformed value throws `ArgumentError` (JS `TypeError`), a fixed one `InvalidModificationError`.
     - `maxDataSize` is checked by one hook that reads the live value. The JS picked a branch when each client connected, so a limit set later never reached existing clients, against its own documentation.
   - **Upstream bug fixed:** a tenant that `realmCallback` put under a non-long-term mechanism was never answered over UDP. Its unauthenticated requests all took the stateless-challenge path, which returned without a reply; now that path creates a client for it.
   - **Left for later phases:** the TCP relay (Phase 5) and the stream, DTLS and WebSocket transports (Phases 4 and 6). For now `listen` reports those transports as an error.
4. **TCP, TLS and WebSocket listeners** ✅ (the stream half of `server.js` and `socket.js`): `server_stream.dart`, `stream_io.dart`, `raw_socket.dart`.
   - **Listeners:** TCP, TLS (ALPN `stun.turn` / `stun.nat-discovery`) and WebSocket (ws, wss) on sockets of our own. `handleTcpConnection`, `handleSecureConnection`, `handleStream` and `handleWebSocket` take connections accepted elsewhere (port sharing).
   - **Admission:** the same as UDP (`accept`, `realmCallback`, `maxConnections`, draining). A stream stays paused while `accept` decides; WebSocket frames are held, up to 32.
   - **Framing:** self-delimiting STUN and ChannelData padded to 4 (RFC 8489 §6.2.2, RFC 8656 §12.5). Bad framing closes the connection on the server; the client resynchronises.
   - **Backpressure:** relayed media past 256 KB queued on a stream client is dropped (`stats.relayDropped`); STUN responses always go out.
   - **Handshakes:** a TLS or WebSocket connection counts against `maxConnections` during its handshake and has `handshakeTimeout` to finish (TLS and the Upgrade together for wss). A stream client with no allocation is closed after `unallocatedTimeout` of quiet.
   - **Client:** `TurnSocket` over tcp, tls (`ca`, `rejectUnauthorized`, ALPN), ws and wss.
   - **Tests:** 39 tests: framing and the writer as units, then each transport end to end on loopback, with a self-signed test certificate in `test/fixtures`. Mutation-checked: 35 mutants, 8 survivors. Seven got tests. One is equivalent: the adapter's paused-read guard is a backstop, since pausing already switches reading off.
   - **Port notes:**
     - **No SNICallback**, because dart:io has no per-name certificate selection. `contextFor(TlsConnectionInfo)` picks a `SecurityContext` per connection by its local and remote address instead. That covers `turns:<ip>`, where a client sends no SNI (RFC 6066 §3), which was the point of passing connection info to the JS SNICallback.
     - **ALPN lives on the context** (`setAlpnProtocols(.., true)`): `SecureSocket.secureServer`'s `supportedProtocols` is ignored server-side. Contexts built from `cert`/`key` get it; a caller's own context brings its own. A client offering no common protocol still connects.
     - **Handshakes run on a `RawSocket`.** `SecureSocket.secureServer` detaches the socket it's given, after which nothing can close it, so a silent client would outlive `handshakeTimeout`. `raw_socket.dart` wraps the resulting `RawSecureSocket` as a `Socket` for the stream code and for `HttpServer`.
     - **A dart:io quirk:** a failed key load leaves a BoringSSL error that makes the next, valid, load fail once. Contexts are built a second time on a `TlsException`.
     - **No `unshift` in Dart.** `handleTcpConnection(socket)` takes an untouched socket; a caller that has already read bytes passes the rest to `handleStream` with `withHead`.
     - **ws / wss use dart:io's `HttpServer` and `WebSocket`** in place of quico. The `wsServer` option is replaced by `handleWebSocket(ws, source)`.
     - **`stop()` also closes stream connections.** Node's `server.close()` left them open, with their clients already closed.
     - **The Session copies the client's FINGERPRINT use** into its responses, as upstream and coturn do. The client leaves FINGERPRINT out over TLS and wss.
5. **RFC 6062 TCP relay** ✅ (the TCP relay parts of `socket.js` and `server.js`).
   - **Server:**
     - a TCP allocation is a listener on a port from the range;
     - Connect opens a connection to the peer (446 for a second Connect to one peer, 447 on failure, 403 past `maxTcpConnectionsPerAllocation` or to the server's own addresses);
     - a peer connecting in must have a permission, and gets a ConnectionAttempt;
     - each connection waits, unread, for its ConnectionBind (30 s), which must carry the control connection's credentials (441);
     - after that the client connection is a raw pipe to the peer, with backpressure both ways. Bytes sent in the same write as the ConnectionBind go to the peer;
     - either side closing closes the other, gently and with a deadline; the allocation going closes them all (§5.5);
     - data connections aren't reaped as idle.
   - **Client:**
     - `TurnSocket.connectPeer(peer)` and `acceptConnection(id)` return a `TcpRelayConnection`: raw `input` and `output` over a new TCP or TLS connection that went out authenticated with the control connection's realm and nonce;
     - 446 when a Connect is in flight, and the 10 s bar after a 447, are enforced locally.
   - **Tests:** 28 tests end to end on loopback (TCP and TLS). Mutation-checked: 26 mutants, 12 survivors. Six got tests. Five are equivalent: the port pre-check (the bind fails anyway), the bound check in the bind timer (cancelled on bind), the `dataConnection`-listener check (the server always has one), the idle check for data connections (their timer is cancelled), and clearing the framer buffer (stopped afterwards). One isn't deterministically testable on loopback: closing gently versus destroying when the client's FIN arrives. The server reads that FIN only once its queue to the peer has drained, so whether a destroy would lose the last bytes depends on kernel buffers. A slow-peer test guards the behaviour.
   - **Port notes:**
     - Connections to peers leave from the relayed port only where the OS allows binding a port the relay is listening on. dart:io has no SO_REUSEPORT, so on Windows (and usually Linux) they leave from an ephemeral port of the relay address, as upstream does on platforms without it.
     - A pending peer connection isn't read, so its closing isn't noticed until the bind timeout.
     - The RFC timers are top-level variables (`tcpRelayBindTimeout`, `tcpRelayConnectTimeout`, `tcpConnectRetryWait`) so tests can shorten them.
     - A data connection is handed over as `input` + `output` (the `Socket`), not a Node duplex.
6. **DTLS transport** ✅ (RFC 7350), on dart-webrtc's DTLS through a path dependency (`package:pure_dart_webrtc/dtls.dart`).
   - **dart-webrtc W16** (commits `91f8d7d` and `4d95760`, additive), which closed the gaps TURN-over-DTLS needs:
     - `DtlsSession.sendApplicationData`;
     - `DtlsClient.onApplicationData` (after the handshake, in order, forged records dropped);
     - `DtlsClient.serverCertificate`;
     - `EcdsaCert.fromPem`;
     - an IPv6 client;
     - `DtlsServer` retrying sends that Windows refuses;
     - a public `dtls.dart`.
   - **Server:**
     - a `dtls` listener (split per interface address like UDP), and DTLS on the external shared socket (`ServerOptions.dtls`; RFC 7983 first byte 20 to 63);
     - one `DtlsSession` per 5-tuple, fed in order;
     - only an epoch-0 handshake record starts one, after `accept` and `realmCallback`; datagrams are dropped while that decision is pending;
     - a handshake counts against `maxConnections` and has `handshakeTimeout`;
     - after it, the UDP idle rules apply;
     - `hasClient` covers DTLS associations.
   - **Client:** `TurnSocket` over `dtls` (STUN still retransmits; no FINGERPRINT). `connectUri` and `getPublicIP` accept dtls URIs.
   - **All UDP sends** (listeners, relays, client, DTLS) go through `DatagramSender`. Windows refuses most back-to-back sends (`send` returns 0), and bursts used to lose datagrams silently; refused sends are now retried in order, with at most 4096 waiting before drops.
   - **Tests:** 18 DTLS tests end to end, 4 sender tests, and 11 W16 tests in dart-webrtc. Mutation-checked: 24 mutants here, 11 survivors. Seven got tests, and one redundant `toLowerCase` was removed. Three are equivalent: the handshake timer's guard (that timer is cancelled on connect); feeding or sending on a closed association (nothing happens after close anyway); and first bytes 24 to 63, which no DTLS record uses and both paths drop. W16 had 12 mutants, 2 of them equivalent.
   - **Deviations:**
     - **Certificates:** only P-256 ECDSA with AES-128-GCM, DTLS 1.2, no ALPN (dart-webrtc's stack). An RSA certificate makes the listener an error.
     - **The client verifies no certificate chain.** It needs `serverFingerprint` (SHA-256 of the server certificate) unless `rejectUnauthorized: false`. That is secure by default, where upstream checks against a CA.
     - **No DTLS 1.3, and no `useCookies` switch:** dart-webrtc always sends a HelloVerifyRequest.
     - **The DTLS client logs its handshake to stdout** (dart-webrtc behaviour); it should get a quiet switch there.
7. **Client** ✅ (`index.js`, ported in parallel by a helper agent). `lib/src/client.dart`.
   - `resolveUri`: IP literals as they are; otherwise the best SRV record (lowest priority, then highest weight; `_turns._udp` for DTLS, RFC 7350), then an address lookup. A failed lookup keeps what is known.
   - `connectUri`: a connected `TurnSocket` for a URI or `host[:port]`. tls connects by name so the certificate is checked against it; ws and wss connect as written.
   - `getPublicIP`: a Binding with a timeout; transaction timeouts, error responses and socket errors all fail the future.
   - `detectNAT`: RFC 5780 Tests I, II and III, with the same verdict strings as the JS.
   - **Tests:** 49 tests: URI and SRV units, end to end against `TurnServer`, fake RFC 5780 responders on 127.0.0.1 and 127.0.0.2, silent servers. Mutation-checked: 24 mutants, 2 survivors, both equivalent (a Binding sent after the result is settled goes nowhere; an `'error'` during a `connect()` that still succeeds can't happen in practice).
   - **Port notes:**
     - The API returns Futures instead of taking callbacks.
     - dart:io has no SRV query, so the SRV resolver is injectable (`SrvLookup`). With none, the URI's own host and port are used, as the JS does when SRV fails.
     - A URI with an explicit port skips SRV (RFC 5928 §3); the JS asks anyway.
     - `detectNAT` also has a per-test timeout, so a run doesn't wait the full 39.5 s per test. An error response gives `unknown`; the JS had no handler and waited for the overall timeout.
8. **ICE agent** ✅ (`ice_agent.js`, `ice_candidate.js`, `ice_mdns.js`, `ice_portmap.js`; ported in parallel by four helper agents, then reviewed, integrated and mutation-checked again).
   - **Agent** (`lib/src/ice/agent.dart` + `agent_io.dart`):
     - full ICE and ICE-Lite; vanilla and trickle gathering (host, srflx, relay through `TurnSocket`, port-mapped srflx, mDNS-concealed host, passive TCP host for lite servers);
     - checks and nomination as libwebrtc runs them: ping intervals, writable/unreliable/timeout states, receiving, switching, pruning, RTT smoothing;
     - lite liveness, restart, TURN permissions with refresh, peer-reflexive candidates, role conflicts, a shared external socket (`handlePacket`/`hasValidatedPair`);
     - I/O, interfaces, DNS and TURN are injectable.
     - **Tests:** 128 units on a fake network under `fake_async`, and 6 loopback end-to-end tests (full↔full with a restart, full↔lite on a shared socket, relay only through a real `TurnServer`, srflx, and mDNS concealment between two agents).
     - **Mutation-checked:** the porting agent's 75 mutants (74 caught, 1 same-millisecond race). An independent 16 on the timing constants: 15 caught. The survivor is upstream behaviour: the 480 ms strong interval is always clamped to the 250 ms wake-up (`min(interval, 250)`), so it never shows.
     - **Upstream bugs fixed:**
       - media on a relayed peer-reflexive pair went to the TURN client with arguments swapped;
       - the 4-minute TURN permission refresh was a no-op;
       - a socket whose bind finished after `close()` leaked;
       - a bind failure emitted `error` (a crash in Node with no listener).
     - **Deviations:**
       - `error` is emitted only with a listener;
       - `setContext` takes a map;
       - the packet kind is an enum;
       - remote candidates are copied, not mutated;
       - `portRange` and `components` are accepted but unused, as upstream.
   - **mDNS** (`mdns.dart` + `mdns_backend.dart`): the refcounted shared adapter, plus a native RFC 6762 responder and resolver over UDP 224.0.0.251:5353 (`mdns-local` has no Dart equivalent).
     - 63 tests, including real multicast; 45 mutants, 2 equivalent.
     - **Upstream bugs fixed:**
       - a late result from a released instance could reach a new resolve;
       - any handle could unregister any address, even after release; a handle now gives back only its own registrations.
     - **Simplifications:** no probing or conflict renaming. Names are UUIDs, so RFC 6762 §3.1.1 allows skipping the probe.
   - **Port mapping** (`portmap.dart` + `portmap_backend.dart`): the refcounted adapter, plus a native NAT-PMP (RFC 6886) and PCP (RFC 6887) client: PCP first with NAT-PMP fallback, renewal at half-life, delete on unmap.
     - 73 tests against a fake gateway; 45 mutants, all caught.
     - **No UPnP IGD:** mapping works only on routers with NAT-PMP or PCP.
     - **Upstream bugs fixed:**
       - the time budget didn't cover negotiation;
       - a mapping that landed after release leaked;
       - `unmapPort` could remove another agent's mapping;
       - fail-fast after a dead gateway was unreliable.
   - **Candidates** (`ice_candidate.js`, ported in parallel by a helper agent): `lib/src/ice/candidate.dart`. `IceCandidate`, the RFC 8445 priorities (pair priority exact to 2^63-2), foundations, RFC 8839 parse and format, validation, mDNS names.
     - **Tests:** 116 tests. Expected values were produced by running the JS module itself, and a one-off comparison against the JS on about 30,000 random lines matched on every result. Mutation-checked: 57 mutants, 3 survivors. One got a test, one is a weaker `hashCode`, and one was a check that can never fire, so it was removed.
     - **Deviations:**
       - Numbers too big for 64 bits make a line invalid.
       - Extensions keep their order on the line.
       - Upstream bugs: `computeCandidatePriority('constructor')` and similar names give NaN in the JS; an extension named `__proto__` is dropped by the JS. Both work here.

## Deviations

- SHA-384/512 MACs are carried in MESSAGE-INTEGRITY-SHA256, as in the JS, so `validateIntegrityByLength` rejects them (RFC 8489 caps that attribute at 32 bytes). The session layer only negotiates SHA-1 and SHA-256.
