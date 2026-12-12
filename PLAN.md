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
| `src/random.js`, `udp_buffers.js` | folded into `wire.dart` / server options | 1–3 |
| `src/session.js` (2418) | `lib/src/session.dart` + `lib/src/events.dart` | 2 ✅ |
| `src/server.js` (2501) | `lib/src/server.dart` | 3–5 |
| `src/socket.js` (1709) | `lib/src/transport/…` (udp, tcp, tls, ws, dtls) + relay sockets | 3–6 |
| `index.js` (256), `index.d.ts` | `lib/turn_server.dart` (`createServer`, `connect`, `getPublicIP`, …) | 3, 7 |
| `src/ice_candidate.js` (507) | `lib/src/ice/candidate.dart` | 8 |
| `src/ice_agent.js` (4076) | `lib/src/ice/agent.dart` | 8 |
| `src/ice_mdns.js` (294) | `lib/src/ice/mdns.dart` | 8 |
| `src/ice_portmap.js` (335) | `lib/src/ice/portmap.dart` (UPnP / NAT-PMP / PCP) | 8 |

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
     - DONT-FRAGMENT is always 420, because nothing sets `supportsDontFragment` (kept as an option).3. **Server over UDP** (`server.js` + UDP `socket.js`): relay sockets and port ranges, security defaults (`allowPrivatePeers`, `ipQuota`, `unallocatedTimeout`, …), rate limiting, `relay.local`, Binding amplification guard. Port dart-webrtc's `turn_server_test.dart` scenarios as a cross-check.
4. **TCP, TLS and WebSocket listeners**: stream framing, ChannelData padding (RFC 8656 §12.5), `handshakeTimeout`, `maxConnections`, hook backpressure.
5. **RFC 6062 TCP relay**: Connect, ConnectionBind, ConnectionAttempt, `allowTcpRelay`, `maxTcpConnectionsPerAllocation`.
6. **DTLS transport** (RFC 7350), including STUN/DTLS on one shared UDP socket (RFC 7983). Decide then whether to reuse dart-webrtc's DTLS through a path dependency (no source changes) or a dedicated DTLS package.
7. **Client**:
   - `connect(uri)`, `allocate`, permissions, channels, auto-refresh
   - `getPublicIP`, NAT detection (RFC 5780), DNS SRV.
8. **ICE agent**: candidates, full and lite modes, trickle, nomination, consent (RFC 7675), restart, role conflicts, mDNS, UPnP/NAT-PMP/PCP port mapping, TCP passive candidates (RFC 6544).

## Deviations

- SHA-384/512 MACs are carried in MESSAGE-INTEGRITY-SHA256, as in the JS, so `validateIntegrityByLength` rejects them (RFC 8489 caps that attribute at 32 bytes). The session layer only negotiates SHA-1 and SHA-256.
