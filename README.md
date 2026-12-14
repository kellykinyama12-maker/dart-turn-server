# dart-turn-server

Pure-Dart port of [turn-server](https://github.com/colocohen/turn-server)
(STUN/TURN server, client and ICE agent; Apache-2.0). Upstream source:
`../turn-server`.

Status: **All eight phases done: STUN/TURN server and client over UDP, TCP, TLS, WebSocket and DTLS, RFC 6062 TCP relaying, and the ICE agent with mDNS and NAT-PMP/PCP port mapping.** See [PLAN.md](PLAN.md).

```powershell
dart pub get
dart analyze
dart test
```
