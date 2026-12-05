# SHALASH — KON protocol and relay

> **Current delivery focus:** Stage 1 (calls and cold start) is complete and passed live tests on HONOR X80 Pro Max and HUAWEI MatePad T on 5 December 2026. Stage 2 (hybrid P2P + Blob photo/media delivery, one-hour relay transit, and resume) is now in progress. See the detailed [KOVCHEG × SHALASH security roadmap, Edition 5.0](ROADMAP.md).

SHALASH is the messenger integrated into SHIKARDOS AUDIO. KON (Key-Only Network) routes encrypted packets using key-based identities; a phone number or SIM registration is not required. This repository contains the KON protocol/client package and relay implementation. This is open source, not an independent security audit or certification.

## Current security model

- Client-side cryptographic path: X25519 key agreement → HKDF-SHA256 → AES-256-GCM, with a fresh nonce for each message.
- KON-ID is derived from the public key and is used for routing.
- The relay does not receive the message plaintext or private keys, but it can observe network addresses, route identifiers, timing, and packet sizes.
- Offline message packets may be buffered in SQLite until ACK or up to 7 days. The Blob media source constant is one hour, but the current cleanup function appears to compare Blob age with the 7-day message TTL instead. Effective one-hour Blob expiry is therefore not confirmed until corrected and tested against the deployed relay. These TTLs are for different data types.
- A TTL is not proof of physical erasure from backups or other storage layers.

See [`server/README.md`](server/README.md), [`SECURITY.md`](SECURITY.md), and [`PUBLIC_SECURITY.md`](PUBLIC_SECURITY.md) for implementation-specific details and caveats.

## KOVCHEG progress

1. **Stage 1 — Calls and cold start: COMPLETE.** Live calls and incoming-call behavior, native call cancellation, and ringtone timeout passed the stated HONOR ↔ HUAWEI acceptance tests on 2026-12-05.
2. **Stage 2 — Hybrid photo/media delivery: IN PROGRESS.** Encrypted P2P via WebRTC DataChannel with progress; Blob relay fallback goal with offset/resume. The source declares one-hour Blob TTL, but its cleanup currently uses the seven-day packet TTL; effective one-hour expiry is not verified. `pending → sent` only after delivery confirmation.
3. **Stage 3 — Local and server hardening:** planned.
4. **Stage 4 — Post-quantum Double Ratchet:** planned, including evaluation of X25519 + ML-KEM-768 and Sealed Sender.
5. **Stage 5 — Native isolation and further research:** planned.

Only Stage 1 is marked complete by the current project roadmap. Later stages are goals, not shipped-feature claims or promised dates. The relay's blob implementation and its cleanup behavior must be reviewed against the exact deployed revision; the source contains media-specific TTL logic, while database offline-message TTL is separate.

## Repository contents

- [`server/`](server/) — FastAPI/WebSocket relay, deployment files, and relay notes.
- [`client/`](client/) — Dart KON protocol package, if present in this checkout.
- [`ROADMAP.md`](ROADMAP.md) — KOVCHEG × SHALASH Edition 5.0, stages and public status.
- [`SECURITY.md`](SECURITY.md), [`PUBLIC_SECURITY.md`](PUBLIC_SECURITY.md) — security policy and public threat-model notes.

## Running the relay

Deployment instructions are in [`server/README.md`](server/README.md) and [`server/deploy.sh`](server/deploy.sh). Never commit production secrets. Relay credentials must be provided through the documented protected environment/configuration, not source code.

## Links

- [SHIKARDOS website](https://shikardos.net/)
- [SHIKARDOS AUDIO releases](https://github.com/SHIKARDOS/shikardos-audio/releases)
- [KON documentation](https://github.com/SHIKARDOS/kon)
- [4PDA discussion](https://4pda.to/forum/index.php?showtopic=1124801)

© 2026 SHIKARDOS · MIT License