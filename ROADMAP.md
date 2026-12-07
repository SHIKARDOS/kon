# KOVCHEG × SHALASH — Security Roadmap, Edition 5.0

**Status source:** `C:\ShikardosAudioWork\KOVCHEG_ROADMAP.md`, updated 2026-12-05. This repository copy summarizes the current project status. Completion is asserted only for a stage whose stated live acceptance tests passed. A roadmap is not an independent cryptographic audit or a promise that every app build or server deployment has identical behavior.

## Current status at a glance

| Stage | Focus | Status |
|---|---|---|
| 1 | Calls and cold start | **Complete — live acceptance passed 2026-12-05** |
| 2 | Hybrid photo/media delivery: encrypted P2P + relay Blob | **In progress — implemented in 1.2.9+27, live acceptance pending** |
| 3 | Local and server hardening | Planned |
| 4 | Post-quantum Double Ratchet | **Partially implemented** (ML-KEM-768 hybrid; full DH-step + Sealed Sender remain) |
| 5 | Native isolation and further research | Planned |

The acceptance bench named by the project is HONOR X80 Pro Max + HUAWEI MatePad T. Stage 1 was closed after successful live testing between HONOR and HUAWEI.

## Stage 1 — Calls and cold start: COMPLETE

The project roadmap marks the following as accepted:

- Full-screen incoming-call screen layout, including centering and the third incoming-call button.
- Native ringtone/notification dismissal when a call is cancelled: the `call_cancel` push stops `STREAM_ALARM` without waking Flutter.
- Ringtone auto-stop after 45 seconds.
- Live call scenarios between HONOR and HUAWEI completed without failures.

**Closure date:** 2026-12-05. This is a project-reported live acceptance result, not an independent audit of all Android versions, networks, or devices.

## Stage 2 — Hybrid photo/media delivery (P2P + Blob): IN PROGRESS

Goals:

- Direct encrypted P2P using WebRTC DataChannel, with live transfer progress.
- Relay Blob fallback for transit when direct P2P is unavailable, with a **one-hour configured transit TTL** and offset/resume after interruption.
- Honest delivery acknowledgement: transition `pending → sent` only after relay delivery confirmation.

### Relay implementation notes

The relay source in [`server/kon_relay.py`](server/kon_relay.py) currently defines `BLOB_TTL_SECONDS = 3600` (one hour) and a separate `TTL_SECONDS = 7 * 24 * 3600` (offline message queue, up to seven days). Blob expiry is checked by `_blob_expire_if_needed` and `_blob_size`; those helpers enforce the one-hour age limit for Blob reads/status and uploads. The periodic cleanup loop also compares file age with `BLOB_TTL_SECONDS`. During active upload, the original creation time is preserved across chunks so that chunk writes do not restart the one-hour clock.

The one-hour TTL is configured and enforced by current source code, but this is not evidence that the exact deployed relay has been updated or that deletion is forensically irreversible. Verify the deployed revision and end-to-end expiry behavior. TTL or file removal is not proof of physical erasure from backups/storage media.

## Stage 3 — Local and server hardening: PLANNED

- Move keys and conversation data out of ordinary SharedPreferences into protected storage.
- Harden relay authorization (`auth_need → proof → auth_ok`) and bind ACK handling strictly to the intended recipient/message.
- Crypto-shredding: master key in Android Keystore/StrongBox and emergency wipe behavior.

## Stage 4 — Post-quantum Double Ratchet: PARTIALLY IMPLEMENTED

- Symmetric ratchet with a per-session ephemeral key — **implemented** (packet version 3, `client/lib/domain/kon_ratchet.dart`).
- Hybrid X25519 + ML-KEM-768 key establishment — **implemented** (packet version 4), enabled only by mutual agreement.
- Full Double Ratchet (a DH step on every reply) and Sealed Sender — **not implemented**.

The ML-KEM-768 hybrid is available in the 1.2.9+27 client, but it is opt-in: a session becomes hybrid
only when both peers announce support. Post-quantum protection is therefore not guaranteed for every
conversation.

## Stage 5 — Native isolation and further research: PLANNED

- Native C++ handling with `mlock()` and `explicit_bzero()` for key and ratchet state.
- Transactional One-Time Pad research (reciprocal read and Commit-Before-Wipe).
- Experimental “Whisper in FLAC” steganographic channel using low bits of 24-bit audio.

Research proposals are not described as shipped or validated product capabilities.

## Public status vocabulary

- **Working now:** only behavior implemented and verified for the relevant build/deployment.
- **Live-validated:** the stage acceptance test recorded by the project passed on the stated device bench.
- **In progress:** implementation/testing is ongoing; no completion claim.
- **Planned:** future goal, without a delivery-date promise.

## Security and verification boundaries

- Relay and network operators may observe connection IP addresses, KON-ID routing information, timing, and packet sizes.
- Message confidentiality depends on correct client implementation, endpoint security, key handling, and the exact released build.
- The one-hour Blob TTL is a configured target in source; effective cleanup currently needs reconciliation and deployment-level verification as noted above.
- SQLite offline packet retention (up to 7 days) is distinct from Blob-file retention.
- TTL does not establish secure deletion from backups, filesystem journals, or storage media.
- No independent cryptographic audit, certification, or universal anonymity claim is made.

## References

- Relay source: [`server/kon_relay.py`](server/kon_relay.py)
- Relay notes: [`server/README.md`](server/README.md)
- Public security overview: [`PUBLIC_SECURITY.md`](PUBLIC_SECURITY.md)
- Security policy: [`SECURITY.md`](SECURITY.md)

**Edition 5.0 · status snapshot: 2026-12-05, code-sync 2026-12-07.** Update this roadmap with implementation and test evidence when a stage changes state.