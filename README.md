<p align="center">
  <img src="images/kon-logo-2026.png" alt="SHALASH — a network of keys only" width="620">
</p>

<h1 align="center">SHALASH (KON Protocol)</h1>

<p align="center"><b>An end-to-end encrypted messenger with no phone number.<br>
A person is known by a key, not by a SIM card.</b></p>

<p align="center">
  <a href="https://github.com/SHIKARDOS/shikardos-audio/releases/latest"><b>⬇ Download SHIKARDOS (SHALASH inside)</b></a> ·
  <a href="https://shikardos.net">shikardos.net</a>
</p>

<p align="center"><b>🌐 Language:</b> <a href="README.md">English</a> · <a href="README.ru.md">Русский</a></p>

<p align="center">[![tests](https://github.com/SHIKARDOS/kon/actions/workflows/dart.yml/badge.svg)](https://github.com/SHIKARDOS/kon/actions/workflows/dart.yml)</p>

No phone number. No email. No server that reads your messages. No subscription, ads or tracking.

`SHALASH` — **Secure Hidden Asymmetric Link & Audio Shelter Hub**, the messenger inside SHIKARDOS.
`KON` — **Key-Only Network**.

This repository contains **the real implementation of the protocol**: the relay that carries packets and the
client-side encryption that runs in the Android app. The point of publishing it is verifiability: anyone can
read exactly what is encrypted on the device, what leaves for the server, and what the server is able to see.

> State: shipped in **SHIKARDOS 1.2.9+27** (Android). Published **7 December 2026**.

---

## What is here

| Path | What it is |
|---|---|
| [`server/kon_relay.py`](server/kon_relay.py) | The relay itself — **about 51 KB**, a single file: FastAPI + WebSocket + SQLite |
| [`server/kon-relay.service`](server/kon-relay.service) · [`server/Caddyfile`](server/Caddyfile) · [`server/deploy.sh`](server/deploy.sh) | Deployment on a fresh Ubuntu 24.04 (systemd + Caddy with TLS) |
| [`server/ws_test.py`](server/ws_test.py) | Smoke test of a running relay from the outside |
| `client/lib/domain/` | Protocol core: `kon_identity`, `kon_contact`, `kon_crypto`, `kon_envelope`, `kon_message`, **`kon_ratchet`** |
| `client/lib/data/` | Transport: `kon_protocol` (frames), **`kon_blob`** (hybrid delivery over `/blob`), **`kon_p2p`** (WebRTC DataChannel), **`kon_socket_client`** (socket, auth, acks), **`kon_link`** (invite links), **`kon_call_manager`** (calls, "hide my address" mode) |
| [`native/KonNativeCrypto.kt`](native/KonNativeCrypto.kt) | Android native crypto: streaming **KF2/KF1** containers (local files) and chunked AES-256-GCM for blobs |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | The wire protocol: authorization, sockets, packet, envelope, files, KF2, calls |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model and the answers to "who can read what" |
| [`docs/PUBLIC_SECURITY.md`](docs/PUBLIC_SECURITY.md) | What is stored, where and for how long |
| [`ROADMAP.md`](ROADMAP.md) | KOVCHEG stages: done, in progress, planned |
| [`LICENSE`](LICENSE) | MIT |

## What the relay sees — and what it cannot

| The relay sees | The relay cannot |
|---|---|
| sender and recipient KON-ID | read the body of a message |
| packet size and connection time | learn a phone number or an email |
| IP addresses (like any server) | recover private keys |
| that a connection passed authorization | impersonate a client: without the private key the `proof` never matches |
| for blobs — the size and how many bytes arrived | read blob contents: names and keys travel inside the encrypted envelope |

**X25519** → **HKDF-SHA256** → **AES-256-GCM**, a fresh nonce for every message.
KON-ID is the first 32 hex characters of `SHA-256(public key)`: it exists for routing and reveals nothing else.

Since 1.2.9 there is **forward secrecy** (a symmetric ratchet plus a one-time ephemeral key per session): a new
key for every message, a leaked key does not open past conversation. This is **not the full Double Ratchet** —
the per-reply DH ratchet step is absent from the code (stated honestly). Hybrid sessions (packet version 4) add
an **ML-KEM-768** exchange on top of X25519 — what is recorded today should not be readable by a future quantum
computer. The hybrid is enabled only when both sides agree; older builds keep working with the classical ratchet.

Offline packets wait in the SQLite buffer until delivered or until 7 days pass. We do not call that
"physically irreversible deletion" without a separate audit of SQLite and backups — an honest wording matters
more than a comfortable promise.

## Quick start — run your own relay

```bash
# on a fresh Ubuntu 24.04, as root
scp -r server/ root@your-server:/root/kon
bash /root/kon/deploy.sh
curl -fsS https://your-server/health
curl -fsS https://your-server/turn   # 403 without a token — that is expected
```

Change the domain in `Caddyfile` and `kon-relay.service` first. Caddy issues the certificate itself.

Dependencies: `fastapi`, `uvicorn[standard]`, `websockets`, `google-auth`, `requests`.

Environment variables (there are no secrets in this repository):

| Variable | Purpose |
|---|---|
| `KON_TURN_SECRET` | signs short-lived TURN credentials (coturn REST scheme) |
| `KON_TURN_HOST` | TURN host, defaults to `kon.shikardos.net` |
| `KON_TURN_TTL` | TURN credential lifetime, defaults to 3600 s |
| `KON_RUSTORE_TOKEN`, `KON_RUSTORE_PROJECT` | RuStore release checks (optional) |
| `KON_FCM_KEY` | path to the FCM service account key for push (optional) |

## Hybrid file delivery: P2P **or** `/blob`

One route is not enough: on a mobile network the direct channel comes and goes.

1. **Direct (P2P).** A WebRTC DataChannel between the two devices, chunks of **64 KB**, SHA-256 computed as a
   stream on both sides, a final control frame with the hash — a corrupted file is rejected. The relay only
   carries tiny `p2p` signals (SDP/ICE). File size up to **2 GB**.
2. **Through the relay (`/blob`).** A second binary socket `wss://…/blob/{kon_id}`: chunks of **512 KB**, and
   the relay answers `blob_ack` every **1 MB** accepted, so the client never writes faster than the server
   can persist. **Resume after a break**: `blob_put` carries an `offset`, the relay reports the accepted size
   with `blob_stat`, and the upload continues instead of restarting. Up to **2 GB**, the blob lives on the
   relay for **1 hour** and is deleted after delivery. Access is granted by a single-use `capability`
   (40–64 characters); only its SHA-256 is stored in the database.
3. **Route and confirmation.** Files of **5 MB** and larger (non-voice) try direct P2P first, falling back to
   `/blob` after **15 seconds** if the peer does not answer. The "Accept / Decline" prompt appears only for a
   P2P offer; files over `/blob` are accepted automatically.

## Verify the client encryption

```bash
cd client
dart pub get
dart test     # 20 checks
dart analyze  # no issues
```

20 checks in the package: key birth and KON-ID, invite link, encrypt/decrypt, a foreign key does not open a
packet, corrupted ciphertext does not decrypt, a new nonce per message, the end-to-end path through a contact,
the **ratchet** (skipped packets, replay, a bad MAC does not burn the chain) and the `blob` envelope
contract.

Inside the app there are **61 checks** across 17 files: they use Flutter test bindings and live in the player
build.

## Limits that are part of the design

- A file is up to **2 GB** (direct P2P or through `/blob`); the relay never keeps a file longer than an hour.
- The "Accept / Decline" prompt appears only for direct P2P transfers (files of **5 MB** and larger); files over `/blob` are accepted without asking.
- The connection is checked every 20 seconds (ping/pong); a silent socket reconnects instead of pretending to be alive.
- Before exchanging packets a client passes **key-based authorization** (`auth_need` → `auth` → `auth_ok`):
  without the private key you cannot connect "as someone else's KON-ID".
- `/turn` is closed: TURN credentials are issued only against a short-lived token (5 minutes) obtained after authorization.

## Roadmap

These are plans, not promises. An item stays here only while it is missing from the code, and leaves the list
the day the code appears.

- **Group chats** — the network is strictly one-to-one today (in progress).
- **SHALASH on Windows** — the same messenger inside the Windows build of the player (in progress).
- **Hybrid sessions by default** — today ML-KEM-768 is enabled only by mutual agreement.
- **Independent external crypto audit** of the protocol and the relay.

The ratchet and the post-quantum exchange (ML-KEM-768) **already work** — they live in
`client/lib/domain/kon_ratchet.dart` and in packet version 4, so they were removed from the roadmap.

## What is deliberately not in this repository

- the Android UI and services (they live in the player);
- `google-services.json`, `key.properties`, keystores, push keys, the TURN secret, server keys (environment only);
- anything about a specific person's keys.

## About

Made in Arkhipo-Osipovka, a small village on the Black Sea coast. The messenger grew inside the player:
people wanted to talk about what they listen to without handing their phone number to yet another service.

## Links

| 🌐 Site | 🎵 Player | 💬 4PDA | 📦 RuStore |
|---|---|---|---|
| [shikardos.net](https://shikardos.net/) | [SHIKARDOS AUDIO](https://github.com/SHIKARDOS/shikardos-audio) | [forum](https://4pda.to/forum/index.php?showtopic=1124801) | [download](https://www.rustore.ru/catalog/app/com.shikardos.shikardos_audio) |

---

© 2026 SHIKARDOS (Yuri Shikardos) · Arkhipo-Osipovka · MIT License
