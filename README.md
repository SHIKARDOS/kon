<p align="center">
  <img src="images/kon-logo-2026.png" alt="SHALASH — Key-Only Network" width="620">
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

No phone number. No e-mail. No account server that reads your messages. No subscription, no ads, no tracking.

`SHALASH` — **Secure Hidden Asymmetric Link & Audio Shelter Hub**, the messenger inside SHIKARDOS.
`KON` — **Key-Only Network**.

This repository contains the **actual protocol implementation**: the relay that carries the packets, and the
client-side encryption the Android app runs. The purpose is verifiability — anyone can read what is encrypted on
the device, what reaches the server, and what the server is able to see.

> Status: ships inside **SHIKARDOS 1.2.7** (Android). Published 30 November 2026.

---

## What is here

| Path | What it is |
|---|---|
| [`server/`](server/) | Relay: FastAPI + WebSocket + SQLite offline buffer (TTL 7 days) |
| [`server/kon_relay.py`](server/kon_relay.py) | The relay itself — ~13 KB, one file |
| [`server/deploy.sh`](server/deploy.sh) | Deployment on a fresh Ubuntu 24.04 with Caddy (TLS) |
| [`client/`](client/) | Dart package `kon_protocol` — the crypto the phone runs |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | Wire protocol: sockets, payload, envelope |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model and answers to "who can read what" |
| [`docs/PUBLIC_SECURITY.md`](docs/PUBLIC_SECURITY.md) | What is stored, where, and for how long |
| [`LICENSE`](LICENSE) | MIT |

## What the relay sees — and what it cannot

| The relay sees | The relay cannot |
|---|---|
| KON-ID of sender and recipient | read the message body |
| packet size and connection time | learn a phone number or e-mail |
| IP addresses (as any server does) | reconstruct private keys |
| — | know a name or avatar (they travel encrypted) |

**X25519** key agreement → **HKDF-SHA256** → **AES-256-GCM**, a fresh nonce for every message.
KON-ID is the first 32 hex characters of `SHA-256(public key)` — it routes packets and reveals nothing else.

Offline packets wait in an SQLite buffer until they are acknowledged or 7 days pass. We do not call that
"physically unrecoverable deletion" without a separate audit of SQLite and backups — honest wording matters
more than a convenient claim.

## Quick start — run your own relay

```bash
# on a fresh Ubuntu 24.04, as root
scp -r server/ root@your-host:/root/kon
bash /root/kon/deploy.sh
curl -fsS https://your-host/health
```

Change the domain in `Caddyfile` and `kon-relay.service` first. TLS is issued by Caddy automatically.
`KON_TURN_SECRET` and `KON_RUSTORE_TOKEN` are read from the environment — no secrets are stored here.

## Verify the client encryption

```bash
cd client
dart pub get
dart test
```

15 tests: key generation and KON-ID derivation, invite links, encrypt/decrypt round-trip, a foreign key cannot
open a packet, corrupted ciphertext fails, every message gets a new nonce, and the end-to-end path through a contact.

## Limits that are part of the design

- A file may be up to **1 TB** — streamed in 256 KB chunks directly between the two devices, never stored on the relay.
- Anything above **10 MB** asks the recipient first: *Accept / Decline*. Nobody pushes gigabytes into your phone without asking.
- The connection is checked every 20 seconds (ping/pong); a silent socket is reconnected instead of pretending to be alive.

## Roadmap

These are plans, not promises. An item sits here only before it exists in the code, and leaves the list the
day the code lands.

- **Double Ratchet** — a new key for every message, so a leaked key cannot open earlier messages.
- **Post-quantum key exchange** — hybrid X25519 + ML-KEM (Kyber), so a future quantum computer cannot
  decrypt what is recorded today.
- **SHALASH on Windows** — the same messenger inside the Windows build of the player (in progress).
- **Group chats** — today the network is strictly one-to-one.
## What is deliberately not in this repository

- the Android UI and platform services (they live in the player);
- push credentials, the TURN secret, server keys (environment only);
- anything about a specific person's keys.

## About

Made in Arkhipo-Osipovka, a small village on the Black Sea coast. The messenger grew inside a music player:
people wanted to talk about what they listen to without handing a phone number to another service.

## Links

| 🌐 Website | 🎵 Player | 💬 4PDA | 📦 RuStore |
|---|---|---|---|
| [shikardos.net](https://shikardos.net/) | [SHIKARDOS AUDIO](https://github.com/SHIKARDOS/shikardos-audio) | [forum](https://4pda.to/forum/index.php?showtopic=1124801) | [download](https://www.rustore.ru/catalog/app/com.shikardos.shikardos_audio) |

---

© 2026 SHIKARDOS (Yuri Shikardos) · Arkhipo-Osipovka · MIT License
