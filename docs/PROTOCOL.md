# Bi KON — wire protocol

**🌐 Language:** [English](PROTOCOL.md) · [Русский](PROTOCOL.ru.md)

This document describes what actually travels between a Bi KON client and a relay: the WebSocket messages,
the encrypted payload, and the inner envelope. It matches the code in [`client/`](../client) and
[`server/kon_relay.py`](../server/kon_relay.py) — if the code and this page disagree, the code is right and
the page is a bug.

Version: **1** (SHIKARDOS 1.2.7, 30 November 2026).

---

## 1. Identity

| Thing | How it is made |
|---|---|
| Private key | 32 random bytes, kept on the device (secure storage) |
| Public key | X25519 public key, 32 bytes |
| KON-ID | first 32 hex characters of `SHA-256(public key)` |
| Invite link | `bikon://connect?key=<base64url(public key)>&name=<url-encoded name>` |

The relay routes by KON-ID. It never learns a phone number, an e-mail, or a private key.

## 2. Transport

`wss://<relay-host>/ws/{kon_id}` — a WebSocket carrying UTF-8 JSON text frames.
One socket per identity. The client sends `ping` every 20 seconds; if no `pong` arrives within 55 seconds it
drops the socket and reconnects instead of pretending the connection is alive.

## 3. Client → relay

```json
{"type":"send","msg_id":"<128 random bits, hex>","to":"<KON-ID>","payload":"<base64url ciphertext>","ephemeral":false,"pk":"<base64url sender public key>"}
{"type":"ack","msg_id":"<msg_id>"}
{"type":"ping"}
```

- `ephemeral: true` — the relay must not store the packet for offline delivery (used for call signalling).
- `pk` — the sender's public key. It lets a recipient who has never seen this person verify
  `KON-ID == SHA-256(pk)[:32]`, decrypt the packet, and create the contact automatically. The public key is
  not a secret: it travels in invite links anyway. A wrong key cannot decrypt the payload (AES-GCM fails),
  so it cannot impersonate anyone.

## 4. Relay → client

```json
{"type":"packet","msg_id":"…","from":"<KON-ID>","payload":"…","pk":"…"}
{"type":"pong"}
```

Pending packets are flushed right after the socket opens, in arrival order.

## 5. What the relay stores

| Data | Lifetime |
|---|---|
| Undelivered packets (SQLite queue) | until `ack` or **7 days**, whichever comes first |
| Push tokens (per KON-ID) | until replaced or removed |
| Sender, recipient, size, timestamps | as long as the packet lives |

The relay holds no keys. It cannot read `payload`, and it does not store message history after delivery.
We do not call the deletion "physically unrecoverable" without a separate audit of SQLite behaviour and
backups — see [`PUBLIC_SECURITY.md`](PUBLIC_SECURITY.md).

## 6. The encrypted payload

`payload` is base64url (no padding) of:

```
[ 1 byte version ][ 12-byte nonce ][ ciphertext ][ 16-byte MAC ]
```

Key derivation:

```
shared = X25519(my private key, peer public key)
key    = HKDF-SHA256(shared, info = "SHIKARDOS KON v1", length = 32)
box    = AES-256-GCM(key, nonce, plaintext)
```

A fresh random nonce per packet. An unknown version byte is rejected.

## 7. The inner envelope

The plaintext inside the box is a small JSON object; `k` is its kind.

| `k` | Fields | Meaning |
|---|---|---|
| `msg` | `text` | a text message |
| `profile` | `name`, `avatar` (base64) | name and avatar, encrypted |
| `file_offer` | `fid`, `name`, `mime`, `size` | "accept this file?" for anything above 10 MB |
| `file_ok` / `file_no` | `fid` | the recipient's answer |
| `file` | `fid`, `name`, `mime`, `size`, `total`, `index`, `data` | one chunk of a file (64 KB of plaintext) |
| `p2p` | `d` (SDP/ICE JSON) | signalling for the direct channel |

A plaintext that is not JSON is treated as a legacy `msg`.

## 8. Files

Files are streamed **directly between the two devices** over a WebRTC data channel; the relay only carries
the encrypted `p2p` signalling. A file may be up to 1 TB; it is cut into 64 KB chunks, each sent as its own
encrypted `file` envelope. Anything above 10 MB starts with `file_offer` and waits for `file_ok`.

## 9. Calls

`GET /turn` returns short-lived TURN credentials (coturn REST scheme):

```json
{"username":"<expiry>:kon","credential":"<base64 HMAC-SHA1>","urls":["turn:host:3478?transport=udp","…"],"ttl":3600}
```

The secret used to sign them lives only in the relay's environment (`KON_TURN_SECRET`); it is never sent to
clients and never stored in this repository.

## 10. Endpoints

| Path | Purpose |
|---|---|
| `GET /health` | liveness |
| `GET /turn` | temporary TURN credentials |
| `WS /ws/{kon_id}` | the packet channel |


## 11. One message, step by step

```mermaid
sequenceDiagram
    participant A as Alice (device)
    participant R as Relay (blind box)
    participant B as Bob (device)

    Note over A,B: both know each other's public key (invite link / QR)
    A->>A: shared = X25519(privA, pubB)<br/>key = HKDF-SHA256(shared)
    A->>A: box = AES-256-GCM(key, nonce, {"k":"msg","text":"…"})
    A->>R: {"type":"send","to":konIdB,"payload":box,"pk":pubA}
    R->>R: konIdB offline? store in SQLite (TTL 7 days)
    R->>B: {"type":"packet","from":konIdA,"payload":box,"pk":pubA}
    B->>B: check konIdA == SHA-256(pubA)[:32]
    B->>B: shared = X25519(privB, pubA) → same key
    B->>B: AES-256-GCM decrypt → plaintext
    B->>R: {"type":"ack","msg_id":…}
    R->>R: delete the packet
```

---

© 2026 SHIKARDOS · MIT License
