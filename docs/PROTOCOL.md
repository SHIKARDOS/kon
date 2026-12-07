# KON — the wire protocol

**🌐 Language:** [English](PROTOCOL.md) · [Русский](PROTOCOL.ru.md)

This document describes what actually travels between a KON client and the relay: connection authorization,
WebSocket messages, the encrypted packet, the inner envelope, file delivery and the KF2 streaming container.
It is checked against the code in [`client/lib`](../client/lib), [`native/KonNativeCrypto.kt`](../native/KonNativeCrypto.kt)
and [`server/kon_relay.py`](../server/kon_relay.py) — if the code and this page ever disagree, the code wins
and the page is a bug.

Version: **2** (SHIKARDOS **1.2.9+27**, 7 December 2026).

---

## 1. Identity

| What | How it is produced |
|---|---|
| Private key | 32 random bytes, kept on the device (protected storage) |
| Public key | X25519, 32 bytes |
| KON-ID | first 32 hex characters of `SHA-256(public key)` |
| Invite link | `kon://connect?key=<base64url key>&name=<url-encoded name>` |
| Post-quantum key | ML-KEM-768; announced in the profile (`pq` field), used only in hybrid sessions (§8) |

The relay routes by KON-ID. It knows neither a phone number, nor an email, nor a private key.

## 2. Transport

Two WebSocket channels on the same host:

| Channel | Purpose |
|---|---|
| `wss://<host>/ws/{kon_id}` | protocol frames: JSON in UTF-8 |
| `wss://<host>/blob/{kon_id}` | file transfer: binary data frames + JSON control frames |

One `/ws` socket per identity. The client sends `ping` every 20 seconds; if no `pong` arrives within 55 seconds
the socket is considered dead and reconnects — instead of pretending the link is alive.

Both sockets pass **key-based authorization** (§3) before any packet is exchanged.

## 3. Key-based connection authorization

The server does not trust that a client is the KON-ID it claims until the client proves possession of the
private key. The proof is not a signature but a **shared X25519 secret** with a one-time server key:

```
S → C   {"type":"auth_need","srv":"<base64(server ephemeral public key)>"}
C:      shared = X25519(priv_client, srv)
        proof  = HMAC-SHA256(shared, "kon-auth-v1" || kon_id)
C → S   {"type":"auth","pk":"<base64(client public key)>","proof":"<base64>"}
S:      KON-ID == SHA-256(pk)[:32]?          else auth_fail
        shared = X25519(priv_server, pk)
        HMAC-SHA256(shared,"kon-auth-v1"||kon_id) == proof?  else auth_fail
S → C   {"type":"auth_ok","token":"<5-minute token>"}
```

| Parameter | Value |
|---|---|
| Domain tag | `kon-auth-v1` (cannot be reused in another context) |
| Authorization timeout | 10 seconds on the server (`AUTH_TIMEOUT`); the client waits at most 12 s |
| Token | `auth_ok.token`, lives **300 seconds** (`TOKEN_TTL`) |
| Token purpose | `GET /turn` only; it is passed as the `?token=` query parameter |
| Meaning | you cannot connect "as someone else's KON-ID": without the private key the `proof` never matches |
| What the server sees | that authorization succeeded; no private keys or passwords are ever transmitted |

## 4. Client → relay

```json
{"type":"send","msg_id":"<128 random bits, hex>","to":"<KON-ID>","payload":"<base64url ciphertext>","ephemeral":false,"pk":"<sender public key>"}
{"type":"ack","msg_id":"<msg_id>"}
{"type":"ping"}
```

- `ephemeral: true` — the packet must not enter the offline buffer (call signalling and P2P offers).
- `pk` — the sender's public key. It lets a recipient who has never met the person verify
  `KON-ID == SHA-256(pk)[:32]`, decrypt the packet and create the contact. A public key is not a secret: it
  travels in the invite link anyway.
- Send limit: at most **60 packets per 10 seconds** per KON-ID; above that the relay refuses.

## 5. Relay → client

```json
{"type":"packet","msg_id":"…","from":"<KON-ID>","payload":"…","pk":"…"}
{"type":"send_ack","msg_id":"…"}
{"type":"pong"}
```

- `send_ack` — confirmation that a `send` was accepted (queued or delivered online).
- Buffered packets are delivered right after the socket opens, in arrival order.

## 6. What the relay stores

| Data | Lifetime |
|---|---|
| Undelivered packets (SQLite queue) | until `ack` or **7 days** (`TTL_SECONDS`), whichever comes first |
| A single packet | at most **1 MB** of payload (`MAX_PAYLOAD`) |
| Queue per recipient | at most **64 MB** (`QUEUE_LIMIT_BYTES`) |
| File blobs (see §10) | **1 hour** (`BLOB_TTL_SECONDS`), then deleted; also deleted after delivery |
| Blob metadata | owner (sender, recipient), size, `SHA-256(capability)`, timestamp |
| Push tokens (per KON-ID) | until replaced or removed |
| Sender, recipient, size, time | while the packet lives |

The relay holds no keys. It cannot read `payload` and keeps no history after delivery.
We do not call that "physically irreversible deletion" without a separate audit of SQLite and backups —
see [`PUBLIC_SECURITY.md`](PUBLIC_SECURITY.md).

## 7. The encrypted packet (one message, version 1)

`payload` is base64url (no `=`) of:

```
[ 1 byte version ][ nonce 12 bytes ][ ciphertext ][ MAC 16 bytes ]
```

Key derivation:

```
shared = X25519(my private, peer public)
key    = HKDF-SHA256(shared, info = "SHIKARDOS KON v1", length 32)
box    = AES-256-GCM(key, nonce, plaintext)
```

The nonce is random per packet. An unknown version is rejected. **AAD is not used yet**
(see `PUBLIC_SECURITY.md` — it is a stated open item).

## 8. Forward secrecy: the ratchet (packet version 3 and 4)

Since 1.2.9 a conversation is no longer one key for the whole pair but a **symmetric ratchet plus a one-time
ephemeral key per session**: a new key for every message, a leaked key opens neither the past nor the future.

```
v3:  X25519 ratchet (static + session ephemeral)         — classical session
v4:  the same + ML-KEM-768                               — hybrid (post-quantum) session
```

**Honest caveat (it is in the code too):** this is **not the full Double Ratchet**. There is no per-message DH
ratchet step (no ephemeral-key rotation on every reply). It is one ephemeral pair per session with a one-way
symmetric ratchet on top.

| Rule | Value |
|---|---|
| Session key | `root = HKDF-SHA256( staticStatic ‖ ephStatic [‖ ML-KEM-768 ], info="KON v3 session", 64 B)` |
| Two chains | `HKDF-SHA256(root, info="KON v3 A2B"/"KON v3 B2A", 32 B)`; "A" is the smaller KON-ID |
| Message key (MK) | `HMAC-SHA256(chain_key, 0x01)` |
| Next chain_key | `HMAC-SHA256(chain_key, 0x02)` |
| First packet byte | version: `3` classical, `4` hybrid |
| Second byte | `1` — first packet of a session (then 32 bytes of ephemeral public key) |
| KEM flag (v4 only) | `1` — then **1088 bytes** of ML-KEM-768 ciphertext (first packet only) |
| Message number | 8 bytes (big-endian) — for skips and replays |
| Alignment | plaintext padded to a **512-byte** boundary |
| Skipped-key buffer | up to **100** indexes; a key is deleted once used |
| Hybrid enabled | only if the peer announced `pq` in the profile and sent the quantum ciphertext; otherwise v3 |

Why: a mobile network drops packets all the time. The skipped-key buffer lets a conversation continue instead
of restarting. A bad MAC **does not burn** the receive chain — a valid packet after it still decrypts
(covered by tests).

## 9. The inner envelope

Inside the cipher is a small JSON with a `k` field.

| `k` | Fields | Meaning |
|---|---|---|
| `msg` | `text` | text message |
| `profile` | `name`, `avatar` (base64), `v` (protocol version), `pq` (post-quantum public key) | name, avatar and capabilities, encrypted |
| `file_offer` | `fid`, `name`, `mime`, `size` | a direct P2P transfer offer (for files routed via P2P) |
| `file_ok` / `file_no` | `fid` | the recipient's answer to a P2P offer |
| `file_need` | `fid`, `i` (list of indexes) | "these chunks are missing" — P2P resume |
| `file` | `fid`, `name`, `mime`, `size`, `total`, `index`, `data` | one chunk of a P2P file (64 KB of plaintext) |
| `blob` | `id`, `key`, `name`, `mime`, `size`, `sha`, `cap` | reference to a relay blob: `id` — blob, `key` — file key (base64), `sha` — SHA-256 of plaintext, `cap` — single-use `capability` |
| `p2p` | `d` (SDP/ICE JSON) | direct-channel and call signalling |
| `rekey` | — | ask the peer to reset the session and resend the profile (self-healing after desync) |

If the plaintext is not JSON it is treated as a legacy `msg`.

**Note:** the `blob` envelope travels inside the cipher. Only the recipient knows `capability` (`cap`); the relay
uses it to authorise reads and stores just its hash.

## 10. Files: hybrid delivery P2P + `/blob`

One route is not enough: on a mobile network the direct channel comes and goes. So there are two.

**Route selection (outgoing file):**

| Condition | Route |
|---|---|
| size ≥ **5 MB**, MIME not `audio/*`, IP not hidden, file not already encrypted (KF1), socket open | **P2P first**, falling back to `/blob` after **15 seconds** if the peer does not answer |
| everything else (voice is always included) | straight to **`/blob`** |

Maximum file size — **2 GB** (`konMaxFileBytes`, a soft limit: available space and network really bound it).

**The "Accept / Decline" prompt appears only for a P2P offer** (`file_offer`), i.e. for files that took the
direct route. Files over `/blob` are accepted automatically — there is no offer for them.

### 10.1. Direct (P2P)

- WebRTC DataChannel between the two devices;
- chunks of **64 KB** of plaintext, each a separate encrypted `file` envelope;
- SHA-256 is computed as a **stream** on both sides, a final control frame carries the hash: a corrupted file is
  rejected and deleted;
- the relay only carries tiny `p2p` signals (SDP/ICE); the file itself never passes through it;
- missing chunks are recovered through `file_need` (the recipient names the indexes).

### 10.2. Through the relay (`/blob`)

Second socket `wss://<host>/blob/{kon_id}`, chunks of **512 KB**, data as binary frames, control as JSON.

| Frame | Direction | Fields | Meaning |
|---|---|---|---|
| `blob_put` | C → S | `id`, `offset`, `size`, `capability` | write starting at `offset` |
| `blob_ack` | S → C | `blob_id`, `got`, `size` | "this many bytes accepted" — back pressure, **every 1 MB** |
| `blob_ok` | S → C | `blob_id`, `size` | upload finished |
| `blob_stat` | C ↔ S | `blob_id`, `size` | bytes already accepted — for resume |
| `blob_done` | C → S | `blob_id` | sender closed the file |
| `blob_done_ack` | S → C | `blob_id` | closure confirmed |
| `blob_get` | C → S | `blob_id`, `capability` | recipient pulls the file |
| `blob_end` | S → C | `blob_id` | end of stream to the recipient |
| `blob_err` | S → C | `why` | `too_large`, `bad`, `offset`, `ownership`, `forbidden`, `legacy_unowned`, `size_mismatch`, `expired` |

**Rules:**

| Item | Value |
|---|---|
| Chunk size | 512 KB |
| Maximum file | 2 GB |
| Blob lifetime | 1 hour, then deleted; also deleted after delivery |
| Access | single-use `capability` of 40–64 chars `[A-Za-z0-9_-]`, only its `SHA-256` is stored |
| Ownership | the (sender, recipient) pair + size; verified on every frame |
| Resume | `blob_put` with `offset > 0` continues the file; "start over" is impossible — truncation and rewrite are refused |
| Download | `blob_get` → binary frames → `blob_end` |

Wire chunk format: `nonce(12) ‖ ciphertext ‖ tag(16)` with `nonce = seed(8 bytes) + index(4 bytes BE)`.
There is no `KF2` magic here — this is a raw chunk; whole-file integrity is carried as the `SHA-256` of the
plaintext that the sender puts into the `blob.sha` envelope (§9) and the recipient verifies after download.

## 11. KF2 — the streaming container for local files

History and attachments are encrypted on the device as a stream: phones crashed with OOM when a large file was
buffered whole in memory. The **KF2** format mirrors the streaming blob layout.

```
KF2  ::= "KF2"(3 bytes: 0x4B 0x46 0x32) || seed(8 bytes) || chunk*
chunk ::= nonce(12) || ciphertext || tag(16)
```

| Rule | Value |
|---|---|
| Magic | `KF2` — 3 bytes |
| Header | `seed` — 8 random bytes per file |
| Chunk of plaintext | **512 KB** |
| Nonce | `nonce = seed(8 bytes) + chunkIndex(4 bytes BE)` |
| Cipher | AES-256-GCM, every chunk has its own 16-byte tag |
| SHA-256 | computed **per chunk** and returned as a list for verification (not whole-file) |
| Compatibility | reading understands `KF2` and the legacy `KF1` (`"KF1" + nonce(12) + ct + tag(16)`, one GCM over the whole file) |

Distinguish carefully: **KF2/KF1 are local on-device file formats**. Relay-blob transfer uses the same chunked
GCM but without the `KF2` magic, and a separate whole-file `SHA-256` travels in the envelope (§10.2).

The native implementation is [`native/KonNativeCrypto.kt`](../native/KonNativeCrypto.kt); the Dart mirror lives
in the app (history packing) so both sides understand one container.

## 12. Calls

| Item | How |
|---|---|
| TURN credentials | `GET /turn`, only with the authorization token (§3), passed as `?token=`; without it — **403** |
| Scheme | coturn REST: `{"username":"<expiry>:kon","credential":"<base64 HMAC-SHA1>","urls":[…],"ttl":3600}` |
| Signing secret | `KON_TURN_SECRET` in the relay environment; never sent to clients |
| Signalling | `p2p` envelopes (SDP/ICE) over `/ws`, marked `ephemeral: true` — they never enter the offline queue |
| "Hide my address" mode | the client sets `iceTransportPolicy: "relay"` — all audio goes through our TURN, direct addresses are not revealed |
| What the relay sees | that TURN credentials were issued and how much traffic flowed; not the call content (it is DTLS-SRTP encrypted) |

## 13. Endpoints

| Path | Purpose |
|---|---|
| `GET /health` | is the relay alive |
| `GET /turn` | short-lived TURN credentials (**token required**) |
| `WS /ws/{kon_id}` | packet channel |
| `WS /blob/{kon_id}` | binary file channel |

## 14. One message, step by step

```mermaid
sequenceDiagram
    participant A as Alice (device)
    participant R as Relay (blind box)
    participant B as Bob (device)

    Note over A,B: both know each other's public keys (link / QR)
    A->>R: WS /ws/konIdA
    R->>A: {"type":"auth_need","srv":…}
    A->>R: {"type":"auth","pk":pubA,"proof":HMAC(shared,"kon-auth-v1"||konIdA)}
    R->>A: {"type":"auth_ok","token":…}
    A->>A: ratchet → MK, box = AES-256-GCM(MK, nonce, {"k":"msg",…})
    A->>R: {"type":"send","to":konIdB,"payload":box,"pk":pubA}
    R->>A: {"type":"send_ack","msg_id":…}
    R->>R: Bob offline? packet into SQLite (TTL 7 days)
    R->>B: {"type":"packet","from":konIdA,"payload":box,"pk":pubA}
    B->>B: check konIdA == SHA-256(pubA)[:32], ratchet → same MK
    B->>R: {"type":"ack","msg_id":…}
    R->>R: packet deleted
```

### A file over `/blob` with resume

```mermaid
sequenceDiagram
    participant A as Sender
    participant R as Relay (/blob)
    participant B as Recipient

    A->>B: (over /ws) {"k":"blob","id","key","size","sha","cap"}
    A->>R: WS /blob/konIdA, {"type":"blob_stat","blob_id":id}
    R->>A: {"type":"blob_stat","size":<accepted>}
    Note over A,R: connection drops
    A->>R: {"type":"blob_put","offset":<accepted>,"size":…}
    loop until the end of the file
        A->>R: binary frame 512 KB
        R->>A: {"type":"blob_ack","got":…}  (every 1 MB)
    end
    A->>R: {"type":"blob_done"}
    R->>A: {"type":"blob_done_ack"}
    B->>R: WS /blob/konIdB, {"type":"blob_get","blob_id":id,"capability":cap}
    R->>B: binary frames … {"type":"blob_end"}
    Note over R: the file is deleted after delivery or in an hour
```

---

© 2026 SHIKARDOS · MIT License
