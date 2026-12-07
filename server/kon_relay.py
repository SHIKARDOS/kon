"""
KON (Key-Only Network) — ретранслятор, «слепой почтовый ящик».

Что делает:
  * принимает от отправителя ЗАШИФРОВАННЫЙ пакет (type=send);
  * если получатель онлайн — сразу отдаёт ему (type=packet);
  * если оффлайн — кладёт в SQLite-буфер максимум на TTL (7 дней);
  * по подтверждению доставки (type=ack) стирает пакет навсегда.

Чего НЕ делает (и не может):
  * не читает сообщения — видит только base64-шифротекст;
  * не хранит историю и ключи;
  * не раздаёт тяжёлое аудио (FLAC/Sync Play идут мимо, по WebRTC);
    для Sync Play есть флаг ephemeral:true — пакет не кладётся в буфер.

Запуск:  uvicorn kon_relay:app --host 127.0.0.1 --port 8000
Снаружи: Caddy (wss://kon.shikardos.net -> 127.0.0.1:8000, TLS сам).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
import urllib.request
from typing import Dict

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
import secrets
from collections import deque
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import serialization as _ser

app = FastAPI(title="SHIKARDOS KON Relay Server")

DB_PATH = "/opt/kon/kon_buffer.db"
TTL_SECONDS = 7 * 24 * 3600        # оффлайн-пакет живёт максимум 7 дней
BLOB_TTL_SECONDS = 3600   # блоб живёт 1 час: нужен только до доставки
MAX_PAYLOAD = 1024 * 1024        # 1 МБ на пакет: кусок вложения после base64

# БЛОБ-КАНАЛ: отдельное хранилище для больших файлов (музыка, видео).
#
# Почему отдельно: байты файла нельзя гонять через SQLite-очередь сообщений —
# 12 МБ это ~47 записей по 466 КБ, и релей от этого вставал (03.12.2026).
# Блоб лежит ФАЙЛОМ на диске, только шифротекст (сам файл шифруется на клиенте
# случайным ключом, ключ едет в сообщении — сервер его не видит). Храним не более
# часа; успешное полное скачивание удаляет blob сразу.
BLOB_DIR = "/opt/kon/blobs"
MAX_BLOB = 2 * 1024 * 1024 * 1024   # 2 ГБ на файл
BLOB_CHUNK = 512 * 1024
# Как часто (в байтах принятого) слать blob_ack во время загрузки: клиент рисует
# прогресс по подтверждённому сервером смещению, а не по своему буферу сокета.
BLOB_ACK_STEP = 1024 * 1024
import os as _os
_os.makedirs(BLOB_DIR, exist_ok=True)


def _ok_blob(bid: str) -> bool:
    """Имя блоба — только шестнадцатеричные, чтобы никто не полез в другие файлы."""
    return bool(re.fullmatch(r"[a-f0-9]{16,64}", bid or ""))


def _blob_path(bid: str) -> str:
    return _os.path.join(BLOB_DIR, bid)


def _blob_meta_path(bid: str) -> str:
    return _blob_path(bid) + ".meta"


def _capability_hash(capability: object) -> str | None:
    if not isinstance(capability, str) or not re.fullmatch(r"[A-Za-z0-9_-]{40,64}", capability):
        return None
    return hashlib.sha256(capability.encode("ascii")).hexdigest()


def _blob_owner(bid: str):
    with _db_lock:
        return _db.execute(
            "SELECT sender_id, recipient_id, size, created_at, capability_hash "
            "FROM blob_ownership WHERE blob_id = ?", (bid,)
        ).fetchone()


def _blob_authorized(bid: str, actor: str, recipient: object, capability: object, *, role: str) -> bool:
    expected = _blob_owner(bid)
    cap_hash = _capability_hash(capability)
    if expected is None or cap_hash is None:
        return False
    sender_id, recipient_id, size, created_at, stored_hash = expected
    if int(time.time()) - int(created_at) >= BLOB_TTL_SECONDS:
        return False
    if not isinstance(recipient, str) or recipient != recipient_id or not hmac.compare_digest(cap_hash, stored_hash):
        return False
    if role == "sender":
        return actor == sender_id
    return role == "recipient" and actor == recipient_id


def _blob_create_owner(bid: str, sender: str, recipient: str, size: int, capability: object) -> bool:
    cap_hash = _capability_hash(capability)
    if cap_hash is None or not sender or not recipient or sender == recipient:
        return False
    now = int(time.time())
    with _db_lock:
        row = _db.execute(
            "SELECT sender_id, recipient_id, size, created_at, capability_hash "
            "FROM blob_ownership WHERE blob_id = ?", (bid,)
        ).fetchone()
        if row is not None:
            # offset=0 is a new upload reservation; existing tuples can only
            # resume through blob_put(offset>0), never truncate/restart.
            return False
        try:
            _db.execute(
                "INSERT INTO blob_ownership (blob_id, sender_id, recipient_id, size, created_at, capability_hash) "
                "VALUES (?, ?, ?, ?, ?, ?)", (bid, sender, recipient, size, now, cap_hash)
            )
            _db.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def _blob_claim_expired(bid: str, sender: str, recipient: str, capability: object) -> bool:
    """Drop only this uploader's empty stale reservation with matching secret."""
    cap_hash = _capability_hash(capability)
    if cap_hash is None:
        return False
    with _db_lock:
        row = _db.execute(
            "SELECT sender_id, recipient_id, capability_hash, created_at "
            "FROM blob_ownership WHERE blob_id = ?", (bid,)
        ).fetchone()
        if (row is None or row[0] != sender or row[1] != recipient
                or not hmac.compare_digest(row[2], cap_hash)
                or int(time.time()) - int(row[3]) < 30):
            return False
        path = _blob_path(bid)
        try:
            if _os.path.getsize(path) > 0:
                return False
        except OSError:
            pass
        _db.execute("DELETE FROM blob_ownership WHERE blob_id = ? AND sender_id = ?", (bid, sender))
        _db.commit()
        return True


def _blob_expire_if_needed(bid: str, now: float | None = None) -> bool:
    """Return true if present blob is within its hard one-hour lifetime."""
    path = _blob_path(bid)
    try:
        owner = _blob_owner(bid)
        created_at = float(owner[3]) if owner is not None else _os.stat(path).st_mtime
        if (time.time() if now is None else now) - created_at >= BLOB_TTL_SECONDS:
            for stale_path in (path, _blob_meta_path(bid)):
                try:
                    _os.remove(stale_path)
                except OSError:
                    pass
            with _db_lock:
                _db.execute("DELETE FROM blob_ownership WHERE blob_id = ?", (bid,))
                _db.commit()
            return False
        return True
    except OSError:
        return False


def _blob_size(bid: str) -> int:
    path = _blob_path(bid)
    if not _blob_expire_if_needed(bid):
        return 0
    try:
        return _os.path.getsize(path)
    except OSError:
        return 0


# RuStore Push. Токен сервиса — ТОЛЬКО из окружения, в код не пишем.
RUSTORE_PROJECT = os.environ.get("KON_RUSTORE_PROJECT", "aM7chwiQrJbcEwfTR5OgRj1jq1TwVUKp")
RUSTORE_TOKEN = os.environ.get("KON_RUSTORE_TOKEN", "")

# Google-пуш (FCM v1): ключ службы лежит только на сервере, в код не вписан.
FCM_KEY_PATH = os.environ.get("KON_FCM_KEY", "/opt/kon/shalash-fcm.json")

# TURN (coturn) — временные учётные данные по схеме REST.
#
# Зачем: у половины людей звонок идёт напрямую (P2P), но за строгим NAT или
# в мобильной сети он не поднимается вовсе — нужен ретранслятор. Секрет
# coturn в приложение вшивать нельзя: его вытащат из APK и будут гонять через
# наш сервер чужой трафик. Поэтому секрет живёт здесь, а приложение получает
# короткоживущий логин/пароль: username = <срок>:<метка>, password =
# base64(HMAC-SHA1(secret, username)) — ровно то, что coturn проверяет сам
# (use-auth-secret в turnserver.conf).
TURN_SECRET = os.environ.get("KON_TURN_SECRET", "")
TURN_HOST = os.environ.get("KON_TURN_HOST", "kon.shikardos.net")
TURN_TTL = int(os.environ.get("KON_TURN_TTL", "3600"))

# АВТОРИЗАЦИЯ СОЕДИНЕНИЙ (03.12.2026).
# KON-ID — публичный (он в ссылке-приглашении), поэтому одного знания ID мало:
# клиент должен доказать, что владеет ПРИВАТНЫМ ключом. Схема:
#   1) сервер шлёт свой эфемерный X25519-ключ (challenge);
#   2) клиент считает общий секрет DH(свой приватный, ключ сервера);
#   3) клиент шлёт HMAC(общий секрет, "kon-auth-v1" + KON-ID) и свой публичный ключ;
#   4) сервер проверяет SHA256(pk)[:32] == KON-ID и сверяет HMAC.
# Так подключиться «по чужому ID» больше нельзя.
AUTH_TIMEOUT = 10.0
AUTH_PROOF_TAG = b"kon-auth-v1"

# Короткоживущие токены для /turn: выдаются ТОЛЬКО после авторизации.
_tokens: dict[str, tuple[str, float]] = {}
TOKEN_TTL = 300.0

# Лимиты: не больше 60 пакетов за 10 секунд от одного отправителя.
_send_history: dict[str, deque] = {}
SEND_LIMIT = 60
SEND_WINDOW = 10.0

# Предел очереди на ОДНОГО получателя — чтобы сервер не забили мусором.
QUEUE_LIMIT_BYTES = 64 * 1024 * 1024


def _auth_proof(pk: bytes, priv: X25519PrivateKey, kon_id: str, proof_b64: str) -> bool:
    if len(pk) != 32:
        return False
    if hashlib.sha256(pk).hexdigest()[:32] != kon_id:
        return False
    try:
        shared = priv.exchange(X25519PublicKey.from_public_bytes(pk))
        expected = hmac.new(
            shared, AUTH_PROOF_TAG + kon_id.encode("utf-8"), hashlib.sha256
        ).digest()
        got = base64.b64decode(proof_b64 or "")
        return hmac.compare_digest(expected, got)
    except Exception:
        return False


def _rate_ok(kon_id: str) -> bool:
    now = time.time()
    dq = _send_history.setdefault(kon_id, deque())
    while dq and now - dq[0] > SEND_WINDOW:
        dq.popleft()
    if len(dq) >= SEND_LIMIT:
        return False
    dq.append(now)
    return True


def _queue_ok(recipient: str) -> bool:
    with _db_lock:
        row = _db.execute(
            "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM queue WHERE recipient_id = ?",
            (recipient,),
        ).fetchone()
    return (row[0] if row else 0) < QUEUE_LIMIT_BYTES

_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_db_lock = threading.Lock()

# kon_id -> живое WebSocket-соединение. Один человек — одно соединение.
active: Dict[str, WebSocket] = {}


def _init() -> None:
    with _db_lock:
        # Перезаписывать удалённые строки нулями: не оставляем шифротекст
        # в свободных страницах файла БД после DELETE.
        _db.execute("PRAGMA secure_delete=ON")
        _db.execute(
            """
            CREATE TABLE IF NOT EXISTS queue (
                msg_id       TEXT PRIMARY KEY,
                recipient_id TEXT NOT NULL,
                sender_id    TEXT NOT NULL,
                payload      TEXT NOT NULL,
                created_at   INTEGER NOT NULL
            )
            """
        )
        _db.execute(
            "CREATE INDEX IF NOT EXISTS idx_recipient ON queue(recipient_id)"
        )
        # Публичный ключ отправителя (base64url). Появился 30.11.2026: без него
        # получатель не мог расшифровать пакет от незнакомого человека и
        # выбрасывал его — из-за этого звонок «не доходил», пока оба не
        # добавят друг друга вручную. Секрета в ключе нет (он и так ездит в
        # ссылке bikon://connect), но и роли серверу он не даёт: сервер
        # по-прежнему видит только конверт.
        try:
            _db.execute("ALTER TABLE queue ADD COLUMN pk TEXT")
        except sqlite3.OperationalError:
            pass
        # Push-токены устройств (RuStore). Только маршрут: «кому» и токен.
        _db.execute(
            """
            CREATE TABLE IF NOT EXISTS push_tokens (
                kon_id     TEXT PRIMARY KEY,
                token      TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        # Токены Google (FCM) — второй канал пробуждения (Юрий, 01.12.2026).
        _db.execute(
            """
            CREATE TABLE IF NOT EXISTS fcm_tokens (
                kon_id     TEXT PRIMARY KEY,
                token      TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        _db.execute(
            """
            CREATE TABLE IF NOT EXISTS blob_ownership (
                blob_id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                size INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                capability_hash TEXT NOT NULL
            )
            """
        )
        _db.commit()


def _blob_chistka() -> None:
    """Стереть блобы старше TTL — раз в час. Не блокирует цикл."""
    now = time.time()
    try:
        with _db_lock:
            rows = _db.execute("SELECT blob_id, created_at FROM blob_ownership").fetchall()
        for bid, created_at in rows:
            if now - float(created_at) >= BLOB_TTL_SECONDS:
                for path in (_blob_path(bid), _blob_meta_path(bid)):
                    try:
                        _os.remove(path)
                    except OSError:
                        pass
                with _db_lock:
                    _db.execute("DELETE FROM blob_ownership WHERE blob_id = ?", (bid,))
                    _db.commit()
        # Unowned legacy files are never authorized; remove after original mtime TTL.
        owned = {row[0] for row in rows}
        for name in _os.listdir(BLOB_DIR):
            if name.endswith('.meta'):
                continue
            if name not in owned:
                path = _os.path.join(BLOB_DIR, name)
                try:
                    if now - _os.stat(path).st_mtime >= BLOB_TTL_SECONDS:
                        _os.remove(path)
                        try:
                            _os.remove(path + '.meta')
                        except OSError:
                            pass
                except OSError:
                    pass
    except OSError:
        pass


def _blob_chistka_cikl() -> None:
    _blob_chistka()
    threading.Timer(3600, _blob_chistka_cikl).start()


def _save(msg_id: str, recipient: str, sender: str, payload: str, pk: str | None = None) -> bool:
    if not _queue_ok(recipient):
        print(f"[limit] очередь {recipient} переполнена — пакет не сохранён", flush=True)
        return False
    with _db_lock:
        row = _db.execute(
            "SELECT recipient_id, sender_id, payload FROM queue WHERE msg_id = ?",
            (msg_id,),
        ).fetchone()
        if row:
            return row == (recipient, sender, payload)
        _db.execute(
            "INSERT INTO queue "
            "(msg_id, recipient_id, sender_id, payload, created_at, pk) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (msg_id, recipient, sender, payload, int(time.time()), pk),
        )
        _db.commit()
        return True


def _delete(msg_id: str) -> None:
    with _db_lock:
        _db.execute("DELETE FROM queue WHERE msg_id = ?", (msg_id,))
        _db.commit()


def _delete_for_recipient(msg_id: str, recipient: str) -> bool:
    """Delete queued message only when ACK comes from its intended recipient."""
    with _db_lock:
        cur = _db.execute(
            "DELETE FROM queue WHERE msg_id = ? AND recipient_id = ?",
            (msg_id, recipient),
        )
        _db.commit()
        return cur.rowcount > 0


def _pending(recipient: str) -> list:
    now = int(time.time())
    with _db_lock:
        # Заодно вычищаем просроченное (TTL).
        _db.execute(
            "DELETE FROM queue WHERE ? - created_at > ?", (now, TTL_SECONDS)
        )
        rows = _db.execute(
            "SELECT msg_id, sender_id, payload, pk FROM queue "
            "WHERE recipient_id = ? ORDER BY created_at ASC",
            (recipient,),
        ).fetchall()
        _db.commit()
    return rows


async def _flush(ws: WebSocket, kon_id: str) -> None:
    """При подключении сразу отдать всё, что накопилось за время оффлайна."""
    for msg_id, sender, payload, pk in _pending(kon_id):
        paket = {
            "type": "packet",
            "msg_id": msg_id,
            "from": sender,
            "payload": payload,
        }
        if pk:
            paket["pk"] = pk
        await ws.send_text(json.dumps(paket))


def _save_push_token(kon_id: str, token: str) -> None:
    with _db_lock:
        _db.execute(
            "INSERT OR REPLACE INTO push_tokens (kon_id, token, updated_at) "
            "VALUES (?, ?, ?)",
            (kon_id, token, int(time.time())),
        )
        _db.commit()


def _push_token(kon_id: str) -> str | None:
    with _db_lock:
        row = _db.execute(
            "SELECT token FROM push_tokens WHERE kon_id = ?", (kon_id,)
        ).fetchone()
    return row[0] if row else None


def _save_fcm_token(kon_id: str, token: str) -> None:
    with _db_lock:
        _db.execute(
            "INSERT OR REPLACE INTO fcm_tokens (kon_id, token, updated_at) "
            "VALUES (?, ?, ?)",
            (kon_id, token, int(time.time())),
        )
        _db.commit()


def _fcm_token(kon_id: str) -> str | None:
    with _db_lock:
        row = _db.execute(
            "SELECT token FROM fcm_tokens WHERE kon_id = ?", (kon_id,)
        ).fetchone()
    return row[0] if row else None


def _fcm_poslat(token: str, title: str, body: str, data: dict) -> bool:
    """Послать через Google FCM v1. False — не вышло, тогда пробуем RuStore."""
    try:
        from google.auth.transport.requests import Request
        from google.oauth2 import service_account
        import requests
    except Exception as e:  # библиотеки не стоят — молча уходим на RuStore
        print(f"[push] FCM: нет библиотек ({e})", flush=True)
        return False
    try:
        cred = service_account.Credentials.from_service_account_file(
            FCM_KEY_PATH,
            scopes=["https://www.googleapis.com/auth/firebase.messaging"],
        )
        cred.refresh(Request())
        url = (
            "https://fcm.googleapis.com/v1/projects/"
            f"{cred.project_id}/messages:send"
        )
        # ИМЯ ПОЛЯ «ОТ КОГО» — НЕ `from` (Юрий, 01.12.2026, вечер).
        # Google считает `from` зарезервированным ключом data-сообщения и
        # отвечает 400 «Invalid data payload key: from». Из-за этого НИ ОДИН
        # push через FCM не доходил (в журнале релея — одни 400), и закрытый
        # телефон молчал. Поле зовётся `ot`; приложение читает и старое `from`.
        soobshchenie = {
            "message": {
                "token": token,
                "data": {k: str(v) for k, v in data.items()},
                "android": {
                    "priority": "HIGH",
                    "ttl": "120s",
                },
            }
        }
        # ЗВОНОК И ЕГО ОТМЕНА — только data, без блока notification: иначе Android
        # сам покажет шторку и НЕ разбудит наш код, когда приложение убито.
        # Сообщение — с notification: пусть человек видит обычное уведомление.
        if str(data.get("type", "")) not in ("call", "call_cancel"):
            soobshchenie["message"]["notification"] = {"title": title, "body": body}
            soobshchenie["message"]["android"]["notification"] = {
                "title": title,
                "body": body,
            }
        otvet = requests.post(
            url,
            json=soobshchenie,
            headers={"Authorization": f"Bearer {cred.token}"},
            timeout=10,
        )
        print(f"[push] FCM: {otvet.status_code} {otvet.text[:200]}", flush=True)
        return otvet.status_code == 200
    except Exception as e:
        print(f"[push] FCM: ОШИБКА {e}", flush=True)
        return False


def _send_push_sync(kon_id: str, title: str, body: str, data: dict) -> None:
    """Отправить push. Сначала Google (FCM), затем RuStore — что есть у людей."""
    fcm = _fcm_token(kon_id)
    if fcm and _fcm_poslat(fcm, title, body, data):
        return
    token = _push_token(kon_id)
    if not token:
        print(f"[push] {kon_id}: токена нет — будить нечем", flush=True)
        return
    if not RUSTORE_TOKEN:
        print("[push] KON_RUSTORE_TOKEN не задан — push выключен", flush=True)
        return
    payload = json.dumps({
        "message": {
            "token": token,
            # Все значения — только строки (требование RuStore).
            "data": {k: str(v) for k, v in data.items()},
            "notification": {"title": title, "body": body},
            "android": {
                "ttl": "120s",
                "notification": {"title": title, "body": body},
            },
        }
    }).encode("utf-8")
    req = urllib.request.Request(
        f"https://vkpns.rustore.ru/v1/projects/{RUSTORE_PROJECT}/messages:send",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {RUSTORE_TOKEN}",
        },
        method="POST",
    )
    try:
        otvet = urllib.request.urlopen(req, timeout=10)
        telo = otvet.read()[:300]
        print(f"[push] {kon_id}: RuStore ответил {otvet.status} {telo!r}", flush=True)
    except Exception as e:
        print(f"[push] {kon_id}: ОШИБКА {e}", flush=True)


async def _send_push(kon_id: str, title: str, body: str, data: dict) -> None:
    """Не блокируем websocket-цикл сетью: шлём в отдельном потоке."""
    try:
        await asyncio.to_thread(_send_push_sync, kon_id, title, body, data)
    except Exception:
        pass


# Когда получателя в последний раз будили звонком: {kon_id: время}.
# Звонящий повторяет приглашение каждые 4 секунды, пока ждёт ответа (это
# единственный способ дозвониться в закрытое приложение: приглашение
# короткоживущее и в буфер не кладётся). Будить устройство на каждый повтор
# нельзя — на один звонок пришёл бы десяток уведомлений. Будим раз в 8 секунд.
_budili_zvonkom: dict[str, float] = {}
_SHAG_ZVONKA = 8.0


def _budi_zvonkom(to: str, ot: str) -> None:
    now = time.time()
    if now - _budili_zvonkom.get(to, 0.0) < _SHAG_ZVONKA:
        return
    _budili_zvonkom[to] = now
    asyncio.create_task(_send_push(
        to, "SHALASH", "Новое сообщение",
        {"type": "call", "ot": ot, "t": str(int(time.time() * 1000))},
    ))


@app.websocket("/blob/{kon_id}")
async def blob_endpoint(ws: WebSocket, kon_id: str) -> None:
    """Блоб-канал: бинарные кадры, мимо SQLite. Один человек — один поток."""
    await ws.accept()
    # Each blob socket must prove the same key ownership as the message socket.
    # Authenticate before receiving any blob operation or binary frame.
    try:
        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(_ser.Encoding.Raw, _ser.PublicFormat.Raw)
        await ws.send_text(json.dumps({
            "type": "auth_need",
            "srv": base64.b64encode(pub).decode("ascii"),
        }))
        raw = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT)
        auth = json.loads(raw)
        if not isinstance(auth, dict) or auth.get("type") != "auth":
            raise ValueError("первый пакет не auth")
        pk = base64.b64decode(auth.get("pk", ""), validate=True)
        if not _auth_proof(pk, priv, kon_id, auth.get("proof", "")):
            await ws.send_text(json.dumps({"type": "auth_fail"}))
            await ws.close(code=1008)
            return
    except Exception:
        try:
            await ws.close(code=1008)
        except Exception:
            pass
        return
    token = secrets.token_hex(16)
    _tokens[token] = (kon_id, time.time() + TOKEN_TTL)
    for expired in [t for t, (_, exp) in _tokens.items() if exp < time.time()]:
        _tokens.pop(expired, None)
    await ws.send_text(json.dumps({"type": "auth_ok", "token": token}))

    # A fresh auth proves the socket principal but never upgrades legacy blob IDs
    # that lack explicit pair/capability metadata. Old objects remain inaccessible.
    with _db_lock:
        legacy_rows = _db.execute(
            "SELECT blob_id FROM blob_ownership WHERE capability_hash = ''"
        ).fetchall()
    for (legacy_bid,) in legacy_rows:
        try:
            _os.remove(_blob_path(legacy_bid))
        except OSError:
            pass
        try:
            _os.remove(_blob_meta_path(legacy_bid))
        except OSError:
            pass
        with _db_lock:
            _db.execute("DELETE FROM blob_ownership WHERE blob_id = ?", (legacy_bid,))
            _db.commit()

    upload = None  # {"id": bid, "f": fileobj, "size": int, "got": int}
    downloads: dict[str, int] = {}
    try:
        while True:
            m = await ws.receive()
            if m["type"] == "websocket.disconnect":
                break
            if m.get("bytes") is not None:
                if upload is not None:
                    data = m["bytes"]
                    if upload["got"] + len(data) > upload["size"]:
                        upload["f"].close()
                        _blob_claim_expired(upload["id"], kon_id, upload["recipient"], upload["cap"])
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "too_large"}))
                        upload = None
                        continue
                    upload["f"].seek(upload["got"])
                    upload["f"].write(data)
                    upload["f"].flush()
                    # Без fsync на каждый кусок: блоб — временный (TTL 1 час),
                    # fsync на 512 КБ душил релей и вызывал ANR на клиенте.
                    upload["got"] += len(data)
                    _os.utime(_blob_path(upload["id"]), (upload["created_at"], upload["created_at"]))
                    # ЧЕСТНЫЙ ПРОГРЕСС: периодически подтверждаем серверное
                    # смещение, чтобы клиент не рисовал 100% по своему буферу.
                    if upload["got"] == upload["size"]:
                        await ws.send_text(json.dumps({"type": "blob_ack", "blob_id": upload["id"], "size": upload["size"], "got": upload["got"]}))
                        upload["f"].close()
                        await ws.send_text(json.dumps({"type": "blob_ok", "blob_id": upload["id"], "size": upload["size"]}))
                        print(f"[blob] {kon_id}: принят {upload['id']} {upload['size']} Б", flush=True)
                        upload = None
                    elif upload["got"] - upload.get("acked", 0) >= BLOB_ACK_STEP:
                        upload["acked"] = upload["got"]
                        await ws.send_text(json.dumps({"type": "blob_ack", "blob_id": upload["id"], "size": upload["size"], "got": upload["got"]}))
                continue
            text = m.get("text")
            if text is None:
                continue
            try:
                d = json.loads(text)
            except json.JSONDecodeError:
                continue
            t = d.get("type")

            if t == "blob_put":
                bid = d.get("blob_id", "")
                try:
                    size = int(d.get("size", 0) or 0)
                    offset = int(d.get("offset", 0) or 0)
                except (TypeError, ValueError):
                    size, offset = 0, -1
                if not _ok_blob(bid) or size <= 0 or size > MAX_BLOB or offset < 0 or offset > size:
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "bad"}))
                    continue
                recipient = d.get("recipient")
                if offset == 0 and _blob_owner(bid) is None and (
                    _os.path.exists(_blob_path(bid)) or _os.path.exists(_blob_meta_path(bid))
                ):
                    # Legacy/orphan objects have no trusted sender/recipient tuple.
                    # Never retroactively bind them based on a claimant knowing the ID.
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "legacy_unowned"}))
                    continue
                owner_before = _blob_owner(bid)
                if offset == 0:
                    if owner_before is not None and not _os.path.exists(_blob_path(bid)):
                        _blob_claim_expired(bid, kon_id, recipient, d.get("cap"))
                        owner_before = _blob_owner(bid)
                    if owner_before is not None or _os.path.exists(_blob_path(bid)) or _os.path.exists(_blob_meta_path(bid)):
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "offset"}))
                        continue
                    if not _blob_create_owner(bid, kon_id, recipient, size, d.get("cap")):
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "ownership"}))
                        continue
                elif not _blob_authorized(bid, kon_id, recipient, d.get("cap"), role="sender"):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "forbidden"}))
                    continue
                owner = _blob_owner(bid)
                if owner is None or owner[2] != size:
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "size_mismatch"}))
                    continue
                actual = _blob_size(bid)
                meta_path = _blob_meta_path(bid)
                if offset == 0 and actual == size and _os.path.exists(_blob_path(bid)):
                    try:
                        expected_size = int(open(meta_path, encoding="ascii").read())
                    except (OSError, ValueError):
                        expected_size = -1
                    if expected_size != size:
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "size_mismatch"}))
                    else:
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "offset", "size": actual}))
                    continue
                if offset == 0:
                    # An existing ID is immutable for this upload attempt: do not
                    # silently replace a completed/partial blob with different context.
                    if _os.path.exists(_blob_path(bid)):
                        try:
                            expected_size = int(open(meta_path, encoding="ascii").read())
                        except (OSError, ValueError):
                            expected_size = -1
                        if expected_size != size:
                            await ws.send_text(json.dumps({"type": "blob_err", "why": "size_mismatch"}))
                            continue
                        if actual > 0:
                            await ws.send_text(json.dumps({"type": "blob_err", "why": "offset", "size": actual}))
                            continue
                    actual = 0
                    with open(meta_path, "w", encoding="ascii") as meta:
                        meta.write(str(size))
                else:
                    try:
                        expected_size = int(open(meta_path, encoding="ascii").read())
                    except (OSError, ValueError):
                        expected_size = -1
                    if expected_size != size:
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "size_mismatch"}))
                        continue
                if offset != actual:
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "offset", "size": actual}))
                    continue
                if offset > 0 and _os.path.exists(_blob_path(bid)) and not _blob_expire_if_needed(bid):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "expired"}))
                    continue
                if upload is not None:
                    upload["f"].close()
                f = open(_os.path.join(BLOB_DIR, bid), "r+b" if offset else "wb")
                f.seek(offset)
                created_at = _os.stat(_blob_path(bid)).st_mtime if offset else time.time()
                upload = {
                    "id": bid,
                    "f": f,
                    "size": size,
                    "got": offset,
                    "acked": offset,
                    "created_at": created_at,
                    "recipient": recipient,
                    "cap": d.get("cap"),
                }
                if offset == size:
                    f.close()
                    await ws.send_text(json.dumps({"type": "blob_ok", "blob_id": bid, "size": size}))
                    upload = None

            elif t == "blob_stat":
                bid = d.get("blob_id", "")
                if not _ok_blob(bid):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "bad"}))
                    continue
                if not _blob_authorized(bid, kon_id, d.get("recipient"), d.get("cap"), role="sender"):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "forbidden"}))
                    continue
                razmer = _blob_size(bid)
                await ws.send_text(json.dumps({"type": "blob_stat", "blob_id": bid, "size": razmer}))

            elif t == "blob_get":
                bid = d.get("blob_id", "")
                if not _ok_blob(bid):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "bad"}))
                    continue
                if not _blob_authorized(bid, kon_id, d.get("recipient"), d.get("cap"), role="recipient"):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "forbidden"}))
                    continue
                path = _blob_path(bid)
                if not _blob_expire_if_needed(bid):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "missing"}))
                    continue
                try:
                    offset = int(d.get("offset", 0) or 0)
                    length = int(d.get("length", 0) or 0)
                except (TypeError, ValueError):
                    offset, length = -1, -1
                size = _blob_size(bid)
                if offset < 0 or offset > size or length < 0:
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "range", "size": size}))
                    continue
                with open(path, "rb") as f:
                    f.seek(offset)
                    chunk = f.read(length) if length > 0 else f.read()
                # Guard against races with expiry or an external deletion.
                if not chunk and size > 0 and offset < size:
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "missing"}))
                    continue
                await ws.send_bytes(chunk)
                next_offset = offset + len(chunk)
                if offset == 0:
                    downloads[bid] = 0
                if downloads.get(bid) == offset:
                    downloads[bid] = next_offset
                await ws.send_text(json.dumps({
                    "type": "blob_end", "blob_id": bid,
                    "size": size, "offset": next_offset,
                    "complete": next_offset >= size,
                }))

            elif t == "blob_done":
                bid = d.get("blob_id", "")
                if not _blob_authorized(bid, kon_id, d.get("recipient"), d.get("cap"), role="recipient"):
                    await ws.send_text(json.dumps({"type": "blob_err", "why": "forbidden"}))
                    continue
                if _ok_blob(bid):
                    final_size = _blob_size(bid)
                    try:
                        declared_size = int(d.get("size", 0) or 0)
                        meta_size = int(open(_blob_meta_path(bid), encoding="ascii").read())
                    except (OSError, TypeError, ValueError):
                        declared_size = meta_size = -1
                    # Client's explicit completion is on a new socket, so per-socket
                    # range history cannot be used here. Require the exact bound size
                    # and a complete on-disk object; acknowledge only after deletion.
                    if (final_size > 0 and declared_size == final_size == meta_size
                            and _os.path.getsize(_blob_path(bid)) == final_size):
                        try:
                            _os.remove(_blob_path(bid))
                            _os.remove(_blob_meta_path(bid))
                            with _db_lock:
                                _db.execute("DELETE FROM blob_ownership WHERE blob_id = ?", (bid,))
                                _db.commit()
                        except OSError:
                            await ws.send_text(json.dumps({"type": "blob_err", "why": "delete_failed"}))
                        else:
                            await ws.send_text(json.dumps({"type": "blob_done_ack", "blob_id": bid}))
                    else:
                        await ws.send_text(json.dumps({"type": "blob_err", "why": "incomplete"}))

    except WebSocketDisconnect:
        pass
    finally:
        if upload is not None:
            try:
                upload["f"].flush()
                upload["f"].close()
            except OSError:
                pass
            _blob_claim_expired(upload["id"], kon_id, upload["recipient"], upload["cap"])


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "module": "KON", "online": len(active)}


@app.get("/turn")
async def turn(token: str = "") -> dict:
    """Временные учётные данные для coturn.

    Пустой ответ (enabled=false), если секрета нет: приложение тогда молча
    остаётся на STUN, как жило раньше, — и звонки продолжают работать там,
    где и работали.
    """
    zapis = _tokens.get(token)
    if not zapis or zapis[1] < time.time():
        return JSONResponse({"enabled": False, "why": "auth"}, status_code=403)
    if not TURN_SECRET:
        return {"enabled": False}
    username = f"{int(time.time()) + TURN_TTL}:kon"
    digest = hmac.new(
        TURN_SECRET.encode("utf-8"), username.encode("utf-8"), hashlib.sha1
    ).digest()
    password = base64.b64encode(digest).decode("ascii")
    return {
        "enabled": True,
        "ttl": TURN_TTL,
        "username": username,
        "password": password,
        "uris": [
            f"turn:{TURN_HOST}:3478?transport=udp",
            f"turn:{TURN_HOST}:3478?transport=tcp",
            f"turns:{TURN_HOST}:5349?transport=tcp",
        ],
    }


@app.websocket("/ws/{kon_id}")
async def ws_endpoint(ws: WebSocket, kon_id: str) -> None:
    await ws.accept()
    # ---- АВТОРИЗАЦИЯ: докажи владение приватным ключом ----
    try:
        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(_ser.Encoding.Raw, _ser.PublicFormat.Raw)
        await ws.send_text(json.dumps({
            "type": "auth_need",
            "srv": base64.b64encode(pub).decode("ascii"),
        }))
        raw = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT)
        d = json.loads(raw)
        if d.get("type") != "auth":
            raise ValueError("первый пакет не auth")
        pk = base64.b64decode(d.get("pk", ""))
        if not _auth_proof(pk, priv, kon_id, d.get("proof", "")):
            await ws.send_text(json.dumps({"type": "auth_fail"}))
            await ws.close(code=1008)
            return
    except Exception:
        try:
            await ws.close(code=1008)
        except Exception:
            pass
        return
    token = secrets.token_hex(16)
    _tokens[token] = (kon_id, time.time() + TOKEN_TTL)
    # Чистим просроченные токены.
    for t in [t for t, (_, exp) in _tokens.items() if exp < time.time()]:
        _tokens.pop(t, None)
    await ws.send_text(json.dumps({"type": "auth_ok", "token": token}))
    old = active.get(kon_id)
    if old is not None:
        # Тот же человек подключился заново — старое соединение закрываем.
        try:
            await old.close(code=1013, reason="new connection")
        except Exception:
            pass
    active[kon_id] = ws
    try:
        await _flush(ws, kon_id)
        while True:
            raw = await ws.receive_text()
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            typ = data.get("type")

            if typ == "send":
                msg_id = data.get("msg_id")
                to = data.get("to")
                payload = data.get("payload")
                ephemeral = bool(data.get("ephemeral", False))
                # Открытая метка «это вызов»: содержимое зашифровано, но релею
                # видно, что будить надо звонком (Юрий, 01.12.2026).
                zvonok = bool(data.get("zvonok", False))
                # Открытая метка «вызов окончен/отменён»: релею видно, что
                # закрытому получателю надо послать push ОТМЕНЫ, чтобы нативный
                # рингтон гасился без пробуждения Flutter (Юрий, 04.12.2026).
                otmena = bool(data.get("otmena", False))
                # Публичный ключ отправителя: пробрасываем как есть, не проверяя.
                # Проверяет получатель — он сверяет ключ с KON-ID отправителя.
                pk = data.get("pk")
                if not isinstance(pk, str) or len(pk) > 128:
                    pk = None
                if not (isinstance(msg_id, str) and isinstance(to, str)
                        and isinstance(payload, str)):
                    continue
                if len(payload) > MAX_PAYLOAD:
                    continue
                if not _rate_ok(kon_id):
                    print(f"[limit] {kon_id}: слишком часто", flush=True)
                    continue
                peer = active.get(to)
                print(
                    f"[send] {kon_id} -> {to} online={peer is not None} "
                    f"ephemeral={ephemeral} zvonok={zvonok} len={len(payload)}",
                    flush=True,
                )
                if zvonok:
                    print(
                        f"[call] {kon_id} -> {to} получатель_на_связи={peer is not None}",
                        flush=True,
                    )
                accepted = ephemeral and not zvonok and not otmena
                if peer is not None:
                    try:
                        paket = {
                            "type": "packet",
                            "msg_id": msg_id,
                            "from": kon_id,
                            "payload": payload,
                        }
                        if pk:
                            paket["pk"] = pk
                        await peer.send_text(json.dumps(paket))
                        accepted = True
                    except Exception:
                        peer = None
                    # Подстраховка: пока нет ACK — пусть полежит в буфере,
                    # вдруг соединение оборвалось сразу после отправки.
                    # НО только для небольших пакетов. Куски файлов (сотни КБ)
                    # в базу не пишем: иначе на каждый кусок идёт запись 467 КБ,
                    # цикл сервера встаёт и канал обрывается (03.12.2026).
                    if not ephemeral and len(payload) <= 65536:
                        accepted = _save(msg_id, to, kon_id, payload, pk) or accepted
                    elif ephemeral:
                        accepted = True
                elif zvonok:
                    accepted = True  # ephemeral call invitation was handled and push scheduled
                    # Вызов, а получатель оффлайн: короткоживущий сигнал не
                    # буферизуем, но будим устройство звонком — иначе закрытый
                    # телефон молчит (Юрий, 01.12.2026). Повторы приглашения
                    # всплывают этот же путь — их редят в _budi_zvonkom.
                    _budi_zvonkom(to, kon_id)
                elif otmena:
                    # Отмена/отбой вызова, а получатель оффлайн: будим устройство
                    # push-ем ОТМЕНЫ (а не нового звонка). Сам сигнал буферизуем,
                    # чтобы Flutter дочитал его, когда поднимется (Юрий, 04.12.2026).
                    if not ephemeral:
                        accepted = _save(msg_id, to, kon_id, payload, pk)
                    asyncio.create_task(_send_push(
                        to, "SHALASH", "",
                        {"type": "call_cancel", "ot": kon_id, "t": str(int(time.time() * 1000))},
                    ))
                elif not ephemeral:
                    accepted = _save(msg_id, to, kon_id, payload, pk)
                    # Получатель оффлайн — будим его push-уведомлением.
                    asyncio.create_task(_send_push(
                        to,
                        "SHALASH",
                        "Новое сообщение",
                        {"type": "message"},
                    ))
                # Transport ACK means the relay has either handed the packet to
                # the connected peer or durably stored it. An ephemeral send with
                # no live recipient is intentionally best-effort and gets no ACK.
                if accepted and msg_id:
                    await ws.send_text(json.dumps({
                        "type": "send_ack",
                        "msg_id": msg_id,
                        "to": to,
                    }))

            elif typ == "ping":
                # Стук сердца: приложение проверяет, жив ли канал на самом деле.
                # Без него телефон, переключившийся с Wi-Fi на мобильную сеть,
                # думал, что связь есть, и звонки уходили в никуда.
                await ws.send_text('{"type":"pong"}')

            elif typ == "push_token":
                tok = data.get("token")
                if isinstance(tok, str) and tok:
                    _save_push_token(kon_id, tok)

            elif typ == "fcm_token":
                tok = data.get("token")
                if isinstance(tok, str) and tok:
                    _save_fcm_token(kon_id, tok)

            elif typ == "ack":
                msg_id = data.get("msg_id")
                if isinstance(msg_id, str):
                    _delete_for_recipient(msg_id, kon_id)

    except WebSocketDisconnect:
        pass
    finally:
        if active.get(kon_id) is ws:
            active.pop(kon_id, None)


_init()

_blob_chistka_cikl()
