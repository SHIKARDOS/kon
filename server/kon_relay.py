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
import sqlite3
import threading
import time
import urllib.request
from typing import Dict

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

app = FastAPI(title="SHIKARDOS KON Relay Server")

DB_PATH = "/opt/kon/kon_buffer.db"
TTL_SECONDS = 7 * 24 * 3600        # оффлайн-пакет живёт максимум 7 дней
MAX_PAYLOAD = 1024 * 1024        # 1 МБ на пакет: кусок вложения после base64

# RuStore Push. Токен сервиса — ТОЛЬКО из окружения, в код не пишем.
RUSTORE_PROJECT = os.environ.get("KON_RUSTORE_PROJECT", "aM7chwiQrJbcEwfTR5OgRj1jq1TwVUKp")
RUSTORE_TOKEN = os.environ.get("KON_RUSTORE_TOKEN", "")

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
        _db.commit()


def _save(msg_id: str, recipient: str, sender: str, payload: str, pk: str | None = None) -> None:
    with _db_lock:
        _db.execute(
            "INSERT OR IGNORE INTO queue "
            "(msg_id, recipient_id, sender_id, payload, created_at, pk) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (msg_id, recipient, sender, payload, int(time.time()), pk),
        )
        _db.commit()


def _delete(msg_id: str) -> None:
    with _db_lock:
        _db.execute("DELETE FROM queue WHERE msg_id = ?", (msg_id,))
        _db.commit()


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


def _send_push_sync(kon_id: str, title: str, body: str, data: dict) -> None:
    """Отправить push через RuStore. Молча: без токена/настройки — ничего."""
    token = _push_token(kon_id)
    if not token or not RUSTORE_TOKEN:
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
        urllib.request.urlopen(req, timeout=10).read()
    except Exception:
        pass


async def _send_push(kon_id: str, title: str, body: str, data: dict) -> None:
    """Не блокируем websocket-цикл сетью: шлём в отдельном потоке."""
    try:
        await asyncio.to_thread(_send_push_sync, kon_id, title, body, data)
    except Exception:
        pass


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "module": "KON", "online": len(active)}


@app.get("/turn")
async def turn() -> dict:
    """Временные учётные данные для coturn.

    Пустой ответ (enabled=false), если секрета нет: приложение тогда молча
    остаётся на STUN, как жило раньше, — и звонки продолжают работать там,
    где и работали.
    """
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
                peer = active.get(to)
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
                    except Exception:
                        peer = None
                    # Подстраховка: пока нет ACK — пусть полежит в буфере,
                    # вдруг соединение оборвалось сразу после отправки.
                    if not ephemeral:
                        _save(msg_id, to, kon_id, payload, pk)
                elif not ephemeral:
                    _save(msg_id, to, kon_id, payload, pk)
                    # Получатель оффлайн — будим его push-уведомлением.
                    asyncio.create_task(_send_push(
                        to,
                        "Bi KON",
                        "Новое сообщение",
                        {"type": "message", "from": kon_id},
                    ))

            elif typ == "ping":
                # Стук сердца: приложение проверяет, жив ли канал на самом деле.
                # Без него телефон, переключившийся с Wi-Fi на мобильную сеть,
                # думал, что связь есть, и звонки уходили в никуда.
                await ws.send_text('{"type":"pong"}')

            elif typ == "push_token":
                tok = data.get("token")
                if isinstance(tok, str) and tok:
                    _save_push_token(kon_id, tok)

            elif typ == "ack":
                msg_id = data.get("msg_id")
                if isinstance(msg_id, str):
                    _delete(msg_id)

    except WebSocketDisconnect:
        pass
    finally:
        if active.get(kon_id) is ws:
            active.pop(kon_id, None)


_init()
