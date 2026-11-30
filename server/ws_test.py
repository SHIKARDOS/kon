"""Сквозной тест KON-ретранслятора через боевой wss://.

Проверяет:
  1) доставку онлайн (A -> B), поле from;
  2) ACK удаляет пакет — после переподключения B его не получает;
  3) оффлайн-буфер (B оффлайн -> пакет ждёт -> B при подключении получает).

Запуск на сервере: /opt/kon/venv/bin/python ws_test.py
"""
import asyncio
import json

import websockets

BASE = "wss://kon.shikardos.net/ws/"


async def recv_json(ws, timeout=5):
    raw = await asyncio.wait_for(ws.recv(), timeout=timeout)
    return json.loads(raw)


async def send_json(ws, data):
    await ws.send(json.dumps(data))


async def main():
    # 1) онлайн-доставка + ACK
    async with websockets.connect(BASE + "kon_test_b") as b:
        async with websockets.connect(BASE + "kon_test_a") as a:
            await send_json(a, {"type": "send", "msg_id": "m_online",
                                "to": "kon_test_b", "payload": "cipher-1",
                                "ephemeral": False})
            p = await recv_json(b)
            assert p["type"] == "packet", p
            assert p["msg_id"] == "m_online", p
            assert p["from"] == "kon_test_a", p
            await send_json(b, {"type": "ack", "msg_id": "m_online"})
    print("1. онлайн-доставка + ACK: OK")

    # 2) после ACK пакет стёрт — заново не приходит
    async with websockets.connect(BASE + "kon_test_b") as b2:
        try:
            extra = await recv_json(b2, timeout=2)
            raise AssertionError(f"ожидали тишину после ACK, пришло: {extra}")
        except asyncio.TimeoutError:
            pass
    print("2. ACK стёр пакет: OK")

    # 3) оффлайн-буфер
    async with websockets.connect(BASE + "kon_test_a") as a2:
        await send_json(a2, {"type": "send", "msg_id": "m_offline",
                             "to": "kon_test_b", "payload": "cipher-2",
                             "ephemeral": False})
        await asyncio.sleep(0.3)
    async with websockets.connect(BASE + "kon_test_b") as b3:
        p = await recv_json(b3)
        assert p["msg_id"] == "m_offline", p
        await send_json(b3, {"type": "ack", "msg_id": "m_offline"})
    print("3. оффлайн-буфер: OK")

    print("ALL_WS_TESTS_OK")


asyncio.run(main())
