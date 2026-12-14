"""Single editable Exit.host invitation for Nova's existing group bot."""
import asyncio
import base64
import json
import secrets
import time
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

CALLBACK = b"exit_claim_v1"
LABEL = "Получить FREE"
ROOM_CONTEXT = b"Exit.host group v1\n"
STORE_URL = "https://nova.gratis/store/api/exit/room"


def invitation(count):
    return (
        "<b>Exit.host</b>  ·  Выход есть.\n\n"
        "<b>FREE бессрочно</b>  ·  до 5 устройств на один аккаунт Telegram.\n\n"
        "1. Нажмите «Получить FREE» под этим сообщением.\n"
        "2. <a href=\"https://exit.host/android\">Скачайте Exit.host для Android</a>.\n"
        "3. В приложении выберите FREE и войдите через тот же аккаунт Telegram. "
        "Если уже вошли, просто вернитесь в приложение.\n\n"
        "После переустановки нажмите «У меня уже есть доступ». Никому не пересылайте личную ссылку для входа.\n\n"
        "Идёт тестирование. Если все места заняты, попробуйте подключиться чуть позже. "
        "Отзывы и вопросы оставляйте в этой теме.\n\n"
        "<b>Активаций FREE</b>  ·  " + f"{count:,}".replace(",", " ")
    )


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class Room:
    def __init__(self, base, chat, rooms, log=print):
        self.base, self.chat, self.rooms, self.log = Path(base), chat, rooms, log
        self.updating = None
        self.count = None
        self.active = set()
        self.last = {}

    def config(self):
        state = json.loads((self.base / "exit-room.json").read_bytes())
        if (state["chat"] != self.chat or self.rooms.get(state["topic"]) != "exit-host"
                or type(state["message"]) is not int or state["message"] <= 0):
            raise ValueError("Invalid Exit.host room")
        return {k: state[k] for k in ("chat", "topic", "message")}

    def sign(self, state, action, actor=None):
        data = dict(state, action=action, ts=int(time.time()), nonce=secrets.token_urlsafe(24))
        if actor is not None:
            data["actor"] = actor
        raw = json.dumps(data, separators=(",", ":")).encode("ascii")
        key = Ed25519PrivateKey.from_private_bytes((self.base / "exit-room.key").read_bytes())
        return {"data": encode(raw), "sig": encode(key.sign(ROOM_CONTEXT + raw))}

    async def request(self, state, action, actor=None):
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as http:
            response = await http.post(STORE_URL, json=self.sign(state, action, actor))
            response.raise_for_status()
            result = response.json()
        if type(result.get("count")) is not int or result["count"] < 0 or type(result.get("new")) is not bool:
            raise ValueError("Invalid receipt")
        return result

    def schedule(self, client):
        if self.updating is None or self.updating.done():
            self.updating = asyncio.create_task(self.refresh(client))

    async def refresh(self, client):
        from telethon import Button, errors
        for delay in (15, 60, 300):
            await asyncio.sleep(delay)
            try:
                state = self.config()
                count = (await self.request(state, "count"))["count"]
                if count != self.count:
                    try:
                        await client.edit_message(self.chat, state["message"], invitation(count),
                                                  parse_mode="html", link_preview=False,
                                                  buttons=[[Button.inline(LABEL, CALLBACK)]])
                    except errors.MessageNotModifiedError:
                        self.log("[Exit.host] Invitation count already current.")
                self.count = count
                if getattr(self, "pending", 0) <= count:
                    return
            except Exception as exc:
                self.log("[Exit.host] Counter update failed: " + type(exc).__name__)

    async def click(self, event, client):
        from telethon import errors, functions, types
        actor = event.sender_id
        if event.chat_id != self.chat or type(actor) is not int or actor <= 0:
            await event.answer("Откройте закреплённое сообщение в теме Exit.host.", alert=True)
            return
        now = time.monotonic()
        if actor in self.active or now - self.last.get(actor, -10) < 3 or len(self.active) >= 16:
            await event.answer("Подождите несколько секунд.")
            return
        if len(self.last) >= 1024:
            self.last = {k: v for k, v in self.last.items() if now - v < 3}
        self.last[actor] = now
        self.active.add(actor)
        try:
            state = self.config()
            if event.message_id != state["message"] or event.data != CALLBACK:
                text = "Откройте закреплённое сообщение в теме Exit.host."
            else:
                info = await asyncio.wait_for(client(functions.channels.GetParticipantRequest(
                    self.chat, await event.get_input_sender())), timeout=4)
                participant = info.participant
                if (isinstance(participant, types.ChannelParticipantLeft)
                        or getattr(participant, "left", False)):
                    text = "Сначала вступите в группу Nova."
                else:
                    result = await self.request(state, "claim", actor)
                    self.pending = max(getattr(self, "pending", 0), result["count"])
                    if self.pending != self.count:
                        self.schedule(client)
                    text = ("Готово! FREE закреплён за вашим Telegram бессрочно." if result["new"]
                            else "У вас уже есть бессрочный доступ FREE.")
                    text += " Если приложение открыто, вернитесь в Exit.host."
        except errors.UserNotParticipantError:
            text = "Сначала вступите в группу Nova."
        except Exception as exc:
            self.log("[Exit.host] Claim verification failed: " + type(exc).__name__)
            text = "Не удалось проверить доступ. Попробуйте ещё раз через минуту."
        finally:
            self.active.discard(actor)
        await event.answer(text, alert=True)
