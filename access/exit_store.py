"""Narrow adapter for the existing Nova checkout and its private Telegram bot."""
import json

try:
    from .exit_accounts import Accounts, AccessError, START_PREFIX
except ImportError:
    from exit_accounts import Accounts, AccessError, START_PREFIX


async def private_start(accounts, event, payload, now):
    if not event.is_private or not payload or not payload.startswith(START_PREFIX):
        return False
    from telethon import Button
    url = accounts.telegram_return(payload[len(START_PREFIX):], event.sender_id, now)
    if not url:
        await event.respond("Ссылка устарела. Начните вход заново в Exit.host.")
        return True
    await event.respond(
        "<b>Вход в Exit.host</b>\n\n"
        "Вернитесь в приложение на том устройстве, где начали вход. "
        "Если вы не запрашивали вход, ничего не нажимайте. Не пересылайте эту ссылку.",
        link_preview=False, parse_mode="html",
        buttons=[[Button.url("Вернуться в Exit.host", url)]])
    return True


def register(routes, db, guard, reply, clock):
    accounts = Accounts(db)

    @routes.post("/checkout/rub/exit/{service:room|device|edge}")
    async def exit_access(req):
        guard(req)
        if (req.query_string or req.headers.get("Origin") is not None or
                not req.content_length or req.content_length > 4096 or req.headers.get("Content-Encoding")):
            return reply({"error": "invalid"}, 400)
        try:
            packet = json.loads(await req.read())
            now = clock(req)
            service = req.match_info["service"]
            if service == "device":
                result = accounts.mobile(packet, now)
            elif service == "room":
                result = accounts.group(packet, now, accounts.publisher())
            else:
                result = accounts.edge(packet, now, accounts.nodes())
            return reply(result)
        except AccessError as exc:
            return reply({"error": exc.code}, exc.status)
        except (ValueError, RecursionError):
            return reply({"error": "invalid"}, 400)
