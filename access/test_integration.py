"""Optional integration checks against the linked Nova checkout (no Telegram messages)."""
import asyncio
import json
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from test_accounts import new_key, sign
from exit_accounts import DEVICE_CONTEXT, b64, digest

nova = Path(__file__).resolve().parents[2] / "Telegram"
if not (nova / "store" / "exit_store.py").is_file():
    raise unittest.SkipTest("The optional Nova storefront is not installed")
sys.path.insert(0,str(nova))
try:
    from aiohttp.test_utils import TestClient, TestServer
    from telethon import types
except ImportError as error:
    raise unittest.SkipTest("Install the storefront test dependencies") from error
from store.store_bot import StoreBot
from store.store_core import StoreDB
from store.store_web import make_app
from exit_room import Room, CALLBACK, invitation
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import time


class NovaIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = Path(tmp.name)
        self.cfg = {"STORE_OWNER_ID": 1, "STORE_BOT_TOKEN": "test", "STORE_UNLOCKER_RUB_PREVIEW": True}
        self.db = StoreDB(p/"accounts.sqlite",self.cfg)
        self.addCleanup(self.db.close)
        self.bot = StoreBot(self.db,self.cfg,print)
        self.web = TestClient(TestServer(make_app(self.db,self.cfg)))
        await self.web.start_server()
        self.addAsyncCleanup(self.web.close)
        self.state = {"chat": -10,"topic": 35,"message": 68}
        auth = Ed25519PrivateKey.generate()
        (p/"exit-room.key").write_bytes(auth.private_bytes_raw())
        (p/"exit-room.json").write_text(json.dumps(self.state))
        (p/"exit-publisher.json").write_text(json.dumps(dict(self.state,key=b64(auth.public_key().public_bytes_raw()))))
        self.room = Room(p,-10,{35:"exit-host"})
        self.device = new_key()

    async def post(self, service, content, status=200):
        r = await self.web.post("/checkout/rub/exit/"+service, json=content,headers={"Host":"nova.gratis"})
        self.assertEqual(r.status,status)
        self.assertEqual(r.headers.get("Cache-Control"),"no-store")
        return await r.json()

    async def mobile(self, action, **args):
        return await self.post("device",sign(self.device,DEVICE_CONTEXT,dict(args,action=action),int(time.time())))

    async def test_real_store_user_and_group_receipt(self):
        actor=1234567
        verifier=secrets.token_bytes(32)
        data=await self.mobile("begin",label="Android",challenge=b64(digest(verifier)))
        person=SimpleNamespace(first_name="Test",username="test_user",last_name=None)
        event=SimpleNamespace(is_private=True,sender_id=actor,get_sender=AsyncMock(return_value=person),
                              pattern_match=SimpleNamespace(group=lambda i:"exh_"+data["id"]),respond=AsyncMock())
        await self.bot._on_start(event)
        url=event.respond.await_args.kwargs["buttons"][0][0].url
        request,receipt=url.split("#")[1].split(".")
        args=dict(id=request,verifier=b64(verifier),receipt=receipt)
        self.assertEqual((await self.mobile("preview",**args))["account"],"@test_user")
        self.assertEqual((await self.mobile("bind",switch=False,**args))["tier"],"NONE")
        self.assertEqual(self.db.get_user(actor)["username"],"test_user")
        packet=self.room.sign(self.state,"claim",actor)
        self.assertEqual(await self.post("room",packet),{"count":1,"new":True})
        await self.post("room",packet,409)
        self.assertEqual((await self.mobile("status"))["tier"],"FREE")
        self.assertEqual(self.db.q("SELECT id FROM orders"),[])
        self.assertEqual(self.db.q("SELECT id FROM unlocker_orders"),[])
        catalog=await self.web.get("/checkout/rub/catalog",headers={"Host":"nova.gratis"})
        self.assertEqual(catalog.status,200)
        self.assertNotIn("exit.host",(await catalog.text()).lower())
        self.assertEqual([x["id"] for x in (await catalog.json())["products"]],["ai-unlocker"])
        await self.post("device", {"actor":actor,"action":"claim"},400)

    async def test_copy_and_wrong_topic_rejected(self):
        for field in ("message","chat","topic"):
            await self.post("room",self.room.sign(dict(self.state,**{field:90}),"claim",30),403)
        self.assertNotIn("vpn",invitation(68).lower())
        self.assertNotIn("мбит",invitation(68).lower())
        self.assertNotIn("скорост",invitation(68).lower())
        self.assertIn("https://exit.host/android", invitation(68))
        self.assertIn("до 5 устройств", invitation(68))
        self.assertNotIn("PAID", invitation(68))
        click=SimpleNamespace(data=CALLBACK,chat_id=-10,sender_id=30,message_id=66,
                              answer=AsyncMock(),get_input_sender=AsyncMock())
        self.room.request=AsyncMock()
        await self.room.click(click,AsyncMock())
        self.room.request.assert_not_awaited()
        self.assertEqual(self.db.q("SELECT * FROM exit_claims"),[])

    async def test_member_check_and_localized_feedback(self):
        click=SimpleNamespace(data=CALLBACK,chat_id=-10,sender_id=30,message_id=68,
                              answer=AsyncMock(),get_input_sender=AsyncMock(return_value=types.InputPeerSelf()))
        async def submit(state, action, actor):
            return await self.post("room",self.room.sign(state,action,actor))
        self.room.request=submit
        client=AsyncMock(return_value=SimpleNamespace(participant=SimpleNamespace(left=True)))
        await self.room.click(click,client)
        self.assertEqual(self.db.q("SELECT * FROM exit_claims"),[])
        self.room.last.clear()
        client.return_value=SimpleNamespace(participant=SimpleNamespace(left=False))
        await self.room.click(click,client)
        self.assertEqual(self.db.q1("SELECT actor FROM exit_claims")["actor"],30)
        self.assertIn("бессрочно",click.answer.await_args.args[0])
        self.assertTrue(click.answer.await_args.kwargs["alert"])
        self.room.updating.cancel()
        await asyncio.gather(self.room.updating,return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
