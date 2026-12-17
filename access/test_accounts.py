"""Use the existing storefront database or a disposable in-memory adapter."""
import json
import secrets
import sqlite3
import threading
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from exit_accounts import (AccessError, Accounts, DEVICE_CONTEXT, EDGE_CONTEXT, LEASE_SECONDS,
                           MAX_DEVICES, MAX_ONLINE, ROOM_CONTEXT, TTL, b64, digest)


class DB:
    def __init__(self):
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.path = ":memory:"

    @contextmanager
    def tx(self):
        with self.lock:
            with self.conn:
                self.conn.execute("BEGIN IMMEDIATE")
                yield

    def x(self, query, args=()):
        return self.conn.execute(query, args)

    def q(self, query, args=()):
        return self.x(query, args).fetchall()

    def q1(self, query, args=()):
        return self.x(query, args).fetchone()

    def get_user(self, actor):
        return {"first_name": "Person " + str(actor)}


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def sign(key, section, data, ts):
    raw = json.dumps(dict(ts=ts,nonce=secrets.token_urlsafe(24),**data)).encode()
    if section == DEVICE_CONTEXT:
        sig = key.sign(section + raw, ec.ECDSA(hashes.SHA256()))
        return {"data": b64(raw), "sig": b64(sig), "key": b64(public(key))}
    return {"data": b64(raw), "sig": b64(key.sign(section + raw))}


class AccountsTest(unittest.TestCase):
    def setUp(self):
        self.db = DB()
        self.addCleanup(self.db.conn.close)
        self.service = Accounts(self.db)
        self.now = 1800000000
        self.room = ed25519.Ed25519PrivateKey.generate()
        self.place = {"chat": -10, "topic": 80, "message": 82}
        self.publisher = dict(self.place, key=b64(self.room.public_key().public_bytes_raw()))
        self.edge = ed25519.Ed25519PrivateKey.generate()
        self.nodes = {"east": b64(self.edge.public_key().public_bytes_raw())}

    def mobile(self, key, action, **args):
        return self.service.mobile(sign(key, DEVICE_CONTEXT, dict(args, action=action), self.now),self.now)

    def claim(self, actor, **changes):
        details = dict(self.place, actor=actor, action="claim")
        return self.service.group(sign(self.room, ROOM_CONTEXT, dict(details, **changes), self.now),
                                  self.now, self.publisher)

    def start(self, key, actor):
        verifier = secrets.token_bytes(32)
        view = self.mobile(key, "begin", label="Phone", challenge=b64(digest(verifier)))
        link = self.service.telegram_return(view["id"], actor, self.now)
        self.assertNotIn("?", link)
        self.assertEqual(link.split("#")[0], "https://exit.host/open")
        req, receipt = link.split("#")[1].split(".")
        return {"verifier": b64(verifier), "id": req, "receipt": receipt}

    def bind(self, actor):
        key = new_key()
        self.mobile(key, "bind", switch=False, **self.start(key, actor))
        return key

    def lease(self, key, ticket, action="acquire", node="east"):
        packet = sign(self.edge if node == "east" else self.west, EDGE_CONTEXT,
                      {"action": action,"ticket": ticket,"device": b64(digest(public(key)))}, self.now)
        return self.service.edge(dict(packet,node=node),self.now,self.nodes)

    def test_group_only_unique_actors_no_order(self):
        for field in ("message","chat","topic"):
            with self.assertRaisesRegex(AccessError,"origin"):
                self.claim(5,**{field: 1})
        self.assertEqual(self.claim(5),{"count":1,"new":True})
        self.assertEqual(self.claim(5),{"count":1,"new":False})
        with ThreadPoolExecutor(5) as pool:
            responses=list(pool.map(self.claim,[8]*10))
        self.assertEqual(sum(r["new"] for r in responses),1)
        self.assertEqual(self.db.q("SELECT * FROM exit_orders"),[])
        for actor in range(10,55):
            self.claim(actor)
        self.db.x("INSERT INTO exit_claims VALUES(?,?)",(-123,self.now))
        self.assertEqual(self.claim(5)["count"],47)
        with self.assertRaises(AccessError):
            self.claim(-124)

    def test_device_limit_is_per_account_and_restoration_uses_existing_slot(self):
        for actor in range(1, 8):
            self.assertTrue(self.claim(actor)["new"])
            keys = [self.bind(actor) for _ in range(5)]
            same = self.start(keys[-1], actor)
            self.assertFalse(self.mobile(keys[-1], "preview", **same)["replace"])
            restored = self.mobile(keys[-1], "bind", switch=False, **same)
            self.assertEqual([restored["limit"], len(restored["devices"])], [5, 5])
            self.assertEqual(sum(row["here"] for row in restored["devices"]), 1)
            self.assertTrue(self.mobile(keys[0], "status")["free"])
            self.now += 61
        self.assertEqual(self.claim(1)["count"], 7)
        self.assertEqual(len(self.db.q("SELECT * FROM exit_bindings")), 35)
        self.assertFalse(self.db.q("SELECT * FROM exit_slots"))

    def test_admission_has_no_pool_or_account_ceiling_and_keeps_device_ownership(self):
        self.assertIsNone(MAX_ONLINE)
        self.west = ed25519.Ed25519PrivateKey.generate()
        self.nodes["west"] = b64(self.west.public_key().public_bytes_raw())
        users = []
        for actor in range(1, 51):
            self.claim(actor)
            for i in range(MAX_DEVICES):
                users.append((self.bind(actor), secrets.token_urlsafe(24), "east" if i % 2 else "west"))
        with ThreadPoolExecutor(8) as pool:
            leases = list(pool.map(lambda p: self.lease(p[0], p[1], node=p[2])["ttl"], users))
        self.assertEqual(leases, [LEASE_SECONDS] * 250)
        self.assertEqual(self.db.q1("SELECT COUNT(*) AS n FROM exit_slots")["n"], 250)
        key, ticket, owner = users[-1]
        self.assertFalse(self.mobile(key, "status")["full"])
        self.assertEqual(self.lease(key, ticket, "probe", "east"), {"ttl": 0})
        with self.assertRaisesRegex(AccessError, "owned"):
            self.lease(key, ticket, "acquire", "east")
        self.lease(key, ticket, "release", "east")
        self.assertEqual(self.lease(key, ticket, "renew", owner)["ttl"], LEASE_SECONDS)
        self.now += LEASE_SECONDS + 1
        self.assertEqual(self.lease(key, ticket, "acquire", "east")["ttl"], LEASE_SECONDS)
        self.assertEqual(self.db.q1("SELECT COUNT(*) AS n FROM exit_slots")["n"], 1)

    @patch("exit_accounts.MAX_ONLINE", 40)
    def test_optional_ceiling_and_cross_node_release(self):
        limit = 40
        self.west = ed25519.Ed25519PrivateKey.generate()
        self.nodes["west"] = b64(self.west.public_key().public_bytes_raw())
        users = []
        for actor in range(1, limit + 2):
            self.claim(actor)
            users.append((self.bind(actor), secrets.token_urlsafe(24)))
        for index, pair in enumerate(users[:limit]):
            self.lease(*pair, node="east" if index % 2 == 0 else "west")
        for node in ("east", "west"):
            with self.assertRaisesRegex(AccessError, "full"):
                self.lease(*users[-1], node=node)
        self.lease(*users[0], "release", "west")
        self.lease(users[0][0], secrets.token_urlsafe(24), "release", "east")
        with self.assertRaisesRegex(AccessError, "full"):
            self.lease(*users[-1], "probe", "west")
        self.lease(*users[0], "release", "east")
        self.lease(*users[-1], node="west")
        self.assertEqual(len(self.db.q("SELECT * FROM exit_slots")), limit)
        self.assertEqual(self.claim(limit + 3)["count"], limit + 2)

    def test_duplicate_release_after_reconnect_preserves_new_reservation(self):
        self.claim(42)
        key = self.bind(42)
        old, fresh = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        self.lease(key, old)
        self.lease(key, old, "release")
        self.lease(key, fresh)
        self.lease(key, old, "release")
        self.assertEqual(len(self.db.q("SELECT * FROM exit_slots")), 1)
        self.lease(key, fresh, "renew")

    def test_private_callback_and_replay(self):
        key = new_key()
        data = self.start(key, 9)
        self.assertIsNone(self.service.telegram_return(data["id"], 10, self.now))
        for other, args in [(new_key(), data), (key,dict(data,verifier=b64(secrets.token_bytes(32)))),
                            (key,dict(data,receipt=secrets.token_urlsafe(24)))]:
            with self.assertRaisesRegex(AccessError,"expired"):
                self.mobile(other,"preview",**args)
        correct=self.mobile(key,"preview",**data)
        self.assertEqual(correct["account"],"Person 9")
        self.assertEqual(correct["tier"],"NONE")
        self.assertEqual(self.mobile(key,"bind",switch=False,**data)["tier"],"NONE")
        with self.assertRaisesRegex(AccessError,"expired"):
            self.mobile(key,"bind",switch=False,**data)
        with self.assertRaisesRegex(AccessError,"denied"):
            self.lease(key, secrets.token_urlsafe(24))
        self.claim(9)
        signed = sign(key,DEVICE_CONTEXT,{"action":"status"},self.now)
        self.assertEqual(self.service.mobile(signed,self.now)["tier"],"FREE")
        with self.assertRaisesRegex(AccessError,"replay"):
            self.service.mobile(signed,self.now)
        with self.assertRaisesRegex(AccessError,"proof"):
            self.service.mobile(dict(signed,key=b64(public(new_key()))), self.now)
        old = self.start(key,9)
        self.now += TTL
        with self.assertRaisesRegex(AccessError,"expired"):
            self.mobile(key,"preview",**old)

    def test_no_silent_replacement_or_foreign_removal(self):
        self.claim(1)
        keys = [self.bind(1) for _ in range(MAX_DEVICES)]
        victim = self.bind(2)
        other = self.mobile(victim,"status")["devices"][0]["id"]
        with self.assertRaises(AccessError):
            self.mobile(keys[0],"remove",target=other)
        key = new_key()
        data = self.start(key,1)
        view = self.mobile(key,"preview",**data)
        self.assertTrue(view["replace"])
        self.assertEqual(len(view["devices"]),5)
        with self.assertRaisesRegex(AccessError,"confirm"):
            self.mobile(key,"bind",switch=False,**data)
        old = self.mobile(keys[0],"status")
        handle=next(r["id"] for r in old["devices"] if r["here"])
        new=self.mobile(key,"bind",switch=False,target=handle,**data)
        self.assertEqual(len(new["devices"]),5)
        with self.assertRaisesRegex(AccessError,"unbound"):
            self.mobile(keys[0],"status")
        self.assertEqual(self.mobile(victim,"status")["account"],"Person 2")
        login = self.start(key,2)
        self.assertTrue(self.mobile(key,"preview",**login)["switch"])
        with self.assertRaisesRegex(AccessError,"confirm"):
            self.mobile(key,"bind",switch=False,**login)
        self.assertEqual(self.mobile(key,"bind",switch=True,**login)["tier"],"NONE")

    def test_concurrent_last_device(self):
        for _ in range(4):
            self.bind(1)
        left, right = new_key(), new_key()
        options = [(key,self.start(key,1)) for key in (left,right)]
        def finish(option):
            try:
                return self.mobile(option[0],"bind",switch=False,**option[1])["tier"]
            except AccessError as exc:
                return exc.code
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(finish,options),["NONE","changed"])
        self.assertEqual(len(self.service._devices(1,b"")),5)

    def test_paid_expiry_and_product_separation(self):
        free=self.bind(4)
        paid=self.bind(5)
        self.claim(4)
        for actor in (4,5):
            self.db.x("INSERT INTO exit_orders VALUES(?,?,?,0)",("order"+str(actor),actor,self.now+5))
        for key in (free,paid):
            self.assertEqual(self.mobile(key,"status")["tier"],"PAID")
        self.now+=5
        self.assertEqual(self.mobile(free,"status")["tier"],"FREE")
        self.assertEqual(self.mobile(paid,"status")["tier"],"NONE")
        self.assertEqual(self.mobile(paid,"status")["order"],"order5")

    @patch("exit_accounts.MAX_ONLINE", 40)
    def test_online_pool_and_expiry(self):
        limit = 40
        fixtures = []
        for n in range(limit+1):
            actor = 100 + n//5
            self.claim(actor)
            fixtures.append((self.bind(actor), secrets.token_urlsafe(24)))
        for pair in fixtures:
            self.assertEqual(self.lease(*pair,"probe"), {"ttl":0})
        self.assertEqual(self.db.q("SELECT * FROM exit_slots"), [])
        def run(pair):
            try:
                return self.lease(*pair)["ttl"]
            except AccessError as e:
                return e.code
        with ThreadPoolExecutor(8) as pool:
            result=list(pool.map(run, fixtures))
        self.assertEqual(result.count("full"),1)
        self.assertEqual(result.count(LEASE_SECONDS), limit)
        overflow = fixtures.pop(result.index("full"))
        self.assertTrue(self.mobile(overflow[0],"status")["full"])
        self.assertFalse(self.mobile(fixtures[0][0],"status")["full"])
        self.assertEqual(self.lease(*fixtures[0],"renew")["ttl"],LEASE_SECONDS)
        with self.assertRaisesRegex(AccessError,"owned"):
            self.lease(fixtures[0][0], secrets.token_urlsafe(24))
        self.lease(*fixtures[0],"release")
        self.assertEqual(run(overflow),LEASE_SECONDS)
        handle=next(d["id"] for d in self.mobile(overflow[0],"status")["devices"] if d["here"])
        self.mobile(overflow[0],"remove",target=handle)
        with self.assertRaisesRegex(AccessError,"denied"):
            self.lease(*overflow,"renew")
        self.now+=LEASE_SECONDS+1
        with self.assertRaisesRegex(AccessError,"lost"):
            self.lease(*fixtures[1],"renew")
        self.assertEqual(run(fixtures[0]),LEASE_SECONDS)


if __name__ == "__main__":
    unittest.main()
