"""Exit.host entitlements. Uses the storefront's existing Telegram actor and DB transaction."""
import base64
import hashlib
import hmac
import json
import re
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


START_PREFIX = "exh_"
TTL = 600
SKEW = 180
TOKEN = re.compile(r"[A-Za-z0-9_-]{32}")
DEVICE_CONTEXT = b"Exit.host Android v1\n"
ROOM_CONTEXT = b"Exit.host group v1\n"
EDGE_CONTEXT = b"Exit.host gateway v1\n"
MAX_DEVICES = 5
# No shared admission ceiling. A numeric override is used by capacity drills.
MAX_ONLINE = None
LEASE_SECONDS = 90


class AccessError(Exception):
    def __init__(self, code="invalid", status=400):
        super().__init__(code)
        self.code, self.status = code, status


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unpack(value, limit):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not re.fullmatch(r"[a-zA-Z0-9_-]+", value):
        raise AccessError()
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        raise AccessError() from None
    if b64(raw) != value:
        raise AccessError()
    return raw


def digest(value):
    return hashlib.sha256(value).digest()


def token(value):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise AccessError()
    return value


def actor_id(value):
    if type(value) is not int or not 0 < value < 2**52:
        raise AccessError()
    return value


def envelope(packet, context, now, authority=None):
    if not isinstance(packet, dict):
        raise AccessError()
    payload = unpack(packet.get("data"), 2048)
    signature = unpack(packet.get("sig"), 128)
    try:
        if authority is not None:
            public = authority
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, context + payload)
        else:
            public = unpack(packet.get("key"), 128)
            if len(public) != 91:
                raise AccessError()
            key = serialization.load_der_public_key(public)
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
                raise AccessError()
            if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != public:
                raise AccessError()
            key.verify(signature, context + payload, ec.ECDSA(hashes.SHA256()))
        data = json.loads(payload)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm, RecursionError):
        raise AccessError("proof", 403) from None
    if not isinstance(data, dict) or type(data.get("ts")) is not int or abs(now-data["ts"]) > SKEW:
        raise AccessError("clock", 401)
    token(data.get("nonce"))
    return digest(public), data


class Accounts:
    def __init__(self, db):
        self.db = db
        with db.tx():
            db.x("""CREATE TABLE IF NOT EXISTS exit_claims (
                actor INTEGER PRIMARY KEY, claimed_at INTEGER NOT NULL)""")
            db.x("""CREATE TABLE IF NOT EXISTS exit_bindings (
                device BLOB PRIMARY KEY, actor INTEGER NOT NULL, handle TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL, bound_at INTEGER NOT NULL)""")
            db.x("CREATE INDEX IF NOT EXISTS exit_actor ON exit_bindings(actor,bound_at)")
            db.x("""CREATE TABLE IF NOT EXISTS exit_requests (
                id TEXT PRIMARY KEY, device BLOB NOT NULL, challenge BLOB NOT NULL,
                created INTEGER NOT NULL, label TEXT NOT NULL, actor INTEGER, receipt BLOB, previous BLOB)""")
            db.x("CREATE INDEX IF NOT EXISTS exit_req_time ON exit_requests(created)")
            db.x("""CREATE TABLE IF NOT EXISTS exit_nonces (
                nonce BLOB PRIMARY KEY, expires INTEGER NOT NULL)""")
            db.x("CREATE INDEX IF NOT EXISTS exit_nonce_time ON exit_nonces(expires)")
            # Only a trusted, server-side Exit.host order adapter may populate this
            # table. No checkout or public write route is enabled during the pilot.
            db.x("""CREATE TABLE IF NOT EXISTS exit_orders (
                order_id TEXT PRIMARY KEY, actor INTEGER NOT NULL, expires INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0)""")
            db.x("CREATE INDEX IF NOT EXISTS exit_paid_actor ON exit_orders(actor,expires)")
            db.x("""CREATE TABLE IF NOT EXISTS exit_slots (
                device BLOB PRIMARY KEY, node BLOB NOT NULL, ticket TEXT NOT NULL, expires INTEGER NOT NULL)""")
            db.x("CREATE INDEX IF NOT EXISTS exit_expiry ON exit_slots(expires)")

    def _once(self, key, data, now):
        self.db.x("DELETE FROM exit_nonces WHERE expires<=?", (now,))
        fingerprint = digest(key + data["nonce"].encode("ascii"))
        if not self.db.x("INSERT OR IGNORE INTO exit_nonces VALUES(?,?)",
                         (fingerprint, data["ts"] + SKEW + 1)).rowcount:
            raise AccessError("replay", 409)

    def group(self, packet, now, publisher):
        key, data = envelope(packet, ROOM_CONTEXT, now, unpack(publisher["key"], 43))
        if any(type(data.get(k)) is not int or data[k] != publisher[k] for k in ("chat", "topic", "message")):
            raise AccessError("origin", 403)
        with self.db.tx():
            self._once(key, data, now)
            fresh = False
            if data.get("action") == "claim":
                actor = actor_id(data.get("actor"))
                fresh = bool(self.db.x("INSERT OR IGNORE INTO exit_claims VALUES(?,?)", (actor, now)).rowcount)
            elif data.get("action") != "count":
                raise AccessError()
            # Operator field checks may briefly use a negative, non-Telegram
            # principal. Only real accounts belong in the public counter.
            count = self.db.q1("SELECT COUNT(*) AS n FROM exit_claims WHERE actor>0")["n"]
            return {"new": fresh, "count": count}

    def _devices(self, actor, key):
        return [{"id": row["handle"], "name": row["label"], "since": row["bound_at"],
                 "here": row["device"] == key} for row in self.db.q(
                     "SELECT * FROM exit_bindings WHERE actor=? ORDER BY bound_at,handle", (actor,))]

    def _view(self, actor, now, key):
        user = self.db.get_user(actor) or {}
        handle = user.get("username") or ""
        name = "@" + handle if re.fullmatch(r"[A-Za-z0-9_]{1,32}", handle) else user.get("first_name") or "Telegram"
        name = "".join(c for c in name if c.isprintable())[:42]
        free = bool(self.db.q1("SELECT 1 FROM exit_claims WHERE actor=?", (actor,)))
        order = self.db.q1("""SELECT order_id, expires, revoked FROM exit_orders
            WHERE actor=? ORDER BY revoked, expires DESC LIMIT 1""", (actor,))
        until = order["expires"] if order and not order["revoked"] else 0
        return {"account": name, "free": free, "paid_until": until, "devices": self._devices(actor,key),
                "limit": MAX_DEVICES, "full": self._full(key, now),
                "tier": "PAID" if until > now else "FREE" if free else "NONE",
                "order": order["order_id"] if order else ""}

    def _roster(self, actor):
        ids = self.db.q("SELECT handle FROM exit_bindings WHERE actor=? ORDER BY handle", (actor,))
        return digest("".join(row["handle"] for row in ids).encode("ascii"))

    def _full(self, key, now):
        if MAX_ONLINE is None:
            return False
        return self.db.q1("SELECT COUNT(*) AS n FROM exit_slots WHERE expires>? AND device<>?",
                          (now, key))["n"] >= MAX_ONLINE

    def telegram_return(self, request_id, actor, now):
        """Only for the verified storefront bot's private /start event."""
        actor_id(actor)
        if not isinstance(request_id, str) or not TOKEN.fullmatch(request_id):
            return None
        receipt = secrets.token_urlsafe(24)
        with self.db.tx():
            changed = self.db.x("""UPDATE exit_requests SET actor=?, receipt=?, previous=?
                WHERE id=? AND created>? AND (actor IS NULL OR actor=?)""",
                (actor, digest(receipt.encode("ascii")), self._roster(actor), request_id, now-TTL, actor))
            if not changed.rowcount:
                return None
        # A URL fragment never reaches the website. Only this verified Telegram
        # conversation receives it. Opening /start alone cannot approve a device.
        return "https://exit.host/open#" + request_id + "." + receipt

    def mobile(self, packet, now):
        key, data = envelope(packet, DEVICE_CONTEXT, now)
        action = data.get("action")
        with self.db.tx():
            self._once(key, data, now)
            self.db.x("DELETE FROM exit_requests WHERE created<=?", (now - TTL,))
            if action == "begin":
                challenge = unpack(data.get("challenge"), 43)
                if len(challenge) != 32:
                    raise AccessError()
                counts = self.db.q1("""SELECT COUNT(*) AS total,COALESCE(SUM(device=?),0) AS own
                    FROM exit_requests WHERE created>?""", (key, now-60))
                if counts["total"] >= 120 or counts["own"] >= 5:
                    raise AccessError("busy", 429)
                label = data.get("label")
                if not isinstance(label, str) or not re.fullmatch(r"[a-zA-Z0-9 ._()+-]{1,40}", label) or not label.strip():
                    label = "Android"
                request_id = secrets.token_urlsafe(24)
                self.db.x("INSERT INTO exit_requests(id,device,challenge,created,label) VALUES(?,?,?,?,?)",
                          (request_id, key, challenge, now, label))
                return {"id": request_id, "expires": now+TTL}
            current = self.db.q1("SELECT actor FROM exit_bindings WHERE device=?", (key,))
            if action in ("status", "remove"):
                if not current:
                    raise AccessError("unbound", 404)
                if action == "remove":
                    self._remove(current["actor"], token(data.get("target")))
                    if not self.db.q1("SELECT 1 FROM exit_bindings WHERE device=?", (key,)):
                        return {"tier": "UNBOUND"}
                return self._view(current["actor"], now, key)
            if action not in ("preview", "bind"):
                raise AccessError()
            request_id = token(data.get("id"))
            receipt = digest(token(data.get("receipt")).encode("ascii"))
            verifier = unpack(data.get("verifier"), 43)
            row = self.db.q1("SELECT * FROM exit_requests WHERE id=? AND device=?", (request_id, key))
            if (not row or not row["receipt"] or len(verifier) != 32 or
                    not hmac.compare_digest(row["receipt"], receipt) or
                    not hmac.compare_digest(row["challenge"], digest(verifier))):
                raise AccessError("expired", 410)
            actor = row["actor"]
            if self._roster(actor) != row["previous"]:
                raise AccessError("changed", 409)
            same = current and current["actor"] == actor
            replace = not same and len(self._devices(actor, key)) >= MAX_DEVICES
            switch = current is not None and current["actor"] != actor
            if action == "preview":
                return {**self._view(actor, now, key), "replace": replace, "switch": switch}
            target = data.get("target", "")
            if bool(target) != replace or data.get("switch") is not switch:
                raise AccessError("confirm", 409)
            if replace:
                self._remove(actor, token(target))
            if switch:
                self.db.x("DELETE FROM exit_bindings WHERE device=?", (key,))
            if not same:
                self.db.x("INSERT INTO exit_bindings VALUES(?,?,?,?,?)",
                          (key, actor, secrets.token_urlsafe(24), row["label"], now))
            self.db.x("DELETE FROM exit_requests WHERE device=?", (key,))
            return self._view(actor, now, key)

    def _remove(self, actor, handle):
        if not self.db.x("DELETE FROM exit_bindings WHERE actor=? AND handle=?", (actor, handle)).rowcount:
            raise AccessError("changed", 409)

    def edge(self, packet, now, nodes):
        node = packet.get("node") if isinstance(packet, dict) else None
        if not isinstance(node, str) or node not in nodes:
            raise AccessError("node", 403)
        sender, data = envelope(packet, EDGE_CONTEXT, now, unpack(nodes[node], 43))
        key = unpack(data.get("device"), 43)
        ticket = token(data.get("ticket"))
        action = data.get("action")
        if len(key) != 32 or action not in ("probe", "acquire", "renew", "release"):
            raise AccessError()
        with self.db.tx():
            self._once(sender, data, now)
            self.db.x("DELETE FROM exit_slots WHERE expires<=?", (now,))
            if action == "release":
                self.db.x("DELETE FROM exit_slots WHERE device=? AND node=? AND ticket=?", (key,sender,ticket))
                return {"ttl": 0}
            row = self.db.q1("""SELECT 1 FROM exit_bindings b JOIN exit_claims f ON b.actor=f.actor
                WHERE b.device=?""", (key,))
            if not row:
                raise AccessError("denied", 403)
            if action == "probe":
                if self._full(key, now):
                    raise AccessError("full", 429)
                return {"ttl": 0}
            slot = self.db.q1("SELECT * FROM exit_slots WHERE device=?", (key,))
            if slot and (slot["node"] != sender or slot["ticket"] != ticket):
                raise AccessError("owned", 409)
            if not slot:
                if action != "acquire":
                    raise AccessError("lost", 409)
                if self._full(key, now):
                    raise AccessError("full", 429)
            self.db.x("""INSERT INTO exit_slots VALUES(?,?,?,?) ON CONFLICT(device)
                DO UPDATE SET expires=excluded.expires""", (key, sender, ticket, now + LEASE_SECONDS))
            return {"ttl": LEASE_SECONDS}

    def nodes(self):
        try:
            nodes = json.loads(Path(self.db.path).with_name("exit-gateways.json").read_bytes())
            if not isinstance(nodes, dict):
                raise ValueError()
            return nodes
        except (OSError, ValueError) as exc:
            raise AccessError("offline", 503) from exc

    def publisher(self):
        try:
            publisher = json.loads(Path(self.db.path).with_name("exit-publisher.json").read_bytes())
            if (not isinstance(publisher, dict) or any(type(publisher.get(k)) is not int or not publisher[k]
                    for k in ("chat", "topic", "message")) or len(unpack(publisher.get("key"), 43)) != 32):
                raise ValueError()
            return publisher
        except (OSError, ValueError, AccessError) as exc:
            raise AccessError("offline", 503) from exc
