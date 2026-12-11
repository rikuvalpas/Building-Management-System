import json
import io
import hashlib
import hmac
import base64
from pathlib import Path
import re
import time
from unittest.mock import patch
import tempfile
import unittest
from http.client import HTTPResponse
from http.cookies import SimpleCookie

from altcha import Challenge, Payload, solve_challenge
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from bms.auth.access import Access, password_hash
from types import SimpleNamespace

from bms import server
from modules.district import protocol

ROOT = Path(__file__).resolve().parents[1]


class MemorySocket:
    def __init__(self, payload):
        self.payload = payload
        self.output = bytearray()

    def settimeout(self, seconds):
        pass

    def makefile(self, mode, *args):
        return io.BytesIO(self.payload if mode == "rb" else bytes(self.output))

    def sendall(self, data):
        self.output.extend(data)


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        database = root / "db.sqlite"
        widgets = root / "widgets"
        widgets.mkdir()
        (widgets / "energy.json").write_bytes((ROOT / "modules/energy/widgets.json").read_bytes())
        state = server.State(database, ROOT / "modules", widgets)
        self.addCleanup(state.db.close)
        self.addCleanup(state.market_executor.shutdown)
        access = Access(database, password_hash("test password 123"), "https://user.test",
                        "https://admin.test", Fernet.generate_key().decode())
        self.addCleanup(access.conn.close)
        access.conn.execute("PRAGMA foreign_keys=ON")
        state.device_cipher = access.cipher
        self.server = SimpleNamespace(state=state, access=access, hosts={"user.test": "user", "admin.test": "admin"})
        self.admin = self.login("admin")

    def request(self, portal, path, body=None, *, cookie=None, token=None, origin=None):
        host = portal + ".test"
        headers = {"Host": host, "Origin": origin or "https://" + host}
        if cookie:
            headers["Cookie"] = cookie
        if token:
            headers["Authorization"] = "Bearer " + token
        payload = b""
        method = "GET"
        if body is not None:
            method = "POST"
            payload = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Content-Length": str(len(payload))})
        wire = f"{method} {path} HTTP/1.0\r\n" + "".join(f"{key}: {value}\r\n" for key, value in headers.items())
        channel = MemorySocket(wire.encode() + b"\r\n" + payload)
        server.Handler(channel, ("127.0.0.1", 12345), self.server)
        response = HTTPResponse(MemorySocket(bytes(channel.output)))
        response.begin()
        with response:
            return response.status, json.load(response), response.headers.get_all("Set-Cookie", [])

    def sign_in(self, portal, username=None, password="test password 123"):
        status, challenge, _ = self.request(portal, "/access/login-challenge")
        self.assertEqual(status, 200, challenge)
        proof = Challenge.from_dict(challenge)
        data = {"password": password, "altcha": Payload(proof, solve_challenge(proof)).to_base64()}
        if username:
            data["username"] = username
        return self.request(portal, "/access/login", data)

    def session_cookie(self, headers, portal):
        self.assertTrue(headers)
        jar = SimpleCookie()
        for header in headers:
            self.assertIn("Secure", header)
            jar.load(header)
        key = server.COOKIES[portal]
        self.assertTrue(jar[key].value)
        return key + "=" + jar[key].value

    def login(self, portal, username=None, password="test password 123"):
        code, _, headers = self.sign_in(portal, username, password)
        self.assertEqual(code, 200)
        return self.session_cookie(headers, portal)

    def create_user(self, username):
        status, data, _ = self.request("admin", "/access/save-user",
                                       {"username": username, "password": "test password 123"}, cookie=self.admin)
        self.assertEqual(status, 200, data)
        return next(user["id"] for user in self.admin_data()["users"] if user["username"] == username)

    def mutate(self, action, **body):
        code, payload, _ = self.request("admin", "/api/admin/" + action, body, cookie=self.admin)
        self.assertEqual(code, 200, payload)
        return payload

    def admin_data(self):
        code, data, _ = self.request("admin", "/api/data", cookie=self.admin)
        self.assertEqual(code, 200)
        return data

    def setup_assets(self):
        parent = None
        result = {}
        for kind in ("organization", "location", "building", "apartment", "room"):
            self.mutate("entity", kind=kind, name=kind, parent=parent)
            parent = next(item["id"] for item in self.admin_data()["entities"] if item["kind"] == kind)
            result[kind] = parent
        for kind, space in (("district", "building"), ("panasonic", "room"), ("sensor", "room")):
            self.mutate("asset", name=kind, kind=kind, entity=result[space])
        result.update({asset["kind"]: asset["id"] for asset in self.admin_data()["assets"]})
        return result

    def exchange(self, token, body):
        return self.request("user", "/device/exchange", body, token=token)[:2]

    def test_entity_edit_and_safe_delete(self):
        ids = self.setup_assets()
        self.mutate("update-entity", id=ids["room"], kind="room", parent=ids["building"], name="Kitchen")
        room = next(item for item in self.admin_data()["entities"] if item["id"] == ids["room"])
        self.assertEqual((room["name"], room["parent_id"]), ("Kitchen", ids["building"]))
        user = self.create_user("resident")
        self.mutate("grant", user=user, scope="entity", target=ids["room"], role="view")

        for target in (ids["building"], ids["room"]):
            self.assertEqual(self.request("admin", "/api/admin/delete-entity", {"id": target},
                                          cookie=self.admin)[0], 409)
        self.assertEqual(self.request("admin", "/api/admin/update-entity",
                                      {"id": ids["location"], "kind": "location", "name": "Site",
                                       "parent": ids["location"]}, cookie=self.admin)[0], 400)
        self.assertEqual(self.request("admin", "/api/admin/update-entity",
                                      {"id": ids["building"], "kind": "zone", "name": "Zone",
                                       "parent": ids["location"]}, cookie=self.admin)[0], 409)
        for kind in ("panasonic", "sensor"):
            self.mutate("move", asset=ids[kind], entity=ids["building"])
        self.mutate("delete-entity", id=ids["room"])
        data = self.admin_data()
        self.assertFalse(any(item["id"] == ids["room"] for item in data["entities"]))
        self.assertFalse(any(item["scope_id"] == ids["room"] for item in data["grants"]))
        self.assertEqual(len(data["assets"]), 3)

    def test_captcha_mfa_and_recovery(self):
        user_id = self.create_user("resident.one")
        access = self.server.access
        seed = base64.b32encode(b"fixture-seed-for-auth").decode()
        with access.conn:
            access.settings(user_id, {"emails": ["resident@example.test"], "totp": seed, "email": True})
            access.conn.execute("INSERT INTO smtp VALUES(1,?)", (access.encrypt({"host": "fixture"}),))
        self.assertEqual(self.request("user", "/access/login",
                                      {"username": "resident.one", "password": "test password 123"})[0], 400)
        status, pending, headers = self.sign_in("user", "resident.one")
        self.assertEqual(status, 200)
        self.assertEqual(set(pending["methods"]), {"totp", "email"})
        cookie = self.session_cookie(headers, "pending")
        self.assertEqual(self.request("user", "/api/data", cookie=cookie)[0], 401)
        counter = int(time.time()) // 30
        digest = hmac.new(base64.b32decode(seed), counter.to_bytes(8, "big"), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff
        status, _, headers = self.request("user", "/access/verify", {"method": "totp", "code": f"{value % 1000000:06d}"},
                                          cookie=cookie)
        self.assertEqual(status, 200)
        active = self.session_cookie(headers, "user")
        self.assertEqual(self.request("user", "/api/account", cookie=active)[0], 200)
        code, options, _ = self.request("user", "/access/register-start", {"password": "test password 123"}, cookie=active)
        self.assertEqual(code, 200, options)
        self.assertEqual(options["publicKey"]["rp"]["id"], "user.test")
        _, _, headers = self.sign_in("user", "resident.one")
        pending_email = self.session_cookie(headers, "pending")
        with patch.object(access.mailer, "queue") as mail:
            self.assertEqual(self.request("user", "/access/email-send", {}, cookie=pending_email)[0], 200)
            self.assertEqual(mail.call_args.args[1], "resident@example.test")
            email_code = re.search(r"\b[0-9]{8}\b", mail.call_args.args[-1]).group()
            status, _, email_headers = self.request("user", "/access/verify", {"method": "email", "code": email_code},
                                                     cookie=pending_email)
            self.assertEqual(status, 200)
            self.session_cookie(email_headers, "user")
            self.assertEqual(self.request("user", "/access/recover-start", {"username": "resident.one"})[0], 200)
            recovery_code = re.search(r"\b[0-9]{8}\b", mail.call_args.args[-1]).group()
        self.assertEqual(self.request("user", "/access/recover-finish", {"username": "resident.one", "code": recovery_code,
                                                                         "password": "new fixture password"})[0], 200)
        self.assertEqual(self.request("user", "/api/account", cookie=active)[0], 401)
        self.assertEqual(self.sign_in("user", "resident.one", "new fixture password")[0], 200)

    def test_device_confirmed_panasonic_schedule_and_cache(self):
        ids = self.setup_assets()
        owner = self.create_user("operator")
        self.mutate("grant", user=owner, scope="asset", target=ids["panasonic"], role="view")
        cookie = self.login("user", "operator")
        path = "/api/schedule/" + ids["panasonic"]
        status, preview, _ = self.request("user", path, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(preview["defaults"]["mode"], "off")
        self.assertFalse(preview["can_edit"])
        self.assertEqual(self.request("user", path, {}, cookie=cookie)[0], 403)
        self.mutate("grant", user=owner, scope="asset", target=ids["panasonic"], role="control")
        token = self.mutate("issue", asset=ids["panasonic"])["token"]
        revision = "1" * 32
        original = {**preview["defaults"], "timezone": "Europe/Helsinki", "price_limit": None}
        report = {"boot_id": "0000000000000001", "sequence": 1, "change_mask": 7,
                  "state": [65, 42, 0, 0, 0, 0], "writable": True, "room_c": 20,
                  "clock_delay_s": 0, "clock_overdue": False,
                  "schedule": {"settings": original, "revision": revision, "desired": None, "minimum_active": False}}
        self.assertEqual(self.exchange(token, report), (200, {"change_mask": 0}))
        proposal = {**original, "mode": "timer", "start": "22:00", "stop": "06:00",
                    "weekdays": [0, 2], "minimum_c": 8.5}
        self.assertEqual(self.request("user", path, {"revision": "0" * 32, "settings": proposal}, cookie=cookie)[0], 409)
        status, queued, _ = self.request("user", path, {"revision": revision, "settings": proposal}, cookie=cookie)
        self.assertEqual(status, 202, queued)
        next_poll = {"boot_id": report["boot_id"], "sequence": 2, "change_mask": 0}
        self.assertEqual(self.exchange(token, next_poll), (200, {
            "schedule": {"id": queued["id"], "revision": revision, "settings": proposal}, "change_mask": 2}))
        self.assertEqual(self.request("user", path, cookie=cookie)[1]["settings"], original)
        ack = {**report["schedule"], "settings": proposal, "revision": "2" * 32,
               "ack": {"id": queued["id"], "result": "saved"}}
        self.assertEqual(self.exchange(token, {**next_poll, "sequence": 3, "change_mask": 2,
                                               "schedule": ack})[0], 200)
        confirmed = self.request("user", path, cookie=cookie)[1]
        self.assertEqual(confirmed["update"]["result"], "saved")
        self.assertEqual(confirmed["settings"], proposal)
        self.server.state.adapters.clear()
        offline = self.request("user", path, cookie=cookie)[1]
        self.assertFalse(offline["live"])
        self.assertFalse(offline["writable"])
        self.assertEqual(offline["settings"], proposal)

    def test_temperature_alerts_per_asset_and_account(self):
        ids = self.setup_assets()
        resident = self.create_user("resident")
        other = self.create_user("other")
        path = "/api/temperature-alerts/" + ids["panasonic"]
        for user in (resident, other):
            self.mutate("grant", user=user, scope="asset", target=ids["panasonic"], role="view")
        self.mutate("grant", user=resident, scope="asset", target=ids["sensor"], role="view")
        cookie = self.login("user", "resident")
        other_cookie = self.login("user", "other")
        initial = self.request("user", path, cookie=cookie)[1]
        source = "asset:" + ids["sensor"]
        self.assertIn(source, {sensor["id"] for sensor in initial["sensors"]})
        self.assertNotIn(source, {sensor["id"] for sensor in self.request("user", path, cookie=other_cookie)[1]["sensors"]})
        preferences = {**initial["settings"], "temperature": True, "sensors": [source]}
        self.assertEqual(self.request("user", path, preferences, cookie=other_cookie)[0], 400)
        self.assertEqual(self.request("user", path, preferences, cookie=cookie)[0], 200)
        sensor_token = self.mutate("issue", asset=ids["sensor"])["token"]
        self.assertEqual(self.exchange(sensor_token, {"room_c": 2})[0], 200)
        access = self.server.access
        with access.conn:
            access.settings(resident, {"emails": ["resident@example.test"]})
        monitor = self.server.state.temperature_alerts
        start = time.monotonic()
        with patch.object(access, "smtp", return_value={"fixture": True}), patch.object(access.mailer, "queue") as mail:
            monitor.check(access, start)
            self.assertEqual(self.request("user", path, cookie=cookie)[1]["active"], [])
            monitor.check(access, start + 61)
            active = self.request("user", path, cookie=cookie)[1]["active"]
            self.assertIn("2°C", active[0]["message"])
            mail.assert_called_once()
            self.assertEqual(mail.call_args.args[1], "resident@example.test")
            self.assertEqual(self.request("user", path, cookie=other_cookie)[1]["active"], [])
            self.assertEqual(self.exchange(sensor_token, {"room_c": 8})[0], 200)
            monitor.check(access, start + 72)
            self.assertEqual(self.request("user", path, cookie=cookie)[1]["active"], [])

    def test_named_market_widgets_and_layout_validation(self):
        self.create_user("resident")
        cookie = self.login("user", "resident")
        previous = self.request("user", "/api/data", cookie=cookie)[1]
        self.assertEqual(previous["assets"], [])
        market_widget = {"id": "spot", "widget": "market-electricity-price", "name": "Spot price",
                         "position": {"x": 3, "y": 2, "w": 6, "h": 3}}

        def save(layout, revision=None):
            return self.request("user", "/api/dashboard", {"layout": layout, "revision": revision},
                                cookie=cookie)[0]

        self.assertEqual(save([market_widget], previous["layout_revision"]), 200)
        self.assertEqual(save([market_widget], previous["layout_revision"]), 409)
        self.assertEqual(save([{**market_widget, "market": "unsupported"}]), 400)
        self.assertEqual(save([{**market_widget, "position": {"x": 10, "y": 0, "w": 4, "h": 1}}]), 400)
        self.assertEqual(save([market_widget, {**market_widget, "id": "overlap"}]), 400)
        self.assertEqual(save([{**market_widget, "market": "FI", "display": "unknown"}]), 400)
        configured = {**market_widget, "market": "FI", "display": "both", "show_current": False}
        with patch.object(server, "MarketPrices") as feed:
            feed.return_value.current.return_value = {"amount": -1.25, "status": "ready"}
            forecast = {"days": [{"date": "2026-12-09"}, {"date": "2026-12-10"}]}
            feed.return_value.view.return_value = forecast
            self.assertEqual(save([configured]), 200)
            dashboard = self.request("user", "/api/data", cookie=cookie)[1]
            self.assertEqual(dashboard["layout"], [configured])
            self.assertEqual(dashboard["prices"]["FI"]["amount"], -1.25)
            self.assertEqual(dashboard["prices"]["FI"]["forecast"]["days"], forecast["days"])
            feed.return_value.tick.assert_called_once()
            feed.return_value.view.assert_called_once_with("FI", native_only=True)
        self.assertEqual(save([{**market_widget, "widget": "room-temperature", "asset": "unknown"}]), 403)

    def test_widget_colors_and_separators(self):
        self.create_user("resident")
        cookie = self.login("user", "resident")
        room = {"id": "room", "widget": "room-temperature", "background_color": "#FFE1A0",
                "text_color": "#18355f", "position": {"x": 0, "y": 0, "w": 4, "h": 2}}
        horizontal = {"id": "horizontal", "widget": "horizontal-separator", "text_color": "#234567",
                      "position": {"x": 0, "y": 2, "w": 4, "h": 1}}
        vertical = {"id": "vertical", "widget": "vertical-separator", "position": {"x": 4, "y": 0, "w": 2, "h": 3}}

        def save(*items):
            return self.request("user", "/api/dashboard", {"layout": items}, cookie=cookie)[0]

        self.assertEqual(save(room, horizontal, vertical), 200)
        dashboard = self.request("user", "/api/data", cookie=cookie)[1]
        self.assertEqual(dashboard["layout"], [{**room, "background_color": "#ffe1a0"}, horizontal, vertical])
        self.assertEqual({widget["id"] for widget in dashboard["widgets"] if widget.get("source") == "separator"},
                         {"horizontal-separator", "vertical-separator"})
        self.assertEqual(save({**room, "text_color": "url(example)"}), 400)
        self.assertEqual(save({**horizontal, "asset": "example"}), 400)
        self.assertEqual(save({**vertical, "market": "FI"}), 400)
        self.assertEqual(save({**room, "background_color": "", "text_color": ""}), 200)
        restored = self.request("user", "/api/data", cookie=cookie)[1]["layout"][0]
        self.assertNotIn("background_color", restored)
        self.assertNotIn("text_color", restored)

    def test_admin_device_token_reveal_and_rotation(self):
        asset = self.setup_assets()["sensor"]
        body = {"asset": asset}
        first = self.mutate("issue", **body)
        data = self.admin_data()
        device = next(item for item in data["devices"] if item["asset_id"] == asset)
        self.assertTrue(device["revealable"])
        self.assertNotIn(first["token"], json.dumps(data))
        self.assertEqual(self.request("admin", "/api/admin/reveal-device", body)[0], 401)
        self.assertEqual(self.request("admin", "/api/admin/reveal-device", body, cookie=self.admin,
                                      origin="https://user.test")[0], 403)
        self.assertEqual(self.mutate("reveal-device", **body), first)

        state = self.server.state
        stored = state.one("SELECT encrypted_token FROM device_credentials WHERE device_id=?", device["id"])
        self.assertNotIn(first["token"], stored["encrypted_token"])
        with state.db:
            state.db.execute("DELETE FROM device_credentials WHERE device_id=?", (device["id"],))
        self.assertEqual(self.request("admin", "/api/admin/reveal-device", body, cookie=self.admin)[0], 409)
        self.assertEqual(self.exchange(first["token"], {"probe": True})[0], 200)

        second = self.mutate("issue", **body)
        self.assertNotEqual(first["token"], second["token"])
        self.assertEqual(self.exchange(first["token"], {"probe": True})[0], 401)
        self.assertEqual(self.mutate("reveal-device", **body), second)
        self.mutate("revoke-device", **body)
        self.assertEqual(self.request("admin", "/api/admin/reveal-device", body, cookie=self.admin)[0], 404)
        self.assertIsNone(state.one("SELECT * FROM device_credentials WHERE device_id=?", device["id"]))

    def test_simulator_accepts_legacy_offset_with_current_adapter(self):
        ids = self.setup_assets()
        user = self.create_user("sim-operator")
        asset = ids["district"]
        self.mutate("grant", user=user, scope="asset", target=asset, role="control")
        cookie = self.login("user", "sim-operator")
        token = self.mutate("issue", asset=asset)["token"]
        envelope = {"service": "rvd125-gateway-v3", "protocol_version": 3, "boot_id": 1}
        report = dict.fromkeys(protocol.REPORT_FIELDS)
        report.update(nominal_c=21, revision=0, offset=0, writable=True, reduced=False)
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 1,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        code, result, _ = self.request("user", "/api/command",
                                      {"asset": asset, "key": "offset", "value": 2}, cookie=cookie)
        self.assertEqual(code, 202, result)
        _, poll = self.exchange(token, {**envelope, "sequence": 2, "change_mask": 0})
        self.assertEqual(poll["command"], {"id": result["id"], "revision": 0, "offset": 2})
        report.update(revision=1, offset=2, ack=result["id"], result="gateway accepted")
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 3,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        status = self.request("user", "/api/data", cookie=cookie)[1]["assets"][0]["status"]
        self.assertEqual(status["set_c"], 22)
        self.assertEqual(status["command"]["result"], "gateway accepted")
        code, target, _ = self.request("user", "/api/command", {"asset": asset, "key": "temperature",
            "value": {"target_c": 21, "nominal_c": 21, "revision": 1}}, cookie=cookie)
        self.assertEqual(code, 202, target)
        _, poll = self.exchange(token, {**envelope, "sequence": 4, "change_mask": 0})
        self.assertEqual(poll["command"], {"id": target["id"], "revision": 1, "offset": 0})
        report.update(revision=2, offset=0, ack=target["id"])
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 5,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        status = self.request("user", "/api/data", cookie=cookie)[1]["assets"][0]["status"]
        self.assertEqual(status["set_c"], 21)
        self.assertEqual(status["command"]["result"], "gateway accepted")

    def test_admin_portal_authenticator_setup_rotation_and_disable(self):
        state = self.server.state
        path = "/api/admin/mfa/"
        user = self.create_user("resident-mfa")
        user_cookie = self.login("user", "resident-mfa")
        self.assertEqual(self.request("user", path + "status", {}, cookie=user_cookie)[0], 404)
        self.assertEqual(self.request("admin", path + "status", {}, cookie=self.admin,
                                      origin="https://user.test")[0], 403)
        self.assertEqual(self.request("admin", path + "status", {})[0], 401)

        def call(action, **body):
            return self.request("admin", path + action, body, cookie=self.admin)[:2]

        def code(seed, now):
            mac = hmac.digest(base64.b32decode(seed), (int(now) // 30).to_bytes(8, "big"), "sha1")
            start = mac[-1] & 15
            return f"{(int.from_bytes(mac[start:start+4], 'big') & 0x7fffffff) % 1000000:06d}"

        password = "test password 123"
        now = int(time.time())
        self.assertEqual(call("status"), (200, {"configured": False}))
        self.assertEqual(call("start", password="wrong")[0], 403)
        status, pending = call("start", password=password)
        self.assertEqual(status, 200, pending)
        initial = pending["seed"]
        replacement_session = self.login("admin")
        self.assertEqual(self.request("admin", path + "finish", {"code": code(initial, now)},
                                      cookie=replacement_session)[0], 409)
        self.assertEqual(call("finish", code=code(initial, now)), (200, {"configured": True}))
        self.assertEqual(call("status"), (200, {"configured": True}))
        self.assertEqual(call("start", password=password, current_code=code(initial, now))[0], 403)
        with patch("time.time", return_value=now + 60):
            status, pending = call("start", password=password, current_code=code(initial, now + 60))
            self.assertEqual(status, 200, pending)
            self.assertEqual(call("finish", code=code(pending["seed"], now + 60)), (200, {"configured": True}))
        with patch("time.time", return_value=now + 120):
            self.assertEqual(call("disable", password=password)[0], 400)
            new_code = code(pending["seed"], now + 120)
            self.assertEqual(self.request("admin", "/api/local-certificates/unlock", {"code": new_code},
                                          cookie=self.admin)[0], 200)
        with patch("time.time", return_value=now + 180):
            # Explicitly disabling a browser authenticator must not resurrect CLI enrollment.
            state.pki_admin_totp = initial
            self.assertEqual(call("disable", password=password, current_code=code(pending["seed"], now + 180)),
                             (200, {"configured": False}))
            self.assertEqual(call("status"), (200, {"configured": False}))
            self.assertEqual(self.request("admin", "/api/local-certificates/inventory", {}, cookie=self.admin)[0], 403)
            self.assertEqual(self.request("admin", "/api/local-certificates/unlock", {"code": code(initial, now + 180)},
                                          cookie=self.admin)[0], 403)

    def test_guided_gateway_setup_reuses_site_ca_and_device_token(self):
        ids = self.setup_assets()
        state = self.server.state
        state.local_pki.cipher = state.device_cipher
        session = self.admin.split("=", 1)[1]
        with state.db:
            state.db.execute("INSERT INTO lan_mfa VALUES(?,?,?)", (server.digest(session), "admin", int(time.time()) + 600))
        path = "/api/local-certificates/prepare"

        def prepare(asset, hostname):
            return self.request("admin", path, {"site": ids["location"], "asset": asset, "hostname": hostname},
                                cookie=self.admin)[:2]

        status, first = prepare(ids["district"], "first.heating.test")
        self.assertEqual(status, 200, first)
        self.assertEqual(first["exchange_url"], "https://user.test/device/exchange")
        self.assertRegex(first["token"], r"^[0-9a-f]{64}$")
        self.assertEqual(prepare(ids["district"], "first.heating.test"), (200, first))
        self.assertEqual(prepare(ids["district"], "changed.heating.test")[0], 409)
        self.mutate("asset", name="second gateway", kind="district", entity=ids["building"])
        second_id = next(asset["id"] for asset in self.admin_data()["assets"] if asset["name"] == "second gateway")
        self.assertEqual(prepare(second_id, "first.heating.test")[0], 409)
        self.assertIsNone(state.one("SELECT id FROM devices WHERE asset_id=?", second_id))
        code, second = prepare(second_id, "second.heating.test")
        self.assertEqual(code, 200, second)
        self.assertNotEqual(first["token"], second["token"])
        self.assertEqual(state.one("SELECT count(*) AS count FROM lan_ca")["count"], 1)
        assignments = state.rows("SELECT ca,approved FROM lan_assignment")
        self.assertEqual(len({item["ca"] for item in assignments}), 1)
        self.assertTrue(all(item["approved"] for item in assignments))

    def test_certificate_operator_is_limited_to_assigned_location(self):
        ids = self.setup_assets()
        self.mutate("entity", kind="location", parent=ids["organization"], name="Other location")
        other = next(entity["id"] for entity in self.admin_data()["entities"] if entity["name"] == "Other location")
        user = self.create_user("site-operator")
        cookie = self.login("user", "site-operator")
        state = self.server.state
        session = cookie.split("=", 1)[1]
        site = ids["location"]
        path = "/api/local-certificates/"
        with state.db:
            state.db.execute("INSERT INTO lan_operator VALUES(?,?)", (user, site))
            state.db.execute("INSERT INTO lan_mfa VALUES(?,?,?)", (server.digest(session), user, int(time.time()) + 600))
        code, inventory, _ = self.request("user", path + "inventory", {}, cookie=cookie)
        self.assertEqual(code, 200)
        self.assertEqual([location["id"] for location in inventory["sites"]], [site])
        self.assertEqual([asset["id"] for asset in inventory["assets"]], [ids["district"]])
        self.assertEqual(self.request("user", path + "create-ca", {"site": site, "name": "Denied"}, cookie=cookie)[0], 403)
        self.assertEqual(self.request("user", path + "approve", {"site": other, "asset": ids["district"], "enabled": True},
                                      cookie=cookie)[0], 403)
        with state.db:
            state.db.execute("DELETE FROM lan_operator WHERE account=?", (user,))
        self.assertEqual(self.request("user", path + "inventory", {}, cookie=cookie)[0], 403)

    def test_local_certificate_enrollment_and_usb_rollover(self):
        ids = self.setup_assets()
        asset, site = ids["district"], ids["location"]
        token = self.mutate("issue", asset=asset)["token"]
        unrelated = self.mutate("issue", asset=ids["panasonic"])["token"]
        state = self.server.state
        state.local_pki.cipher = state.device_cipher
        path = "/api/local-certificates/"
        proof = {"probe": True, "service": "rvd125-gateway-v3", "protocol_version": 3}
        self.assertEqual(self.exchange(token, {"probe": True})[0], 200)
        self.assertNotIn("hostname", self.exchange(token, proof)[1]["local_pki"])
        self.assertEqual(self.request("admin", path + "inventory", {}, cookie=self.admin)[0], 403)
        seed = base64.b32encode(b"fixture-administrator").decode()
        state.pki_admin_totp = seed
        counter = (int(time.time()) // 30).to_bytes(8, "big")
        mac = hmac.digest(base64.b32decode(seed), counter, "sha1")
        n = mac[-1] & 15
        code = f"{(int.from_bytes(mac[n:n+4], 'big') & 0x7fffffff) % 1000000:06d}"
        self.assertEqual(self.request("admin", path + "unlock", {"code": code}, cookie=self.admin,
                                      origin="https://user.test")[0], 403)
        self.assertEqual(self.request("admin", path + "unlock", {"code": code}, cookie=self.admin)[0], 200)
        self.assertEqual(self.request("admin", path + "unlock", {"code": code}, cookie=self.admin)[0], 403)

        def admin(action, **values):
            return self.request("admin", path + action, {"site": site, **values}, cookie=self.admin)[:2]

        def inventory():
            status, data = admin("inventory")
            self.assertEqual(status, 200, data)
            return data

        def csr(hostname):
            key = ec.generate_private_key(ec.SECP256R1())
            request = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).add_extension(
                x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False).sign(key, hashes.SHA256())
            return request.public_bytes(serialization.Encoding.PEM).decode()

        def exchange(body, credential=token):
            return self.request("user", "/device/local-pki", body, token=credential)[:2]

        hostname = "heating.site.example"
        self.assertEqual(admin("create-ca", name="Test site CA")[0], 200)
        ca = inventory()["authorities"][0]["id"]
        self.assertEqual(admin("assign", asset=asset, ca=ca, hostname=hostname)[0], 200)
        self.assertEqual(self.exchange(token, proof)[1]["local_pki"]["hostname"], hostname)
        request = {"profile": "rvd125-local-pki-v1", "operation": "enroll", "request_id": "1" * 32,
                   "csr_pem": csr(hostname)}
        self.assertEqual(exchange(request, unrelated)[0], 403)
        self.assertEqual(exchange(request, "f" * 64)[0], 401)
        self.assertEqual(exchange({**request, "csr_pem": "x" * 8200})[0], 413)
        self.assertEqual(exchange({**request, "asset": asset})[0], 400)
        self.assertEqual(exchange({**request, "csr_pem": csr("wrong.site.example")})[0], 400)
        self.assertEqual(exchange(request)[0], 202)
        self.assertEqual(exchange({**request, "csr_pem": csr(hostname)})[0], 409)
        self.assertEqual(admin("approve", asset=asset, enabled=True)[0], 200)
        status, bundle = exchange(request)
        self.assertEqual(status, 200, bundle)
        leaf = x509.load_pem_x509_certificate(bundle["leaf_pem"].encode())
        authority = x509.load_pem_x509_certificate(bundle["ca_pem"].encode())
        leaf.verify_directly_issued_by(authority)
        self.assertEqual(leaf.fingerprint(hashes.SHA256()).hex(), bundle["leaf_sha256"])
        self.assertEqual(exchange(request), (200, bundle))
        ack = {"profile": request["profile"], "operation": "ack", "request_id": request["request_id"],
               "state": "installed", "leaf_sha256": bundle["leaf_sha256"]}
        self.assertEqual(exchange(ack), (200, {"accepted": True}))
        self.assertEqual(exchange(ack), (200, {"accepted": True}))
        self.assertFalse(state.asset_status(state.find("assets", asset))["online"])
        automatic = {**request, "request_id": "3" * 32, "csr_pem": csr(hostname)}
        status, renewed = exchange(automatic)
        self.assertEqual(status, 200, renewed)
        self.assertEqual(renewed["ca_sha256"], bundle["ca_sha256"])
        self.assertNotEqual(renewed["leaf_sha256"], bundle["leaf_sha256"])
        self.assertNotIn("encrypted_key", json.dumps(inventory()))
        self.assertEqual(admin("create-ca", name="Replacement site CA")[0], 200)
        replacement = inventory()["authorities"][1]["id"]
        self.assertEqual(admin("switch", asset=asset, ca=replacement, panels_ready=True)[0], 200)
        self.assertEqual(admin("approve", asset=asset, enabled=True)[0], 200)
        renewal = {**request, "request_id": "2" * 32, "csr_pem": csr(hostname)}
        self.assertEqual(exchange(renewal)[0], 202)
        status, staged = admin("offline", asset=asset, request_id=renewal["request_id"], csr_pem=renewal["csr_pem"])
        self.assertEqual(status, 200, staged)
        self.assertNotEqual(bundle["ca_sha256"], staged["ca_sha256"])
        self.assertEqual(admin("confirm-usb", asset=asset, request_id=renewal["request_id"],
                               fingerprint=staged["leaf_sha256"])[0], 200)
        self.assertEqual(exchange(renewal), (200, staged))
        self.assertEqual(exchange(ack)[0], 409)
        self.assertEqual(admin("ca-state", ca=ca, state="retired")[0], 200)
        self.assertEqual(admin("ca-state", ca=replacement, state="active")[0], 200)
        self.mutate("revoke-device", asset=asset)
        self.assertEqual(exchange(renewal)[0], 401)

    def test_district_targets_and_ble_names(self):
        ids = self.setup_assets()
        resident = self.create_user("heating-user")
        self.mutate("grant", user=resident, scope="asset", target=ids["district"], role="control")
        cookie = self.login("user", "heating-user")
        token = self.mutate("issue", asset=ids["district"])["token"]
        address = "aa:bb:cc:01:02:03"
        report = dict.fromkeys(protocol.REPORT_FIELDS)
        report.update(nominal_c=21.5, revision=1, offset=2, writable=True, reduced=False, ble_enabled=True,
                      ble_sensors=[{"address": address, "temperature_c": 23.1, "humidity_pct": 45, "age_s": 3}])
        envelope = {"service": "rvd125-gateway-v3", "protocol_version": 3, "boot_id": 1}
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 1,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        name = {"asset": ids["district"], "address": address, "name": "Hallway"}
        self.assertEqual(self.request("user", "/api/admin/district-ble-name", name, cookie=cookie)[0], 404)
        self.mutate("district-ble-name", **name)
        state = self.request("user", "/api/data", cookie=cookie)[1]["assets"][0]["status"]
        self.assertEqual(state["set_c"], 22.5)
        self.assertEqual(state["ble_sensors"][0]["name"], "Hallway")
        asset = self.server.state.find("assets", ids["district"])
        relay = self.server.state.adapter(asset).relay
        self.assertEqual(relay.recent_ble(relay.seen + 597), [])
        self.assertEqual(relay.recent_ble(relay.seen + 4)[0]["age_s"], 7)

        def target(nominal, revision, value):
            return self.request("user", "/api/command", {"asset": ids["district"], "key": "temperature",
                "value": {"target_c": value, "nominal_c": nominal, "revision": revision}}, cookie=cookie)[0]

        self.assertEqual(target(21.5, 1, 22.25), 400)
        self.assertEqual(target(21, 1, 23), 409)
        self.assertEqual(target(21.5, 0, 23), 409)
        self.assertEqual(target(21.5, 1, 23), 202)
        nominal_mask = 1 << protocol.REPORT_FIELDS.index("nominal_c")
        self.assertEqual(self.exchange(token, {**envelope, "sequence": 2, "change_mask": nominal_mask,
                                               "nominal_c": 22})[1]["change_mask"], 0)
        self.assertEqual(relay.command["result"], "rejected")
        code, _, _ = self.request("admin", "/api/admin/district-settings",
                                  {"asset": ids["district"], "revision": 1, "reduced": True, "ble_enabled": False},
                                  cookie=self.admin)
        self.assertEqual(code, 202)
        _, response = self.exchange(token, {**envelope, "sequence": 3, "change_mask": 0})
        self.assertIs(response["command"]["reduced"], True)
        self.assertIs(response["command"]["ble_enabled"], False)
        report.update(nominal_c=22, revision=2, reduced=True, ble_enabled=False,
                      ack=response["command"]["id"], result="gateway accepted")
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 4,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        state = self.request("user", "/api/data", cookie=cookie)[1]["assets"][0]["status"]
        self.assertEqual((state["set_c"], state["ble_sensors"], state["writable"]), (None, [], False))
        self.assertEqual(target(22, 2, 23), 409)

    def test_scopes_protocols_and_widgets(self):
        ids = self.setup_assets()
        resident = self.create_user("resident")
        self.mutate("grant", user=resident, scope="entity", target=ids["apartment"], role="control")
        cookie = self.login("user", "resident")
        self.assertEqual(self.request("admin", "/api/data", cookie=cookie)[0], 401)
        self.assertEqual(self.request("user", "/api/dashboard", {"layout": []}, cookie=cookie,
                                      origin="https://other.test")[0], 403)
        district, panasonic, sensor = [self.mutate("issue", asset=ids[kind])["token"]
                                       for kind in ("district", "panasonic", "sensor")]
        self.assertRegex(district, re.compile("^[0-9a-f]{64}$"))
        envelope = {"service": "rvd125-gateway-v3", "protocol_version": 3}
        self.assertEqual(self.exchange(district, {"probe": True, **envelope})[1]["asset_id"], ids["district"])
        self.assertEqual(self.exchange(district, {**envelope, "boot_id": 1, "sequence": 1, "change_mask": 0})[0], 428)
        full = dict.fromkeys(protocol.REPORT_FIELDS)
        full.update(room_c=21.2, revision=1, nominal_c=22, offset=0, writable=True)
        self.assertEqual(self.exchange(district, {**envelope, **full, "boot_id": 1, "sequence": 2,
                                                   "change_mask": protocol.REPORT_ALL})[0], 200)
        self.assertEqual(self.exchange(panasonic, {"probe": True}), (200, {"paired": True}))
        report = {"boot_id": "0000000000000001", "sequence": 1, "change_mask": 7,
                  "state": [1, 42, 0, 0, 0, 0], "writable": True, "room_c": 20,
                  "clock_delay_s": 0, "clock_overdue": False}
        self.assertEqual(self.exchange(panasonic, report), (200, {"change_mask": 0}))
        self.assertEqual(self.exchange(sensor, {"energy_kwh": 12.4})[0], 200)
        _, data, _ = self.request("user", "/api/data", cookie=cookie)
        self.assertNotIn(ids["district"], {asset["id"] for asset in data["assets"]})
        pump_status = next(asset["status"] for asset in data["assets"] if asset["id"] == ids["panasonic"])
        self.assertIs(pump_status["power_on"], True)
        self.assertEqual(pump_status["set_c"], 21)
        self.assertEqual(self.request("user", "/api/command", {"asset": ids["district"], "key": "temperature", "value": {"target_c": 22.5, "nominal_c": 22, "revision": 1}},
                                      cookie=cookie)[0], 403)
        code, queued, _ = self.request("user", "/api/command",
                                      {"asset": ids["panasonic"], "key": "temperature", "value": 21.5}, cookie=cookie)
        self.assertEqual(code, 202, queued)
        self.assertEqual(self.exchange(panasonic, {**report, "sequence": 2})[1]["command"]["value"], 43)
        self.assertEqual(self.exchange(district, {**envelope, "boot_id": 1, "sequence": 3, "change_mask": 0})[1]["change_mask"], 0)
        ack = {"id": queued["id"], "result": "confirmed"}
        self.assertEqual(self.exchange(panasonic, {**report, "sequence": 3, "ack": ack})[0], 200)
        layout = [{"id": "card", "widget": "electricity-consumption", "asset": ids["sensor"]}]
        self.assertEqual(self.request("user", "/api/dashboard", {"layout": layout}, cookie=cookie)[0], 200)
        updated = self.request("user", "/api/data", cookie=cookie)[1]
        self.assertEqual(updated["layout"], layout)
        self.assertIn("electricity-consumption", {widget["id"] for widget in updated["widgets"]})
        self.assertEqual(next(asset["status"]["command"]["result"] for asset in updated["assets"]
                              if asset["id"] == ids["panasonic"]), "confirmed")
        manager = self.create_user("manager")
        self.mutate("grant", user=manager, scope="entity", target=ids["building"], role="control")
        manager_cookie = self.login("user", "manager")
        code, heat, _ = self.request("user", "/api/command",
                                     {"asset": ids["district"], "key": "temperature", "value": {"target_c": 22.5, "nominal_c": 22, "revision": 1}}, cookie=manager_cookie)
        self.assertEqual(code, 202, heat)
        district_poll = {**envelope, "boot_id": 1, "sequence": 4, "change_mask": 0}
        district_command = self.exchange(district, district_poll)[1]["command"]
        self.assertEqual((district_command["id"], district_command["offset"]), (heat["id"], 1))
        ack_mask = sum(1 << protocol.REPORT_FIELDS.index(key) for key in ("ack", "result"))
        self.assertEqual(self.exchange(district, {**district_poll, "sequence": 5, "change_mask": ack_mask,
                                                   "ack": heat["id"], "result": "gateway accepted"})[0], 200)
        manager_data = self.request("user", "/api/data", cookie=manager_cookie)[1]
        self.assertEqual(next(asset["status"]["command"]["result"] for asset in manager_data["assets"]
                              if asset["kind"] == "district"), "gateway accepted")
        self.mutate("revoke-device", asset=ids["sensor"])
        self.assertEqual(self.exchange(sensor, {"energy_kwh": 13})[0], 401)
        self.mutate("revoke-grant", user=resident, scope="entity", target=ids["apartment"])
        self.assertEqual(self.request("user", "/api/data", cookie=cookie)[1]["assets"], [])
        self.assertEqual(self.request("user", "/api/dashboard", {"layout": []}, cookie=cookie)[0], 200)
