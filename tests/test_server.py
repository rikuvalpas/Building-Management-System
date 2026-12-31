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

    def request(self, portal, path, body=None, *, cookie=None, token=None, origin=None, client=None):
        host = portal + ".test"
        headers = {"Host": host}
        if origin is not False:
            headers["Origin"] = origin or "https://" + host
        if client is not None:
            headers["X-BMS-Client"] = client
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

    def test_panasonic_room_temperature_widget_uses_selected_external_slot(self):
        asset = self.setup_assets()["panasonic"]
        user = self.create_user("room-widget")
        self.mutate("grant", user=user, scope="asset", target=asset, role="view")
        cookie = self.login("user", "room-widget")
        token = self.mutate("issue", asset=asset)["token"]
        report = {"boot_id": "0000000000000001", "change_mask": 7,
                  "state": [65, 42, 0, 0, 0, 0], "room_c": 20,
                  "clock_delay_s": 0, "clock_overdue": False,
                  "room_sensor_config": {"hosts": ["192.168.1.21", "192.168.1.22", "", ""],
                                         "reference": 1, "revision": 1},
                  "room_sensors": [{"slot": 1, "id": "a" * 12, "temperature_c": 22.5, "humidity_pct": 45},
                                   {"slot": 2, "id": "b" * 12, "temperature_c": 18.5, "humidity_pct": 42}]}

        def verify(sequence, expected):
            code, response = self.exchange(token, {**report, "sequence": sequence})
            self.assertEqual(code, 200, response)
            dashboard = self.request("user", "/api/data", cookie=cookie)[1]
            widget = next(item for item in dashboard["widgets"] if item["id"] == "room-temperature")
            selected = next(item for item in dashboard["assets"] if item["id"] == asset)
            self.assertEqual(selected["status"][widget["metric"]], expected)

        verify(1, 22.5)
        report["room_sensor_config"].update(reference=2, revision=2)
        verify(2, 18.5)
        report["room_sensors"][1].update(id="", temperature_c=None, humidity_pct=None)
        verify(3, None)
        report["room_sensor_config"].update(reference=0, revision=3)
        verify(4, None)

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
        original = {**preview["defaults"], "mode": "cheapest", "timezone": "Europe/Helsinki", "price_limit": None}
        report = {"boot_id": "0000000000000001", "sequence": 1, "change_mask": 7,
                  "state": [65, 42, 0, 0, 0, 0], "writable": True, "room_c": 20,
                  "clock_delay_s": 0, "clock_overdue": False,
                  "room_sensor_config": {"hosts": ["192.168.1.21", "", "", ""], "reference": 1,
                                         "revision": 1, "names": ["Room", "", "", ""]},
                  "room_sensors": [{"slot": 1, "id": "a" * 12, "temperature_c": 22.5, "humidity_pct": 45}],
                  "schedule": {"settings": original, "revision": revision, "desired": None, "minimum_active": False}}
        self.assertEqual(self.exchange(token, report), (200, {"change_mask": 0}))
        def display_hours():
            assets = self.request("user", "/api/data", cookie=cookie)[1]["assets"]
            return next(asset["status"]["cheapest_hours"] for asset in assets if asset["id"] == ids["panasonic"])

        self.assertEqual(display_hours(), original["hours"])
        self.server.state.adapters.clear()
        self.assertEqual(display_hours(), original["hours"])
        self.assertEqual(self.exchange(token, report), (200, {"change_mask": 0}))
        proposal = {**original, "mode": "timer", "start": "22:00", "stop": "06:00",
                    "weekdays": [0, 2], "minimum_c": 8.5, "minimum_sensors": ["lan1"]}
        self.assertEqual(self.request("user", path, {"revision": "0" * 32, "settings": proposal}, cookie=cookie)[0], 409)
        missing_source = {**proposal, "minimum_sensors": []}
        self.assertEqual(self.request("user", path, {"revision": revision, "settings": missing_source},
                                      cookie=cookie)[0], 400)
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
        self.assertIsNone(display_hours())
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
        sensor_ids = {sensor["id"] for sensor in initial["sensors"]}
        self.assertIn(source, sensor_ids)
        self.assertNotIn("indoor", sensor_ids)
        self.assertEqual(initial["settings"]["sensors"], [])
        self.assertEqual(self.request("user", path, {**initial["settings"], "temperature": True,
                                                     "sensors": ["indoor"]}, cookie=cookie)[0], 400)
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
        ids = self.setup_assets()
        resident = self.create_user("resident")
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
        configured = {**market_widget, "market": "FI", "display": "both", "show_current": False,
                      "cheapest": {"hours": 8}}
        self.assertEqual(save([{**configured, "cheapest": {"hours": True}}]), 400)
        linked = {**configured, "cheapest": {"asset": ids["panasonic"]}}
        self.assertEqual(save([linked]), 403)
        self.mutate("grant", user=resident, scope="asset", target=ids["panasonic"], role="view")
        self.assertEqual(save([linked]), 200)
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

    def test_gateway_invitation_is_scoped_and_commit_is_retryable(self):
        ids = self.setup_assets()
        first = ids["district"]
        prior_token = self.mutate("issue", asset=first)["token"]
        self.mutate("asset", name="second gateway", kind="district", entity=ids["building"])
        second = next(asset["id"] for asset in self.admin_data()["assets"] if asset["name"] == "second gateway")
        state = self.server.state
        admin_path = "/api/admin/gateway-pair-invite"
        pair_path = "/device/pair"

        def invite(asset):
            return self.request("admin", admin_path, {"asset_id": asset}, cookie=self.admin)[:2]

        def register(asset):
            return self.request("admin", "/api/admin/gateway-register", {"asset_id": asset}, cookie=self.admin)[:2]

        def request(code, token, operation="stage"):
            return {"profile": "rvd125-gateway-pair-v1", "operation": operation, "device_type": "rvd125-gateway",
                    "firmware_version": "1.11.0-dev", "code": code, "token": token}

        def redeem(body, client="192.0.2.20", bearer=None):
            return self.request("user", pair_path, body, origin=False, client=client, token=bearer)[:2]

        self.assertEqual(register(ids["panasonic"])[0], 404)
        self.assertEqual(invite(second)[0], 404)
        second_device = register(second)[1]["device_id"]
        self.assertEqual(register(second), (200, {"device_id": second_device}))
        status, initial = invite(first)
        self.assertEqual(status, 200, initial)
        first_invite = invite(first)[1]
        second_invite = invite(second)[1]
        self.assertRegex(first_invite["code"], r"^[A-Z2-7]{16}$")
        self.assertEqual(first_invite["expires_in_s"], 300)
        self.assertEqual(first_invite["exchange_url"], "https://user.test/device/exchange")
        new_token, second_token = "a" * 64, "b" * 64
        body = request(first_invite["code"], new_token)
        self.assertEqual(self.request("user", pair_path, body, origin=False)[0], 503)
        self.assertEqual(self.request("user", pair_path, body, client="192.0.2.20")[0], 403)
        self.assertEqual(redeem({**body, "firmware_version": "z" * 1024})[0], 413)
        self.assertEqual(redeem({**body, "asset_id": second})[0], 400)
        self.assertEqual(redeem(body, bearer=second_token)[0], 400)
        self.assertEqual(redeem(request(initial["code"], new_token))[0], 403)
        self.assertEqual(redeem({**body, "operation": "commit"})[0], 409)

        envelope = {"service": "rvd125-gateway-v3", "protocol_version": 3, "boot_id": 10}
        report = dict.fromkeys(protocol.REPORT_FIELDS)
        report["revision"] = 1
        self.assertEqual(self.exchange(prior_token, {**envelope, **report, "sequence": 1,
                                                    "change_mask": protocol.REPORT_ALL})[0], 200)
        relay = state.adapters[first].relay
        telemetry = relay.telemetry.copy()
        self.assertTrue(relay.online(time.monotonic()))
        status, staged = redeem(body)
        self.assertEqual(status, 200, staged)
        self.assertFalse(staged["paired"])
        self.assertEqual(staged["asset_id"], first)
        self.assertEqual(self.exchange(new_token, {"probe": True})[0], 401)
        self.assertEqual(self.exchange(prior_token, {"probe": True})[0], 200)
        self.assertEqual(redeem(request(second_invite["code"], new_token))[0], 409)
        second_body = request(second_invite["code"], second_token)
        self.assertEqual(redeem(second_body)[0], 200)
        self.assertEqual(redeem({**body, "token": second_token})[0], 409)
        committed = {**body, "operation": "commit"}
        status, result = redeem(committed, bearer=new_token)
        self.assertEqual(status, 200, result)
        self.assertTrue(result["paired"])
        self.assertEqual(relay.telemetry, telemetry)
        self.assertFalse(relay.online(time.monotonic()))
        self.assertEqual(redeem(committed), (200, result))
        self.assertEqual(self.exchange(prior_token, {"probe": True})[0], 401)
        probe = {"probe": True, "service": "rvd125-gateway-v3", "protocol_version": 3}
        self.assertEqual(self.exchange(new_token, probe)[1]["asset_id"], first)
        self.assertFalse(relay.online(time.monotonic()))
        self.assertEqual(self.exchange(new_token, {**envelope, "sequence": 2, "change_mask": 0})[0], 428)
        self.assertEqual(redeem({**second_body, "operation": "commit"})[1]["asset_id"], second)
        self.assertEqual(self.exchange(second_token, probe)[1]["asset_id"], second)
        self.assertEqual(self.exchange(new_token, {**envelope, **report, "sequence": 1,
                                                  "change_mask": protocol.REPORT_ALL})[0], 200)
        self.assertTrue(relay.online(time.monotonic()))
        self.assertEqual(self.mutate("reveal-device", asset=first)["token"], new_token)
        self.mutate("revoke-device", asset=first)
        self.assertEqual(redeem(committed)[0], 409)
        expired = invite(first)[1]
        with state.db:
            state.db.execute("UPDATE gateway_invites SET expires=0 WHERE asset=?", (first,))
        self.assertEqual(redeem(request(expired["code"], "c" * 64))[0], 403)

        for _ in range(30):
            self.assertEqual(redeem({}, client="192.0.2.55")[0], 400)
        self.assertEqual(redeem({}, client="192.0.2.55")[0], 429)
        self.assertEqual(redeem({}, client="192.0.2.56")[0], 400)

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
        self.mutate("asset", name="code gateway", kind="district", entity=ids["building"])
        code_id = next(asset["id"] for asset in self.admin_data()["assets"] if asset["name"] == "code gateway")
        status, invitation, _ = self.request("admin", path, {"site": ids["location"], "asset": code_id,
            "hostname": "code.heating.test", "use_invitation": True}, cookie=self.admin)
        self.assertEqual(status, 200, invitation)
        self.assertIn("code", invitation)
        self.assertNotIn("token", invitation)
        self.assertIsNone(state.one("SELECT token FROM devices WHERE asset_id=?", code_id)["token"])
        assigned = state.one("SELECT hostname,approved FROM lan_assignment WHERE asset=?", code_id)
        self.assertEqual((assigned["hostname"], assigned["approved"]), ("code.heating.test", 1))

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
        self.assertEqual(admin("create-ca", name="Automatic rollover CA")[0], 200)
        third = inventory()["authorities"][2]
        self.assertEqual(admin("rollover-start", asset=asset, ca=third["id"], panels=["panel-a", "panel-b"])[0], 200)
        rollover = {"profile": "rvd125-ca-rollover-v1"}
        # The normal device rate window has already been exercised above.
        with state.db:
            state.db.execute("DELETE FROM lan_rate")
        status, plan = exchange({**rollover, "operation": "status"})
        self.assertEqual(status, 200, plan)
        self.assertEqual(plan["state"], "distributing")
        manifest = json.loads(plan["manifest"])
        authority = x509.load_pem_x509_certificate(staged["ca_pem"].encode())
        authority.public_key().verify(base64.b64decode(plan["signature"]), plan["manifest"].encode(),
                                      ec.ECDSA(hashes.SHA256()))
        self.assertEqual(manifest["new_ca_sha256"], third["fingerprint"])
        self.assertEqual(manifest["old_ca_sha256"], staged["ca_sha256"])
        phase = {**rollover, "rollout_id": plan["rollout_id"]}
        next_request = {**phase, "operation": "enroll", "request_id": "4" * 32, "csr_pem": csr(hostname)}
        self.assertEqual(exchange(next_request)[0], 409)
        ready = {**phase, "operation": "panel-ready", "ca_sha256": third["fingerprint"]}
        self.assertEqual(exchange({**ready, "panel_id": "unlisted"})[0], 409)
        self.assertEqual(exchange({**ready, "panel_id": "panel-a"})[0], 200)
        self.assertEqual(exchange(next_request)[0], 409)
        self.assertEqual(exchange({**ready, "panel_id": "panel-b"})[0], 200)
        self.assertEqual(exchange({**rollover, "operation": "status"})[1]["state"], "authorized")
        legacy = {**request, "request_id": "5" * 32, "csr_pem": csr(hostname)}
        self.assertEqual(exchange(legacy)[0], 202)
        status, issued = exchange(next_request)
        self.assertEqual(status, 200, issued)
        self.assertEqual(issued["ca_sha256"], third["fingerprint"])
        installed = {**phase, "operation": "ack", "request_id": next_request["request_id"],
                     "leaf_sha256": issued["leaf_sha256"], "state": "installed"}
        self.assertEqual(exchange(installed), (200, {"accepted": True}))
        self.assertEqual(exchange(installed), (200, {"accepted": True}))
        self.assertEqual(exchange({**rollover, "operation": "status"})[1]["state"], "verifying")
        self.assertEqual(admin("ca-state", ca=replacement, state="retired")[0], 409)
        with state.db:
            state.db.execute("DELETE FROM lan_rate")
        connected = {**ready, "operation": "panel-connected"}
        self.assertEqual(exchange({**connected, "panel_id": "panel-a"})[0], 200)
        self.assertEqual(admin("ca-state", ca=replacement, state="retired")[0], 409)
        self.assertEqual(exchange({**connected, "panel_id": "panel-b"})[0], 200)
        self.assertEqual(exchange({**rollover, "operation": "status"})[1]["state"], "installed")
        self.assertEqual(admin("ca-state", ca=replacement, state="retired")[0], 200)

        self.mutate("revoke-device", asset=asset)
        self.assertEqual(exchange(renewal)[0], 401)

    def test_district_relay_passes_absolute_target_without_a_nominal(self):
        from modules.district.protocol import REPORT_ALL, REPORT_FIELDS, Relay

        relay = Relay(None, None)
        full = dict.fromkeys(REPORT_FIELDS)
        full.update(revision=7, writable=False)
        envelope = dict(service="rvd125-gateway-v3", protocol_version=3, boot_id=1)
        relay.exchange(dict(envelope, **full, sequence=1, change_mask=REPORT_ALL,
                            target_c=None, target_status="unset"), 1)
        code, queued = relay.enqueue({"revision": 7, "target_c": 22.5}, 2)
        self.assertEqual(code, 202)
        received = relay.exchange(dict(envelope, sequence=2, change_mask=0,
                                       target_c=None, target_status="unset"), 3)
        self.assertEqual(received["command"], {"id": queued["id"], "revision": 7, "target_c": 22.5})
        full.update(revision=8, ack=queued["id"], result="gateway accepted")
        relay.exchange(dict(envelope, **full, sequence=3, change_mask=REPORT_ALL,
                            target_c=22.5, target_status="nominal_unavailable"), 4)
        self.assertEqual(relay.status(4)["target_c"], 22.5)
        self.assertEqual(relay.status(4)["command"]["result"], "gateway accepted")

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

        def ble_setting(revision, enabled):
            return self.request("admin", "/api/admin/district-settings",
                                {"asset": ids["district"], "revision": revision, "ble_enabled": enabled},
                                cookie=self.admin)[:2]

        self.assertEqual(ble_setting(1, True)[0], 409)
        code, accepted = ble_setting(2, True)
        self.assertEqual(code, 202, accepted)
        _, response = self.exchange(token, {**envelope, "sequence": 5, "change_mask": 0})
        self.assertEqual(response["command"], {"id": accepted["id"], "revision": 2, "reduced": True, "ble_enabled": True})
        report.update(firmware_version="1.12.0", revision=3, writable=False, ble_enabled=True,
                      ack=accepted["id"], result="gateway accepted")
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 6,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        self.assertEqual(ble_setting(3, "false")[0], 400)
        code, accepted = ble_setting(3, False)
        self.assertEqual(code, 202, accepted)
        _, response = self.exchange(token, {**envelope, "sequence": 7, "change_mask": 0})
        self.assertEqual(response["command"], {"id": accepted["id"], "revision": 3, "ble_enabled": False})
        report.update(revision=4, ble_enabled=False, ack=accepted["id"])
        self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": 8,
                                               "change_mask": protocol.REPORT_ALL})[0], 200)
        status = self.admin_data()["district"][ids["district"]]
        self.assertFalse(status["ble_enabled"])
        self.assertTrue(status["reduced"])
        self.assertEqual(status["ble_sensors"], [])

        for revision, enabled in ((4, False), (5, True)):
            command = {"asset": ids["district"], "key": "reduced",
                       "value": {"revision": revision, "reduced": enabled}}
            code, accepted, _ = self.request("user", "/api/command", command, cookie=cookie)
            self.assertEqual(code, 202, accepted)
            queued = self.request("user", "/api/data", cookie=cookie)[1]["assets"][0]["status"]
            self.assertIs(queued["reduced"], not enabled)
            self.assertEqual(queued["command"]["result"], "queued")
            sequence = 9 + (revision - 4) * 2
            _, response = self.exchange(token, {**envelope, "sequence": sequence, "change_mask": 0})
            self.assertEqual(response["command"], {"id": accepted["id"], "revision": revision, "reduced": enabled})
            report.update(revision=revision + 1, reduced=enabled, ack=accepted["id"])
            self.assertEqual(self.exchange(token, {**envelope, **report, "sequence": sequence + 1,
                                                   "change_mask": protocol.REPORT_ALL})[0], 200)
            confirmed = self.request("user", "/api/data", cookie=cookie)[1]["assets"][0]["status"]
            self.assertIs(confirmed["reduced"], enabled)
            self.assertEqual(confirmed["command"]["result"], "gateway accepted")

        self.mutate("grant", user=resident, scope="asset", target=ids["district"], role="view")
        self.assertEqual(self.request("user", "/api/command", command, cookie=cookie)[0], 403)

    def test_district_ble_room_slot_lifecycle(self):
        ids = self.setup_assets()
        asset = ids["district"]
        token = self.mutate("issue", asset=asset)["token"]
        self.mutate("asset", name="other heating", kind="district", entity=ids["building"])
        other = next(item["id"] for item in self.admin_data()["assets"] if item["name"] == "other heating")
        other_token = self.mutate("issue", asset=other)["token"]
        address = "a0:b1:c2:d3:e4:f5"
        host = "blea0b1c2d3e4f5"
        revision = 7
        next_sequence = 1
        report = dict.fromkeys(protocol.REPORT_FIELDS)
        report.update(firmware_version="1.12.1", revision=revision, ble_enabled=True, reduced=False, writable=True,
                      feedback=False, source="local", stale_s=600, room_c=20, offset=0, nominal_c=21,
                      lan_sensor_support=True, ble_sensors=[{"address": address, "temperature_c": 23.5,
                                                           "humidity_pct": 47, "age_s": 3}],
                      lan_sensors=[{"slot": 1, "host": "192.168.1.4", "reachable": True,
                                    "temperature_c": 21, "humidity_pct": 40, "age_s": 2},
                                   {"slot": 2, "host": ""}])

        def exchange(credential=token, boot=1):
            nonlocal next_sequence
            payload = {**report, "service": "rvd125-gateway-v3", "protocol_version": 3, "boot_id": boot,
                       "sequence": next_sequence, "change_mask": protocol.REPORT_ALL}
            next_sequence += 1
            code, response = self.exchange(credential, payload)
            self.assertEqual(code, 200, response)
            return response

        def change(**values):
            return self.request("admin", "/api/admin/district-settings",
                                {"asset": asset, "revision": revision, **values}, cookie=self.admin)[:2]

        def ack(command, **telemetry):
            nonlocal revision
            revision += 1
            report.update(revision=revision, ack=command["id"], result="gateway accepted", **telemetry)
            exchange()

        exchange()
        self.mutate("district-ble-name", asset=asset, address=address, name="North room")
        self.assertFalse(self.admin_data()["district"][asset]["lan_sensors"][1]["host"])
        for invalid in ("bleA0b1c2d3e4f5", "blea0:b1:c2:d3:e4:f5", "8.8.8.8", "192.168.01.4"):
            self.assertEqual(change(sensor_slot=2, sensor_host=invalid)[0], 400)
        self.assertEqual(change(sensor_slot=True, sensor_host=host)[0], 400)
        self.assertEqual(change(sensor_slot=5, sensor_host=host)[0], 400)
        self.assertEqual(change(revision=6, sensor_slot=2, sensor_host=host)[0], 409)
        report["writable"] = False
        exchange()
        code, blocked = change(sensor_slot=2, sensor_host="192.168.1.20")
        self.assertEqual(code, 409)
        self.assertIn("PPS write access", blocked["error"])
        self.assertFalse(self.admin_data()["district"][asset]["configuration_writable"])
        report["writable"] = True
        exchange()
        code, queued_ip = change(sensor_slot=2, sensor_host="192.168.1.20")
        self.assertEqual(code, 202, queued_ip)
        self.assertEqual(exchange()["command"]["sensor_host"], "192.168.1.20")
        report.update(ack=queued_ip["id"], result="rejected")
        exchange()
        code, queued = change(sensor_slot=2, sensor_host=host)
        self.assertEqual(code, 202, queued)
        self.assertEqual(change(ble_enabled=False)[0], 409)
        self.assertEqual(exchange(other_token)["change_mask"], 0)
        wire = exchange()
        self.assertEqual(wire, {"protocol_version": 3, "target_supported": True, "change_mask": 1, "command":
                               {"id": queued["id"], "revision": 7, "sensor_slot": 2, "sensor_host": host}})
        report.update(ack=queued["id"], result="rejected")
        exchange()
        status = self.admin_data()["district"][asset]
        self.assertEqual(status["command"]["result"], "rejected")
        self.assertIn("v1.12.1 gateway build", status["command"]["error"])
        self.assertEqual(status["lan_sensors"][1]["host"], "")
        self.assertEqual(change(sensor_slot=2, sensor_host=host)[0], 202)
        command = exchange()["command"]
        slots = [report["lan_sensors"][0], {"slot": 2, "host": host, "temperature_c": 23.5,
                                           "humidity_pct": 47, "age_s": 3, "reachable": True}]
        ack(command, lan_sensors=slots)
        status = self.admin_data()["district"][asset]
        assigned = status["lan_sensors"][1]
        self.assertEqual((assigned["kind"], assigned["address"], assigned["name"], assigned["humidity_pct"]),
                         ("ble", address, "North room", 47))
        self.assertEqual(status["lan_sensors"][0]["kind"], "ip")
        self.assertEqual(status["source"], "local")
        self.assertEqual(change(source="lan2", stale_s=600)[0], 202)
        ack(exchange()["command"], source="lan2")
        self.assertEqual(change(sensor_slot=2, sensor_host="")[0], 409)
        self.assertEqual(change(feedback=True)[0], 202)
        ack(exchange()["command"], feedback=True, room_c=23.5, room_active=True)
        self.assertEqual(self.admin_data()["district"][asset]["room_c"], 23.5)
        report.update(lan_sensors=[slots[0], {**slots[1], "age_s": 601}], room_c=None, room_active=False)
        exchange()
        status = self.admin_data()["district"][asset]
        self.assertEqual(status["source"], "lan2")
        self.assertFalse(status["room_active"])
        self.assertFalse(status["lan_sensors"][1]["reachable"])
        self.assertEqual(status["lan_sensors"][1]["name"], "North room")
        self.assertEqual(change(ble_enabled=False)[0], 202)
        ack(exchange()["command"], ble_enabled=False)
        self.assertFalse(self.admin_data()["district"][asset]["ble_enabled"])
        # An external change and reboot can restore readings using the same saved slots.
        report.update(ble_enabled=True, lan_sensors=slots, room_c=23.5, room_active=True)
        exchange(boot=2)
        status = self.admin_data()["district"][asset]
        self.assertTrue(status["room_active"])
        self.assertTrue(status["ble_enabled"])
        self.assertEqual(status["source"], "lan2")
        self.assertEqual(status["lan_sensors"][0]["temperature_c"], 21)
        self.assertEqual(status["lan_sensors"][1]["temperature_c"], 23.5)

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
                  "state": [0x41, 42, 0, 0, 0, 0], "writable": True, "room_c": 20,
                  "clock_delay_s": 0, "clock_overdue": False}
        self.assertEqual(self.exchange(panasonic, report), (200, {"change_mask": 0}))
        self.assertEqual(self.exchange(sensor, {"energy_kwh": 12.4})[0], 200)
        _, data, _ = self.request("user", "/api/data", cookie=cookie)
        self.assertNotIn(ids["district"], {asset["id"] for asset in data["assets"]})
        pump_status = next(asset["status"] for asset in data["assets"] if asset["id"] == ids["panasonic"])
        self.assertIs(pump_status["power_on"], True)
        self.assertEqual(pump_status["set_c"], 21)
        mode_widget = next(widget for widget in data["widgets"] if widget["id"] == "heat-pump-operation-mode")
        self.assertEqual(pump_status[mode_widget["metric"]], "Heat")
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
