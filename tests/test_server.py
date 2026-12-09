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
from cryptography.fernet import Fernet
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
        access = Access(database, password_hash("test password 123"), "https://user.test",
                        "https://admin.test", Fernet.generate_key().decode())
        self.addCleanup(access.conn.close)
        access.conn.execute("PRAGMA foreign_keys=ON")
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
        full.update(room_c=21.2, revision=1, nominal_c=22, writable=True)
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
        self.assertEqual(self.request("user", "/api/command", {"asset": ids["district"], "key": "offset", "value": 1},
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
                                     {"asset": ids["district"], "key": "offset", "value": 1}, cookie=manager_cookie)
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
