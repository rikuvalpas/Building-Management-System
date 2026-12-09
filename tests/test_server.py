import json
import io
from pathlib import Path
import re
import tempfile
import unittest
from http.client import HTTPResponse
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
        with state.db:
            state.admin_change("user", {"email": "admin@example.test", "password": "test password 123", "admin": True}, None)
        self.server = SimpleNamespace(state=state, hosts={"user.test": "user", "admin.test": "admin"})
        self.admin = self.login("admin", "admin@example.test")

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
            return response.status, json.load(response), response.headers.get("Set-Cookie", "")

    def login(self, portal, email):
        code, _, cookie = self.request(portal, "/api/login", {"email": email, "password": "test password 123"})
        self.assertEqual(code, 200)
        self.assertIn("Secure", cookie)
        return cookie.split(";")[0]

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

    def test_scopes_protocols_and_widgets(self):
        ids = self.setup_assets()
        self.mutate("user", email="resident@example.test", password="test password 123")
        resident = next(user["id"] for user in self.admin_data()["users"] if user["email"].startswith("resident"))
        self.mutate("grant", user=resident, scope="entity", target=ids["apartment"], role="control")
        cookie = self.login("user", "resident@example.test")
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
        manager_cookie = self.login("user", "admin@example.test")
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
