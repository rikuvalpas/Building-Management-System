#!/usr/bin/env python3
"""Building management service behind an HTTPS reverse proxy."""
import argparse
import base64
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import getpass
from datetime import datetime, timezone
import hashlib
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
from ipaddress import ip_address
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from urllib.parse import urlsplit

if __package__:
    from .auth.market_prices import MARKETS, MarketPrices
    from .temperature_alerts import TemperatureAlerts
    from .local_pki import LocalPki, PkiError, PATH as LOCAL_PKI_PATH, MAX_BODY as LOCAL_PKI_MAX, SCHEMA as PKI_SCHEMA
    from .pki_portal import CertificatePortal
    from .ca_rollover import AutoRollover, ROLLOVER_PROFILE, SCHEMA as ROLLOVER_SCHEMA
    from .device_pairing import DevicePairing, PairingError, MAX_BODY as PAIR_MAX, SCHEMA as PAIR_SCHEMA
else:
    from auth.market_prices import MARKETS, MarketPrices
    from temperature_alerts import TemperatureAlerts
    from local_pki import LocalPki, PkiError, PATH as LOCAL_PKI_PATH, MAX_BODY as LOCAL_PKI_MAX, SCHEMA as PKI_SCHEMA
    from pki_portal import CertificatePortal
    from ca_rollover import AutoRollover, ROLLOVER_PROFILE, SCHEMA as ROLLOVER_SCHEMA
    from device_pairing import DevicePairing, PairingError, MAX_BODY as PAIR_MAX, SCHEMA as PAIR_SCHEMA

ROOT = Path(__file__).resolve().parent
VERSION = (ROOT / "VERSION.txt").read_text().strip()
COOKIES = {name: "__Host-bms-" + name for name in ("user", "admin", "pending")}
PARENTS = {"location": {"organization"}, "building": {"location"}, "apartment": {"building"},
           "room": {"building", "apartment"}, "zone": {"location", "building", "apartment"}}
SCOPES = {"entity": "entities", "asset": "assets"}
SENSOR_METRICS = {"room_c", "outside_c", "energy_kwh", "price_per_kwh"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS entities(id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
 parent_id TEXT REFERENCES entities(id));
CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
 entity_id TEXT NOT NULL REFERENCES entities(id));
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, asset_id TEXT UNIQUE NOT NULL REFERENCES assets(id),
 token TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS device_credentials (
 device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 encrypted_token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS grants(user_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, scope TEXT, scope_id TEXT, role TEXT NOT NULL,
 PRIMARY KEY(user_id, scope, scope_id));
CREATE TABLE IF NOT EXISTS dashboards(user_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, layout TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS panasonic_schedules(asset_id TEXT PRIMARY KEY REFERENCES assets(id), snapshot TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS temperature_alerts(
 user_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 asset_id TEXT NOT NULL REFERENCES assets(id),
 settings TEXT NOT NULL, active TEXT NOT NULL, PRIMARY KEY(user_id, asset_id));
CREATE TABLE IF NOT EXISTS district_ble_names (
 asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 address TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(asset_id,address));
CREATE TABLE IF NOT EXISTS samples(asset_id TEXT PRIMARY KEY REFERENCES assets(id), observed INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT NOT NULL, asset TEXT NOT NULL,
 action TEXT NOT NULL, created INTEGER NOT NULL);
"""


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def identifier():
    return secrets.token_hex(16)


def require(condition, message, status=400):
    if not condition:
        raise RequestError(status, message)


def label(value):
    require(isinstance(value, str) and 0 < len(value.strip()) <= 120, "Enter a name of up to 120 characters")
    return value.strip()


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class State:
    def __init__(self, database, module_path, widget_path):
        self.db = sqlite3.connect(database)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        if self.db.execute("SELECT 1 FROM sqlite_master WHERE name='users'").fetchone():
            if self.db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                raise ValueError("Legacy BMS accounts exist. Back up the database and migrate them before upgrading.")
            self.db.executescript("BEGIN IMMEDIATE; DROP TABLE dashboards; DROP TABLE grants; "
                                  "DROP TABLE sessions; DROP TABLE users; COMMIT;")
        self.db.executescript(SCHEMA + PKI_SCHEMA + PAIR_SCHEMA + ROLLOVER_SCHEMA)
        self.device_pairing = DevicePairing(self, digest)
        self.device_cipher = None
        self.local_pki = LocalPki(self.db, None)
        self.ca_rollover = AutoRollover(self.local_pki)
        self.pki_admin_totp = None
        self.modules = {}
        self.adapters = {}
        self.widgets = {}
        self.market_executor = ThreadPoolExecutor(max_workers=2)
        self.market_prices = {}
        self.temperature_alerts = TemperatureAlerts(self)
        for entry in sorted(module_path.glob("*/__init__.py")):
            name = entry.parent.name
            spec = importlib.util.spec_from_file_location("bms_module_" + name, entry)
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            if module.KIND in self.modules or module.KIND == "sensor":
                raise ValueError("Duplicate equipment type: " + module.KIND)
            self.modules[module.KIND] = module
        for path in [ROOT / "widgets/core.json", *sorted(widget_path.glob("*.json"))]:
            for widget in json.loads(path.read_text()):
                if (set(widget) - {"source"} != {"id", "label", "metric", "unit", "decimals"}
                        or widget.get("source", "asset") not in ("asset", "market", "separator")
                        or any(not isinstance(widget[key], str) for key in ("id", "label", "metric", "unit"))
                        or type(widget["decimals"]) is not int or not 0 <= widget["decimals"] <= 6
                        or widget["id"] in self.widgets):
                    raise ValueError("Invalid or duplicate widget definition in " + str(path))
                self.widgets[widget["id"]] = widget

    def rows(self, query, *values):
        return [dict(row) for row in self.db.execute(query, values)]

    def one(self, query, *values):
        return next(iter(self.rows(query, *values)), None)

    def find(self, table, key):
        return self.one(f"SELECT * FROM {table} WHERE id=?", key) if isinstance(key, str) else None

    def permission(self, user, entity, asset=None):
        if user["admin"]:
            return 2
        grants = {(g["scope"], g["scope_id"]): int(g["role"] == "control") + 1 for g in
                  self.rows("SELECT scope,scope_id,role FROM grants WHERE user_id=?", user["id"])}
        access = grants.get(("asset", asset), 0)
        while entity:
            access = max(access, grants.get(("entity", entity), 0))
            entity = self.find("entities", entity)["parent_id"]
        return access

    def adapter(self, asset):
        module = self.modules.get(asset["kind"])
        if module is None:
            return None
        if asset["id"] not in self.adapters:
            adapter = module.Adapter()
            if asset["kind"] == "panasonic":
                snapshot = self.one("SELECT snapshot FROM panasonic_schedules WHERE asset_id=?", asset["id"])
                if snapshot:
                    adapter.relay.saved_schedule = json.loads(snapshot["snapshot"])
            self.adapters[asset["id"]] = adapter
        return self.adapters[asset["id"]]

    def asset_status(self, asset):
        relay = self.adapter(asset)
        if relay:
            status = relay.status(time.monotonic())
            if asset["kind"] == "district":
                names = {row["address"]: row["name"] for row in self.rows(
                    "SELECT address,name FROM district_ble_names WHERE asset_id=?", asset["id"])}
                for sensor in status["ble_sensors"]:
                    sensor["name"] = names.get(sensor["address"], sensor["address"])
                if "lan_sensors" in status:
                    status["lan_sensors"] = [dict(slot) for slot in status["lan_sensors"]]
                for slot in status.get("lan_sensors", []):
                    host = slot["host"]
                    if re.fullmatch(r"ble[0-9a-f]{12}", host):
                        address = ":".join(host[index:index + 2] for index in range(3, 15, 2))
                        slot.update(kind="ble", address=address, name=names.get(address, address))
                    elif host:
                        slot.update(kind="ip", name=host)
            return status
        sample = self.one("SELECT * FROM samples WHERE asset_id=?", asset["id"])
        if asset["kind"] == "sensor" and sample and time.time() - sample["observed"] < 900:
            return {**json.loads(sample["data"]), "online": True, "observed": sample["observed"]}
        return {"online": False}

    def asset_site(self, asset):
        entity = self.find("entities", asset["entity_id"])
        while entity:
            if entity["kind"] == "location":
                return entity["id"]
            entity = self.find("entities", entity["parent_id"])
        return None

    def authenticated_device(self, token):
        match = re.fullmatch(r"Bearer ([0-9a-f]{64})", token)
        device = self.one("SELECT * FROM devices WHERE token=?", digest(match[1])) if match else None
        require(device, "Invalid or revoked device token", 401)
        return device, self.find("assets", device["asset_id"])

    def device_exchange(self, token, body):
        device, asset = self.authenticated_device(token)
        if asset["kind"] == "sensor":
            if body == {"probe": True} and body["probe"] is True:
                return 200, {"paired": True, "device_id": device["id"], "asset_id": asset["id"]}
            require(set(body) <= SENSOR_METRICS and bool(body) and all(
                type(value) in (int, float) and math.isfinite(value) for value in body.values()), "Invalid sensor metrics")
            self.db.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?)",
                            (asset["id"], int(time.time()), json.dumps(body)))
            return 200, {"accepted": True}
        adapter = self.adapter(asset)
        require(adapter, "Equipment module unavailable", 503)
        if asset["kind"] != "panasonic":
            code, result = adapter.exchange(body, time.monotonic(), device["id"], asset["id"])
            if asset["kind"] == "district" and code == 200 and body == {
                "probe": True, "service": "rvd125-gateway-v3", "protocol_version": 3
            }:
                result["local_pki"] = self.local_pki.capability(device["id"], asset["id"], self.asset_site(asset))
                result["local_pki"]["rollover_profile"] = ROLLOVER_PROFILE
            return code, result
        before = adapter.relay.saved_schedule
        status, result = adapter.exchange(body, time.monotonic(), device["id"], asset["id"])
        after = adapter.relay.saved_schedule
        if after is not None and before is not after:
            self.db.execute("INSERT OR REPLACE INTO panasonic_schedules VALUES(?,?)",
                            (asset["id"], json.dumps(after)))
        return status, result

    def admin_data(self):
        return {
            "users": self.rows("SELECT id,username FROM accounts ORDER BY username"),
            "entities": self.rows("SELECT * FROM entities ORDER BY name"),
            "assets": self.rows("SELECT * FROM assets ORDER BY name"),
            "district": {asset["id"]: self.asset_status(asset) for asset in
                         self.rows("SELECT * FROM assets WHERE kind='district' ORDER BY name")},
            "devices": self.rows("""SELECT devices.id,asset_id,token IS NOT NULL AS active,
                                          token IS NOT NULL AND device_id IS NOT NULL AS revealable
                                   FROM devices LEFT JOIN device_credentials ON device_id=devices.id"""),
            "grants": self.rows("SELECT * FROM grants"),
            "kinds": {"sensor": "Sensor or meter", **{k: m.TITLE for k, m in self.modules.items()}},
            "audit": self.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 50"),
        }

    def district_admin(self, action, body, actor):
        asset = self.find("assets", body.get("asset"))
        require(asset and asset["kind"] == "district", "Select a district heating asset", 404)
        adapter = self.adapter(asset)
        require(adapter, "Controller unavailable", 409)
        if action == "district-ble-name":
            address = body.get("address")
            status = self.asset_status(asset)
            require(any(sensor["address"] == address for sensor in status["ble_sensors"]),
                    "Wait for a recent advertisement before naming this sensor", 409)
            name = label(body.get("name"))
            require(len(name) <= 48 and name.isprintable(), "Enter a sensor name with 1 to 48 printable characters")
            self.db.execute("""INSERT INTO district_ble_names VALUES(?,?,?)
                            ON CONFLICT(asset_id,address) DO UPDATE SET name=excluded.name""",
                            (asset["id"], address, name))
            return 200, {"saved": True}
        settings = {key: value for key, value in body.items() if key != "asset"}
        code, result = adapter.configure(settings, time.monotonic())
        if code == 202:
            self.db.execute("INSERT INTO audit(actor,asset,action,created) VALUES(?,?,?,?)",
                            (actor["username"], asset["id"], json.dumps({**settings, "command": result["id"]}),
                             int(time.time())))
        return code, result

    def admin_change(self, action, body, actor):
        new_id = identifier()
        if action in ("entity", "update-entity"):
            entity = None
            if action == "update-entity":
                entity = self.find("entities", body.get("id"))
                require(entity, "Select an existing entity", 404)
            kind, parent = body.get("kind"), body.get("parent") or None
            require(isinstance(kind, str) and (kind == "organization" or kind in PARENTS), "Select an entity type")
            record = self.find("entities", parent)
            require((kind == "organization" and parent is None) or
                    (record and record["kind"] in PARENTS.get(kind, set())), "Select an allowed parent")
            name = label(body.get("name"))
            if entity:
                ancestor = record
                while ancestor:
                    require(ancestor["id"] != entity["id"], "Select a parent outside this entity’s branch")
                    ancestor = self.find("entities", ancestor["parent_id"])
                children = self.rows("SELECT kind FROM entities WHERE parent_id=?", entity["id"])
                require(all(kind in PARENTS.get(child["kind"], ()) for child in children),
                        "Move incompatible child entities before changing this type", 409)
                if kind == "organization":
                    require(not self.one("SELECT 1 FROM assets WHERE entity_id=?", entity["id"]),
                            "Move assigned assets before changing to an organization", 409)
                self.db.execute("UPDATE entities SET kind=?, name=?, parent_id=? WHERE id=?",
                                (kind, name, parent, entity["id"]))
            else:
                self.db.execute("INSERT INTO entities VALUES(?,?,?,?)", (new_id, kind, name, parent))
        elif action == "delete-entity":
            entity = self.find("entities", body.get("id"))
            require(entity, "Select an existing entity", 404)
            deleted = self.db.execute(
                """DELETE FROM entities WHERE id=?
                   AND NOT EXISTS (SELECT 1 FROM entities WHERE parent_id=?)
                   AND NOT EXISTS (SELECT 1 FROM assets WHERE entity_id=?)""", (entity["id"],) * 3)
            require(deleted.rowcount, "Move child entities and assigned assets before deleting this entity", 409)
            self.db.execute("DELETE FROM grants WHERE scope='entity' AND scope_id=?", (entity["id"],))
        elif action in ("asset", "move"):
            entity = self.find("entities", body.get("entity"))
            require(entity and entity["kind"] != "organization", "Select a location or space")
            if action == "asset":
                kind = body.get("kind")
                require(isinstance(kind, str) and (kind == "sensor" or kind in self.modules), "Select an installed equipment type")
                self.db.execute("INSERT INTO assets VALUES(?,?,?,?)", (new_id, kind, label(body.get("name")), entity["id"]))
            else:
                asset = self.find("assets", body.get("asset"))
                require(asset, "Select an asset")
                self.db.execute("UPDATE assets SET entity_id=? WHERE id=?", (entity["id"], asset["id"]))
        elif action in ("grant", "revoke-grant"):
            scope = body.get("scope")
            require(isinstance(scope, str) and scope in SCOPES, "Select an access scope")
            user, target = self.find("accounts", body.get("user")), self.find(SCOPES[scope], body.get("target"))
            require(user and target, "Select an account and scope")
            values = (user["id"], scope, target["id"])
            if action == "grant":
                require(body.get("role") in ("view", "control"), "Select an access level")
                self.db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?,?)", (*values, body["role"]))
            else:
                self.db.execute("DELETE FROM grants WHERE user_id=? AND scope=? AND scope_id=?", values)
        elif action in ("issue", "revoke-device", "reveal-device"):
            asset = self.find("assets", body.get("asset"))
            require(asset, "Select an asset")
            old = self.one("SELECT * FROM devices WHERE asset_id=?", asset["id"])
            if action == "reveal-device":
                from cryptography.fernet import InvalidToken

                require(old and old["token"], "No active token for this asset", 404)
                stored = self.one("SELECT encrypted_token FROM device_credentials WHERE device_id=?", old["id"])
                require(stored, "This token was stored as a hash. Issue a replacement to make it viewable.", 409)
                require(self.device_cipher, "Token encryption is unavailable", 503)
                try:
                    token = self.device_cipher.decrypt(stored["encrypted_token"].encode()).decode("ascii")
                except (InvalidToken, UnicodeError):
                    raise RequestError(409, "The stored token cannot be decrypted. Issue a replacement.") from None
                require(re.fullmatch(r"[0-9a-f]{64}", token) and digest(token) == old["token"],
                        "The stored token does not match this device. Issue a replacement.", 409)
                return {"token": token, "device": old["id"]}
            if action == "revoke-device":
                require(old, "Register the device first")
                self.db.execute("DELETE FROM device_credentials WHERE device_id=?", (old["id"],))
                self.db.execute("UPDATE devices SET token=NULL WHERE id=?", (old["id"],))
                self.device_pairing.invalidate(old["id"])
                self.adapters.pop(asset["id"], None)
            else:
                require(self.device_cipher, "Token encryption is unavailable", 503)
                token = secrets.token_hex(32)
                encrypted = self.device_cipher.encrypt(token.encode()).decode()
                device_id = old["id"] if old else new_id
                self.device_pairing.invalidate(device_id)
                self.db.execute("INSERT INTO devices VALUES(?,?,?) ON CONFLICT(asset_id) DO UPDATE SET token=excluded.token",
                                (device_id, asset["id"], digest(token)))
                self.db.execute("""INSERT INTO device_credentials VALUES(?,?)
                                ON CONFLICT(device_id) DO UPDATE SET encrypted_token=excluded.encrypted_token""",
                                (device_id, encrypted))
                self.adapters.pop(asset["id"], None)
                return {"token": token, "device": device_id}
        else:
            raise RequestError(404, "Unknown administrative action")
        if action in ("move", "update-entity"):
            assignments = self.rows("SELECT asset,site FROM lan_assignment")
            require(all(self.asset_site(self.find("assets", assignment["asset"])) == assignment["site"]
                        for assignment in assignments),
                    "Move would change a gateway's certificate location. Migrate its certificate assignment first.", 409)
        return {"saved": True}

    def user_data(self, user):
        assets = []
        visible = set()
        all_entities = self.rows("SELECT * FROM entities ORDER BY name")
        for entity in all_entities:
            if self.permission(user, entity["id"]):
                visible.add(entity["id"])
        for asset in self.rows("SELECT * FROM assets ORDER BY name"):
            access = self.permission(user, asset["entity_id"], asset["id"])
            if not access:
                continue
            visible.add(asset["entity_id"])
            module = self.modules.get(asset["kind"])
            assets.append({**asset, "status": self.asset_status(asset), "control": access == 2,
                           "controls": module.CONTROLS if module else [],
                           "metrics": module.METRICS if module else sorted(SENSOR_METRICS) if asset["kind"] == "sensor" else []})
        by_id = {entity["id"]: entity for entity in all_entities}
        for entity_id in list(visible):
            while entity_id := by_id[entity_id]["parent_id"]:
                visible.add(entity_id)
        saved = self.one("SELECT layout FROM dashboards WHERE user_id=?", user["id"])
        if saved:
            layout = json.loads(saved["layout"])
        else:
            layout = []
            for widget_id in ("room-temperature", "set-temperature"):
                metric = self.widgets[widget_id]["metric"]
                first = next((asset for asset in assets if metric in asset["metrics"]), None)
                if first:
                    layout.append({"id": widget_id, "widget": widget_id, "asset": first["id"]})
        market_names = {code: name for code, (name, _) in MARKETS.items() if code != "none"}
        prices = {}
        forecast_markets = {item.get("market") for item in layout
                            if item.get("display") in ("chart", "table", "both")}
        for item in layout:
            widget = self.widgets.get(item["widget"])
            market = item.get("market")
            if not widget or widget.get("source") != "market" or market not in market_names or market in prices:
                continue
            if market not in self.market_prices:
                self.market_prices[market] = MarketPrices(self.market_executor)
            feed = self.market_prices[market]
            feed.tick(market, time.monotonic())
            prices[market] = feed.current(market, time.time())
            if market in forecast_markets:
                prices[market]["forecast"] = {**feed.view(market, native_only=True), "timestamp": int(time.time())}
        return {"entities": [entity for entity in all_entities if entity["id"] in visible],
                "assets": assets, "widgets": list(self.widgets.values()), "layout": layout,
                "layout_revision": digest(saved["layout"] if saved else ""), "markets": market_names, "prices": prices}

    def save_dashboard(self, user, layout, revision=None):
        require(isinstance(layout, list) and len(layout) <= 40, "Use up to 40 widgets")
        previous = self.one("SELECT layout FROM dashboards WHERE user_id=?", user["id"])
        raw = previous["layout"] if previous else ""
        require(revision is None or revision == digest(raw),
                "The dashboard changed in another tab. Refresh before saving.", 409)
        existing = {item["id"]: item for item in json.loads(raw)} if raw else {}
        saved = []
        boxes = []
        for index, item in enumerate(layout):
            require(isinstance(item, dict) and {"id", "widget"} <= item.keys() and
                    item.keys() <= {"id", "widget", "name", "asset", "market", "position", "display", "show_current",
                                    "background_color", "text_color", "cheapest"} and
                    all(isinstance(item[key], str) and 0 < len(item[key]) <= 120 for key in ("id", "widget")),
                    "Invalid widget")
            item = dict(item)
            if "name" in item:
                item["name"] = label(item["name"])
            for key in ("background_color", "text_color"):
                if key in item:
                    color = item[key]
                    require(isinstance(color, str) and (color == "" or re.fullmatch(r"#[0-9a-fA-F]{6}", color)),
                            "Use a six-digit hexadecimal widget color")
                    if color:
                        item[key] = color.lower()
                    else:
                        item.pop(key)
            asset_id, market = item.get("asset", ""), item.get("market", "")
            require(all(isinstance(value, str) and len(value) <= 120 for value in (asset_id, market)),
                    "Invalid widget source")
            widget = self.widgets.get(item["widget"])
            prior = existing.get(item["id"], {})
            unchanged = (item["widget"] == prior.get("widget") and asset_id == prior.get("asset", "")
                         and market == prior.get("market", ""))
            require(widget or unchanged, "Unknown widget type")
            source = widget.get("source", "asset") if widget else ("market" if market else "asset")
            if "show_current" in item:
                require(source == "market" and type(item["show_current"]) is bool, "Invalid current price option")
            if "display" in item:
                require(source == "market" and item["display"] in ("spot", "chart", "table", "both"),
                        "Select a supported price display")
            if "cheapest" in item:
                cheapest = item["cheapest"]
                require(source == "market", "Cheapest hours require a market price widget")
                if cheapest is None:
                    item.pop("cheapest")
                else:
                    require(isinstance(cheapest, dict) and set(cheapest) in ({"hours"}, {"asset"}),
                            "Choose a manual hour count or a schedule asset")
                    if "hours" in cheapest:
                        require(type(cheapest["hours"]) is int and 1 <= cheapest["hours"] <= 25,
                                "Choose 1 to 25 whole hours")
                    else:
                        schedule_asset_id = cheapest["asset"]
                        require(isinstance(schedule_asset_id, str) and 0 < len(schedule_asset_id) <= 120,
                                "Invalid schedule asset")
                        if not unchanged or cheapest != prior.get("cheapest"):
                            schedule_asset = self.find("assets", schedule_asset_id)
                            require(schedule_asset and self.permission(user, schedule_asset["entity_id"], schedule_asset_id),
                                    "Schedule asset not available", 403)
                            require(schedule_asset["kind"] == "panasonic" and "panasonic" in self.modules,
                                    "Choose an asset that supports cheapest-hour scheduling")
            if source == "separator":
                require(not asset_id and not market, "Separators do not use a data source")
            elif source == "market":
                require(not asset_id and (not market or market in MARKETS and market != "none"), "Select a supported market")
            else:
                require(not market, "This widget uses an asset")
                if asset_id and not unchanged:
                    asset = self.find("assets", asset_id)
                    require(asset and self.permission(user, asset["entity_id"], asset_id), "Asset not available", 403)
                    module = self.modules.get(asset["kind"])
                    metrics = module.METRICS if module else SENSOR_METRICS if asset["kind"] == "sensor" else ()
                    require(widget["metric"] in metrics, "Widget unavailable for this asset")

            position = item.get("position", {"x": index % 3 * 4, "y": index // 3 * 2, "w": 4, "h": 2})
            require(isinstance(position, dict) and position.keys() == {"x", "y", "w", "h"}
                    and all(type(value) is int for value in position.values()), "Invalid widget position")
            x, y, w, h = (position[key] for key in ("x", "y", "w", "h"))
            require(0 <= x and 2 <= w and x + w <= 12 and 0 <= y and 1 <= h <= 12 and y + h <= 120,
                    "Widget position or size is outside the dashboard")
            require(not any(x < ox + ow and ox < x + w and y < oy + oh and oy < y + h for ox, oy, ow, oh in boxes),
                    "Widgets cannot overlap")
            boxes.append((x, y, w, h))
            saved.append(item)
        require(len({item["id"] for item in saved}) == len(saved), "Duplicate dashboard widget")
        self.db.execute("INSERT OR REPLACE INTO dashboards VALUES(?,?)", (user["id"], json.dumps(saved)))

    def panasonic_feature(self, user, asset_id, feature, settings=None):
        asset = self.find("assets", asset_id)
        allowed = self.permission(user, asset["entity_id"], asset_id) if asset else 0
        require(allowed and asset["kind"] == "panasonic", "Heat pump not available", 404)
        adapter = self.adapter(asset)
        require(adapter, "Panasonic module unavailable", 503)
        if feature == "temperature-alerts":
            if settings is not None:
                try:
                    self.temperature_alerts.save(user, asset, adapter, settings)
                except ValueError as exc:
                    raise RequestError(400, str(exc)) from exc
            return 200, self.temperature_alerts.view(user, asset, adapter)
        now = time.monotonic()
        if settings is not None:
            require(allowed == 2, "Control access required", 403)
            try:
                return adapter.save_schedule(settings, now)
            except ValueError as exc:
                raise RequestError(400, str(exc)) from exc
        return 200, {**adapter.schedule_status(now), "can_edit": allowed == 2}

    def send_command(self, user, body):
        asset = self.find("assets", body.get("asset"))
        require(asset and self.permission(user, asset["entity_id"], asset["id"]) == 2, "Control access required", 403)
        adapter = self.adapter(asset)
        require(adapter, "Controller unavailable", 409)
        code, result = adapter.command(body.get("key"), body.get("value"), time.monotonic())
        if code == 202:
            self.db.execute("INSERT INTO audit(actor,asset,action,created) VALUES(?,?,?,?)",
                            (user["username"], asset["id"], json.dumps({"control": body["key"], "value": body["value"],
                                                                    "command": result["id"]}), int(time.time())))
        return code, result


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *args):
        pass

    def reply(self, code, body, mime="application/json", cookies=()):
        if mime == "application/json":
            body = json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if code == 429:
            self.send_header("Retry-After", "60")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; worker-src 'self' blob:; "
                         "style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        for name, value in cookies:
            expiry = "" if value else "; Max-Age=0"
            self.send_header("Set-Cookie", f"{COOKIES[name]}={value}; Path=/; Secure; HttpOnly; SameSite=Strict{expiry}")
        self.end_headers()
        self.wfile.write(body)

    def body(self, maximum=32768):
        lengths = self.headers.get_all("Content-Length", [])
        require(not self.headers.get("Transfer-Encoding") and len(lengths) == 1 and lengths[0].isdigit(),
                "Invalid request framing")
        length = int(lengths[0])
        require(0 < length <= maximum, "Invalid request size", 413)
        require(self.headers.get_content_type() == "application/json", "Use JSON", 415)
        payload = self.rfile.read(length)
        require(len(payload) == length, "Incomplete request body")
        body = json.loads(payload, parse_constant=lambda _: require(False, "Invalid JSON number"))
        require(isinstance(body, dict), "Expected a JSON object")
        return body

    def cookie(self, name):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIES[name])
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def pair_device(self, state):
        require(not self.headers.get("Origin") and not self.headers.get("Sec-Fetch-Mode"),
                "Use the gateway’s USB pairing menu.", 403)
        source = self.headers.get_all("X-BMS-Client", [])
        require(ip_address(self.client_address[0]).is_loopback and len(source) == 1,
                "Pairing source verification is unavailable. Check the reverse proxy.", 503)
        try:
            client = ip_address(source[0]).compressed
        except ValueError as exc:
            raise RequestError(503, "Pairing source verification is unavailable. Check the reverse proxy.") from exc
        access = self.server.access
        try:
            with access.conn:
                access.rate("gateway-pair:" + digest(client), 30, 300)
        except ValueError as exc:
            raise RequestError(429, "Too many pairing attempts. Wait before retrying.") from exc
        try:
            body = self.body(PAIR_MAX)
        except (ValueError, RecursionError, TimeoutError) as exc:
            raise RequestError(400, "Invalid gateway pairing request.") from exc
        return state.device_pairing.redeem(body, time.time(), self.headers.get("Authorization"))

    def handle_request(self, method):
        state = self.server.state
        host = self.headers.get("Host", "").lower()
        portal = self.server.hosts.get(host)
        require(portal, "Unknown website", 404)
        path = urlsplit(self.path).path
        if method == "POST" and self.path == "/device/pair" and portal == "user":
            return 200, self.pair_device(state), None
        if method == "POST" and path == "/device/exchange" and portal == "user":
            return (*state.device_exchange(self.headers.get("Authorization", ""), self.body()), None)
        if method == "POST" and self.path == LOCAL_PKI_PATH and portal == "user":
            try:
                device, asset = state.authenticated_device(self.headers.get("Authorization", ""))
                if asset["kind"] != "district":
                    raise PkiError(403, "gateway_forbidden", "Certificate enrollment is limited to district gateways.")
                body = self.body(LOCAL_PKI_MAX)
                issuer = state.ca_rollover if body.get("profile") == ROLLOVER_PROFILE else state.local_pki
                code, result = issuer.exchange(device["id"], asset["id"], state.asset_site(asset), body,
                                               datetime.now(timezone.utc))
                if len(json.dumps(result).encode()) > 16384:
                    raise PkiError(503, "issuer_unavailable", "Certificate response exceeds the profile limit.")
                return code, result, None
            except PkiError as exc:
                return exc.status, {"error": str(exc), "code": exc.code}, None
            except RequestError as exc:
                code = {401: "token_invalid", 413: "body_size"}.get(exc.status, "request_invalid")
                return exc.status, {"error": str(exc), "code": code}, None
            except (ValueError, RecursionError, TimeoutError):
                return 400, {"error": "Invalid certificate request.", "code": "request_invalid"}, None
        if method == "GET" and path == "/api/portal":
            return 200, {"portal": portal}, None
        access = self.server.access
        client = self.headers.get("X-BMS-Client", "" if portal == "admin" else self.client_address[0])
        if method == "GET" and path == "/access/login-challenge":
            data, _, code = access.handle(portal, "login-challenge", {}, "", "", client)
            return code, data, None
        if method == "POST":
            require(self.headers.get("Origin") == "https://" + host, "Invalid request origin", 403)
            body = self.body()
        if method == "POST" and path.startswith("/access/"):
            action = path.removeprefix("/access/")
            common = {"login", "logout"}
            admin_actions = {"users", "save-user", "delete-user", "reset-mfa", "smtp", "save-smtp",
                             "login-policy", "save-login-policy"}
            user_actions = {"verify", "email-send", "passkey-start", "recover-start", "recover-finish",
                            "account", "add-address", "verify-address", "remove-address",
                            "enable-email", "totp-start", "totp-finish", "register-start", "register-finish", "disable"}
            require(action in common or action in (admin_actions if portal == "admin" else user_actions),
                    "Unknown sign-in action", 404)
            data, session, code = access.handle(portal, action, body, self.cookie(portal),
                                                self.cookie("pending") if portal == "user" else "", client)
            cookies = ()
            if session:
                kind, token = session
                names = (portal, "pending") if portal == "user" else (portal,)
                cookies = tuple((name, token if name == kind else "") for name in names)
            return code, data, cookies
        owner = access.session(portal, self.cookie(portal))
        require(owner, "Sign in to continue", 401)
        user = ({"id": "admin", "username": "Administrator", "admin": True} if portal == "admin" else
                {"id": owner, "username": access.account(owner, by_id=True)["username"], "admin": False})
        certificates = CertificatePortal(state, access)
        if method == "POST" and portal == "admin" and path.startswith("/api/admin/mfa/"):
            action = path.removeprefix("/api/admin/mfa/")
            return 200, certificates.admin_enrollment(digest(self.cookie(portal)), action, body), None
        if method == "POST" and path.startswith("/api/local-certificates/"):
            action = path.removeprefix("/api/local-certificates/")
            action_body = {**body, "id": identifier()}
            return (*certificates.handle(user, digest(self.cookie(portal)), action, action_body), None)
        if portal == "user":
            feature = re.fullmatch(r"/api/(schedule|temperature-alerts)/([0-9a-f]{32})", path)
            if feature:
                name, asset_id = feature.groups()
                code, result = state.panasonic_feature(user, asset_id, name, body if method == "POST" else None)
                return code, result, None
        if method == "GET":
            if path == "/api/account":
                return 200, {**user, "certificate_access": bool(user["admin"] or certificates.sites(user)),
                             **({"version": VERSION} if portal == "admin" else {})}, None
            if path == "/api/data":
                data = state.admin_data() if portal == "admin" else state.user_data(user)
                return 200, data, None
        if method == "POST":
            if portal == "admin" and path in {"/api/admin/district-settings", "/api/admin/district-ble-name"}:
                return (*state.district_admin(path.removeprefix("/api/admin/"), body, user), None)
            if portal == "admin" and path in {"/api/admin/gateway-register", "/api/admin/gateway-pair-invite"}:
                require(set(body) == {"asset_id"} and isinstance(body["asset_id"], str) and
                        0 < len(body["asset_id"]) <= 120, "Select a district heating asset.")
                if path == "/api/admin/gateway-register":
                    return 200, {"device_id": state.device_pairing.register(body["asset_id"])}, None
                return 200, state.device_pairing.invite(body["asset_id"], access.origins["user"], time.time()), None
            if portal == "admin" and path.startswith("/api/admin/"):
                return 200, state.admin_change(path.removeprefix("/api/admin/"), body, user), None
            if portal == "user" and path == "/api/dashboard":
                state.save_dashboard(user, body.get("layout"), body.get("revision"))
                return 200, {"saved": True}, None
            if portal == "user" and path == "/api/command":
                return (*state.send_command(user, body), None)
        raise RequestError(404, "Unknown endpoint")

    def dispatch(self, method):
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/system-settings": ("index.html", "text/html; charset=utf-8"),
                 "/local-certificates.js": ("local-certificates.js", "text/javascript; charset=utf-8"),
                 "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                 "/panasonic-ui.js": ("panasonic-ui.js", "text/javascript; charset=utf-8"),
                 "/style.css": ("style.css", "text/css; charset=utf-8"),
                 "/auth.js": ("auth.js", "text/javascript; charset=utf-8"),
                 "/vendor/altcha.min.js": ("vendor/altcha.min.js", "text/javascript; charset=utf-8")}
        path = urlsplit(self.path).path
        portal = self.server.hosts.get(self.headers.get("Host", "").lower())
        if method == "GET" and path == "/provision_gateway.py" and portal:
            return self.reply(200, (ROOT / "provision_gateway.py").read_bytes(), "application/octet-stream")
        if method == "GET" and portal and (path in {"/login", "/account", "/smtp", "/sign-in-access", "/users"}):
            if path != "/login" and (path == "/account") != (portal == "user"):
                return self.reply(404, {"error": "Unknown page"})
            html = (ROOT / "web/auth.html").read_text().replace("PORTAL_ROLE", portal)
            return self.reply(200, html.encode(), "text/html; charset=utf-8")
        if method == "GET" and path == "/system-settings" and portal != "admin":
            return self.reply(404, {"error": "Unknown page"})
        if method == "GET" and path in files and portal:
            file, mime = files[path]
            return self.reply(200, (ROOT / "web" / file).read_bytes(), mime)
        try:
            with self.server.state.db:
                code, data, cookie = self.handle_request(method)
        except (PkiError, PairingError) as exc:
            code, data, cookie = exc.status, {"error": str(exc), **({"code": exc.code} if isinstance(exc, PkiError) else {})}, None
        except RequestError as exc:
            code, data, cookie = exc.status, {"error": str(exc)}, None
        except sqlite3.IntegrityError:
            code, data, cookie = 409, {"error": "That record already exists or is in use"}, None
        except (ValueError, RecursionError):
            code, data, cookie = 400, {"error": "Invalid request data"}, None
        self.reply(code, data, cookies=cookie or ())

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")


class PortalServer(HTTPServer):
    next_invite_cleanup = 0

    def service_actions(self):
        now = time.monotonic()
        if now >= self.next_invite_cleanup:
            with self.state.db:
                self.state.device_pairing.cleanup(time.time())
            self.next_invite_cleanup = now + 60
        self.access.cleanup()
        self.state.temperature_alerts.check(self.access, time.monotonic())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", type=Path, default=Path(os.environ.get("BMS_DATABASE", "/var/lib/bms/bms.sqlite3")))
    parser.add_argument("--modules", type=Path, default=Path(os.environ.get("BMS_MODULES", "/usr/share/bms/modules")))
    parser.add_argument("--widgets", type=Path, default=Path(os.environ.get("BMS_WIDGETS", "/usr/share/bms/widget-modules")))
    operator = parser.add_mutually_exclusive_group()
    operator.add_argument("--create-admin", action="store_true", help="Initialize or reset the administrator password")
    operator.add_argument("--setup-certificate-mfa", action="store_true", help="Enroll the global certificate administrator's authenticator")
    operator.add_argument("--import-site-ca", nargs=3, metavar=("LOCATION_ID", "CA_PEM", "KEY_PEM"),
                          help="Import an existing site signing key through a local operator session")
    args = parser.parse_args()
    os.umask(0o077)
    state = State(args.database, args.modules, args.widgets)
    from auth.access import Access, AccessError, password_hash
    from cryptography.fernet import Fernet

    config_file = args.database.with_name("auth.json")
    if args.create_admin:
        password = getpass.getpass("New administrator password: ")
        if password != getpass.getpass("Repeat password: "):
            parser.error("Passwords differ")
        try:
            config = json.loads(config_file.read_text()) if config_file.exists() else {"key": Fernet.generate_key().decode()}
            config["admin_hash"] = password_hash(password)
            temporary = config_file.with_name("auth.json.new")
            with temporary.open("x") as output:
                json.dump(config, output)
            temporary.replace(config_file)
        except (AccessError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print("Administrator password saved. Restart the service if it is running.")
        return
    try:
        config = json.loads(config_file.read_text())
    except OSError:
        parser.error("Initialize the administrator password with --create-admin")
    if args.setup_certificate_mfa:
        from auth.access import totp_step
        seed = base64.b32encode(secrets.token_bytes(20)).decode()
        print("Add this key to a time-based authenticator in a private terminal:", seed)
        if totp_step(seed, getpass.getpass("Enter the six-digit code: "), -1) is None:
            parser.error("Authenticator code did not match. No changes saved.")
        config["pki_admin_totp"] = seed
        temporary = config_file.with_name("auth.json.new")
        with temporary.open("x") as output:
            json.dump(config, output)
        temporary.replace(config_file)
        with state.db:
            state.db.execute("DELETE FROM lan_mfa WHERE actor='admin'")
            state.db.execute("DELETE FROM lan_admin_authenticator")
            state.db.execute("DELETE FROM lan_admin_enrollment")
            state.db.execute("DELETE FROM lan_admin_totp")
        print("Restart BMS to activate certificate administration.")
        return
    if args.import_site_ca:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        site, certificate_path, key_path = args.import_site_ca
        location = state.find("entities", site)
        if not location or location["kind"] != "location":
            parser.error("Select a BMS location ID")
        try:
            certificate = Path(certificate_path).read_bytes()
            if len(certificate) > 2048 or certificate.count(b"-----BEGIN ") != 1:
                raise ValueError("Provide a single public CA PEM of at most 2048 bytes")
            ca = x509.load_pem_x509_certificate(certificate)
            key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
            bounds = ca.extensions.get_extension_for_class(x509.BasicConstraints)
            usage = ca.extensions.get_extension_for_class(x509.KeyUsage)
            now = datetime.now(timezone.utc)
            if (not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1)
                    or ca.public_key().public_numbers() != key.public_key().public_numbers()
                    or not bounds.critical or not bounds.value.ca or bounds.value.path_length != 0
                    or not usage.critical or not usage.value.key_cert_sign
                    or not isinstance(ca.signature_hash_algorithm, hashes.SHA256)
                    or not ca.not_valid_before_utc <= now < ca.not_valid_after_utc):
                raise ValueError("CA or signing key does not match the site's issuer profile")
            ca.verify_directly_issued_by(ca)
            state.local_pki.cipher = Fernet(config["key"].encode())
            with state.db:
                state.local_pki.add_ca(identifier(), site, ca, key, now, "local-operator", "import_ca")
        except Exception as exc:
            parser.error("CA import failed: " + (str(exc) if type(exc) in (ValueError, PkiError) else type(exc).__name__))
        print("Site CA imported. Remove the transfer files according to your key-store procedure.")
        return
    hosts = [os.environ.get("BMS_USER_HOST", ""), os.environ.get("BMS_ADMIN_HOST", "")]
    if len(set(hosts)) != 2 or not all(re.fullmatch(r"[a-z0-9.-]+", host) for host in hosts):
        parser.error("Configure two distinct hostnames in BMS_USER_HOST and BMS_ADMIN_HOST")
    access = Access(args.database, config["admin_hash"], "https://" + hosts[0], "https://" + hosts[1], config["key"])
    access.conn.execute("PRAGMA foreign_keys=ON")
    state.device_cipher = access.cipher
    state.local_pki.cipher = access.cipher
    state.pki_admin_totp = config.get("pki_admin_totp")
    with state.market_executor, closing(access.conn), closing(state.db), PortalServer(("127.0.0.1", int(os.environ.get("BMS_PORT", "8795"))), Handler) as server:
        server.hosts = dict(zip(hosts, ("user", "admin")))
        server.state = state
        server.access = access
        server.serve_forever()


if __name__ == "__main__":
    main()
