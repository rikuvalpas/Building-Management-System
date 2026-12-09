#!/usr/bin/env python3
"""Building management service behind an HTTPS reverse proxy."""
import argparse
from contextlib import closing
import getpass
import hashlib
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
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

ROOT = Path(__file__).resolve().parent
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
CREATE TABLE IF NOT EXISTS grants(user_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, scope TEXT, scope_id TEXT, role TEXT NOT NULL,
 PRIMARY KEY(user_id, scope, scope_id));
CREATE TABLE IF NOT EXISTS dashboards(user_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, layout TEXT NOT NULL);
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
        self.db.executescript(SCHEMA)
        self.modules = {}
        self.adapters = {}
        self.widgets = {}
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
                if (set(widget) != {"id", "label", "metric", "unit", "decimals"}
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
            self.adapters[asset["id"]] = module.Adapter()
        return self.adapters[asset["id"]]

    def asset_status(self, asset):
        relay = self.adapter(asset)
        if relay:
            return relay.status(time.monotonic())
        sample = self.one("SELECT * FROM samples WHERE asset_id=?", asset["id"])
        if asset["kind"] == "sensor" and sample and time.time() - sample["observed"] < 900:
            return {**json.loads(sample["data"]), "online": True, "observed": sample["observed"]}
        return {"online": False}

    def device_exchange(self, token, body):
        match = re.fullmatch(r"Bearer ([0-9a-f]{64})", token)
        device = self.one("SELECT * FROM devices WHERE token=?", digest(match[1])) if match else None
        require(device, "Invalid or revoked device token", 401)
        asset = self.find("assets", device["asset_id"])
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
        return adapter.exchange(body, time.monotonic(), device["id"], asset["id"])

    def admin_data(self):
        return {
            "users": self.rows("SELECT id,username FROM accounts ORDER BY username"),
            "entities": self.rows("SELECT * FROM entities ORDER BY name"),
            "assets": self.rows("SELECT * FROM assets ORDER BY name"),
            "devices": self.rows("SELECT id,asset_id,token IS NOT NULL AS active FROM devices"),
            "grants": self.rows("SELECT * FROM grants"),
            "kinds": {"sensor": "Sensor or meter", **{k: m.TITLE for k, m in self.modules.items()}},
            "audit": self.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 50"),
        }

    def admin_change(self, action, body, actor):
        new_id = identifier()
        if action == "entity":
            kind, parent = body.get("kind"), body.get("parent") or None
            require(isinstance(kind, str) and (kind == "organization" or kind in PARENTS), "Select an entity type")
            record = self.find("entities", parent)
            require((kind == "organization" and parent is None) or
                    (record and record["kind"] in PARENTS.get(kind, set())), "Select an allowed parent")
            self.db.execute("INSERT INTO entities VALUES(?,?,?,?)", (new_id, kind, label(body.get("name")), parent))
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
        elif action in ("issue", "revoke-device"):
            asset = self.find("assets", body.get("asset"))
            require(asset, "Select an asset")
            old = self.one("SELECT * FROM devices WHERE asset_id=?", asset["id"])
            if action == "revoke-device":
                require(old, "Register the device first")
                self.db.execute("UPDATE devices SET token=NULL WHERE id=?", (old["id"],))
                self.adapters.pop(asset["id"], None)
            else:
                token = secrets.token_hex(32)
                device_id = old["id"] if old else new_id
                self.db.execute("INSERT INTO devices VALUES(?,?,?) ON CONFLICT(asset_id) DO UPDATE SET token=excluded.token",
                                (device_id, asset["id"], digest(token)))
                self.adapters.pop(asset["id"], None)
                return {"token": token, "device": device_id}
        else:
            raise RequestError(404, "Unknown administrative action")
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
        return {"entities": [entity for entity in all_entities if entity["id"] in visible],
                "assets": assets, "widgets": list(self.widgets.values()), "layout": layout}

    def save_dashboard(self, user, layout):
        require(isinstance(layout, list) and len(layout) <= 40, "Use up to 40 widgets")
        previous = self.one("SELECT layout FROM dashboards WHERE user_id=?", user["id"])
        existing = json.loads(previous["layout"]) if previous else []
        for item in layout:
            require(isinstance(item, dict) and set(item) == {"id", "widget", "asset"} and
                    all(isinstance(value, str) and len(value) <= 120 for value in item.values()), "Invalid widget")
            if item in existing:
                continue
            asset = self.find("assets", item["asset"])
            require(asset and self.permission(user, asset["entity_id"], asset["id"]), "Asset not available", 403)
            widget = self.widgets.get(item["widget"])
            module = self.modules.get(asset["kind"])
            metrics = module.METRICS if module else SENSOR_METRICS if asset["kind"] == "sensor" else ()
            require(widget and widget["metric"] in metrics, "Widget unavailable for this asset")
        require(len({item["id"] for item in layout}) == len(layout), "Duplicate dashboard widget")
        self.db.execute("INSERT OR REPLACE INTO dashboards VALUES(?,?)", (user["id"], json.dumps(layout)))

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
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; worker-src 'self' blob:; "
                         "style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        for name, value in cookies:
            expiry = "" if value else "; Max-Age=0"
            self.send_header("Set-Cookie", f"{COOKIES[name]}={value}; Path=/; Secure; HttpOnly; SameSite=Strict{expiry}")
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        lengths = self.headers.get_all("Content-Length", [])
        require(not self.headers.get("Transfer-Encoding") and len(lengths) == 1 and lengths[0].isdigit(),
                "Invalid request framing")
        length = int(lengths[0])
        require(0 < length <= 32768, "Invalid request size", 413)
        require(self.headers.get_content_type() == "application/json", "Use JSON", 415)
        body = json.loads(self.rfile.read(length), parse_constant=lambda _: require(False, "Invalid JSON number"))
        require(isinstance(body, dict), "Expected a JSON object")
        return body

    def cookie(self, name):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIES[name])
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def handle_request(self, method):
        state = self.server.state
        host = self.headers.get("Host", "").lower()
        portal = self.server.hosts.get(host)
        require(portal, "Unknown website", 404)
        path = urlsplit(self.path).path
        if method == "POST" and path == "/device/exchange" and portal == "user":
            return (*state.device_exchange(self.headers.get("Authorization", ""), self.body()), None)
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
        if method == "GET":
            if path == "/api/account":
                return 200, user, None
            if path == "/api/data":
                data = state.admin_data() if portal == "admin" else state.user_data(user)
                return 200, data, None
        if method == "POST":
            if portal == "admin" and path.startswith("/api/admin/"):
                return 200, state.admin_change(path.removeprefix("/api/admin/"), body, user), None
            if portal == "user" and path == "/api/dashboard":
                state.save_dashboard(user, body.get("layout"))
                return 200, {"saved": True}, None
            if portal == "user" and path == "/api/command":
                return (*state.send_command(user, body), None)
        raise RequestError(404, "Unknown endpoint")

    def dispatch(self, method):
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                 "/style.css": ("style.css", "text/css; charset=utf-8"),
                 "/auth.js": ("auth.js", "text/javascript; charset=utf-8"),
                 "/vendor/altcha.min.js": ("vendor/altcha.min.js", "text/javascript; charset=utf-8")}
        path = urlsplit(self.path).path
        portal = self.server.hosts.get(self.headers.get("Host", "").lower())
        if method == "GET" and portal and (path in {"/login", "/account", "/smtp", "/sign-in-access", "/users"}):
            if path != "/login" and (path == "/account") != (portal == "user"):
                return self.reply(404, {"error": "Unknown page"})
            html = (ROOT / "web/auth.html").read_text().replace("PORTAL_ROLE", portal)
            return self.reply(200, html.encode(), "text/html; charset=utf-8")
        if method == "GET" and path in files and self.headers.get("Host", "").lower() in self.server.hosts:
            file, mime = files[path]
            return self.reply(200, (ROOT / "web" / file).read_bytes(), mime)
        try:
            with self.server.state.db:
                code, data, cookie = self.handle_request(method)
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
    def service_actions(self):
        self.access.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", type=Path, default=Path(os.environ.get("BMS_DATABASE", "/var/lib/bms/bms.sqlite3")))
    parser.add_argument("--modules", type=Path, default=Path(os.environ.get("BMS_MODULES", "/usr/share/bms/modules")))
    parser.add_argument("--widgets", type=Path, default=Path(os.environ.get("BMS_WIDGETS", "/usr/share/bms/widget-modules")))
    parser.add_argument("--create-admin", action="store_true", help="Initialize or reset the administrator password")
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
    hosts = [os.environ.get("BMS_USER_HOST", ""), os.environ.get("BMS_ADMIN_HOST", "")]
    if len(set(hosts)) != 2 or not all(re.fullmatch(r"[a-z0-9.-]+", host) for host in hosts):
        parser.error("Configure two distinct hostnames in BMS_USER_HOST and BMS_ADMIN_HOST")
    access = Access(args.database, config["admin_hash"], "https://" + hosts[0], "https://" + hosts[1], config["key"])
    access.conn.execute("PRAGMA foreign_keys=ON")
    with closing(access.conn), closing(state.db), PortalServer(("127.0.0.1", int(os.environ.get("BMS_PORT", "8795"))), Handler) as server:
        server.hosts = dict(zip(hosts, ("user", "admin")))
        server.state = state
        server.access = access
        server.serve_forever()


if __name__ == "__main__":
    main()
