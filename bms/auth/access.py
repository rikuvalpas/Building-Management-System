"""Account storage, expiring proofs and portal authentication."""
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import smtplib

from . import alerts
from .scheduling import INDOOR_SENSOR
from .market_prices import MARKETS, MarketPrices
import sqlite3
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from altcha import create_challenge, verify_solution
from cryptography.fernet import Fernet
from fido2.server import Fido2Server
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import AttestedCredentialData, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
from .tuya_weather import (DEFAULT_FRESHNESS_MINUTES, DEFAULT_POLL_MINUTES, ENDPOINTS,
                          MAX_FRESHNESS_MINUTES, MAX_POLL_MINUTES, MIN_FRESHNESS_MINUTES, WeatherMonitor)

USER = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\Z")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z")
DEVICE_TOKEN = re.compile(r"[0-9a-f]{64}")
DEFAULT_POLL_INTERVAL = 1
DEFAULT_OFFLINE_TIMEOUT = 9
MAX_POLL_INTERVAL = 60
MAX_OFFLINE_TIMEOUT = 600


class AccessError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def password_hash(password):
    if not 12 <= len(password) <= 256:
        raise AccessError("Use a password of 12 to 256 characters.")
    salt = secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=32768,
                            r=8, p=1, maxmem=64 * 1024 * 1024)
    return salt + ":" + digest.hex()


def password_ok(password, record):
    if not 1 <= len(password) <= 256:
        return False
    salt, expected = record.split(":")
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=32768,
                            r=8, p=1, maxmem=64 * 1024 * 1024)
    return hmac.compare_digest(digest.hex(), expected)


def text(body, key, size=256):
    value = body.get(key, "")
    if (not isinstance(value, str) or len(value) > size
            or re.search(r"[\ud800-\udfff]", value)):
        raise AccessError("Invalid input.")
    return value


def origin(host, port):
    if not HOST.fullmatch(host) or "." not in host or not 1 <= port <= 65535:
        raise ValueError("Configure a DNS hostname and valid port for each portal.")
    return "https://" + host + (f":{port}" if port != 443 else "")


def totp_step(seed, code, after):
    # Same RFC 6238 algorithm and replay guard as the Email Forwarding Platform.
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    key = base64.b32decode(seed)
    now = int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if step <= after:
            continue
        digest = hmac.digest(key, step.to_bytes(8, "big"), "sha1")
        offset = digest[-1] & 15
        number = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1000000
        if hmac.compare_digest(f"{number:06d}", code):
            return step
    return None


def key_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def challenge_id(challenge):
    return key_hash(json.dumps(challenge, sort_keys=True, separators=(",", ":")))


def address_in_networks(value, networks):
    if not networks:
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return any(address in ipaddress.ip_network(entry) for entry in networks)


class Mailer:
    def __init__(self):
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.capacity = BoundedSemaphore(12)

    def queue(self, settings, address, subject, content):
        if self.capacity.acquire(blocking=False):
            future = self.executor.submit(self.send, settings, address, subject, content)
            future.add_done_callback(lambda _: self.capacity.release())
        else:
            print("SMTP queue is full", file=sys.stderr)

    @staticmethod
    def send(settings, address, subject, content):
        message = EmailMessage()
        message["From"] = settings["sender"]
        message["To"] = address
        message["Subject"] = subject
        message.set_content(content)
        context = ssl.create_default_context()
        try:
            if settings["mode"] == "tls":
                connection = smtplib.SMTP_SSL(settings["host"], settings["port"],
                                             timeout=5, context=context)
            else:
                connection = smtplib.SMTP(settings["host"], settings["port"], timeout=5)
            with connection:
                if settings["mode"] == "starttls":
                    connection.starttls(context=context)
                connection.login(settings["username"], settings["password"])
                connection.send_message(message)
        except (OSError, smtplib.SMTPException, ValueError) as exc:
            print(f"SMTP delivery failed ({type(exc).__name__})", file=sys.stderr)


class Access:
    def __init__(self, path, admin_hash, user_origin, admin_origin, encryption_key, legacy_device_token=""):
        if not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{128}", admin_hash):
            raise ValueError("Configure CZ25_ADMIN_PASSWORD_HASH.")
        self.cipher = Fernet(encryption_key.encode())
        self.alert_candidates = {}
        self.prices = MarketPrices()
        self.captcha_key = secrets.token_bytes(32)
        self.admin_hash = admin_hash
        self.dummy_hash = password_hash(secrets.token_hex(16))
        self.origins = {"user": user_origin, "admin": admin_origin}
        host = urlsplit(user_origin).hostname
        self.fido = Fido2Server(PublicKeyCredentialRpEntity(id=host, name="CZ25 Controller"),
                               verify_origin=lambda actual: actual == user_origin)
        self.fido.timeout = 120000
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL, settings TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY, role TEXT NOT NULL,
                owner TEXT NOT NULL, expires REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proofs (
                scope TEXT NOT NULL, owner TEXT NOT NULL, value TEXT NOT NULL,
                expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(scope, owner)
            );
            CREATE TABLE IF NOT EXISTS limits (
                key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS account_alerts (
                owner TEXT PRIMARY KEY, active TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS price_market (
                id INTEGER PRIMARY KEY CHECK(id=1), zone TEXT NOT NULL, device INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS smtp (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT);
            CREATE TABLE IF NOT EXISTS admin_login_policy (
                id INTEGER PRIMARY KEY CHECK(id=1), networks TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS esp32 (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT);
            CREATE TABLE IF NOT EXISTS portal_display (
                id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS device_timing_cache (
                id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS weather_integrations (id TEXT PRIMARY KEY, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS room_sensor_drafts (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS schedule_cache (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS system_health (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL);
        """)
        # Administrator sessions are invalidated when system configuration is reloaded.
        with self.conn:
            self.conn.execute("DELETE FROM sessions WHERE role='admin'")
            if DEVICE_TOKEN.fullmatch(legacy_device_token):
                self.conn.execute("INSERT OR IGNORE INTO esp32 VALUES (1,?)",
                                  (self.encrypt({"token": legacy_device_token}),))
        self.weather = WeatherMonitor()
        self.mailer = Mailer()
        self.health_candidates = {}
        self.gc_at = 0

    def cleanup(self):
        now = time.time()
        if now >= self.gc_at:
            with self.conn:
                for table in ("sessions", "proofs", "limits"):
                    self.conn.execute(f"DELETE FROM {table} WHERE expires <= ?", (now,))
            self.gc_at = now + 60

    def rate(self, key, limit, seconds):
        now = time.time()
        row = self.conn.execute("""
            INSERT INTO limits VALUES (?, 1, ?)
            ON CONFLICT(key) DO UPDATE SET
                count=CASE WHEN expires <= ? THEN 1 ELSE min(count+1, ?) END,
                expires=CASE WHEN expires <= ? THEN excluded.expires ELSE expires END
            RETURNING count
        """, (key, now + seconds, now, limit + 1, now)).fetchone()
        if row["count"] > limit:
            raise AccessError("Too many attempts. Try again later.", 429)

    def account(self, value, *, by_id=False):
        column = "id" if by_id else "username"
        return self.conn.execute(f"SELECT * FROM accounts WHERE {column}=?", (value,)).fetchone()

    def captcha_challenge(self, role, ip):
        self.rate("captcha:" + key_hash(ip), 30, 60)
        challenge = create_challenge(
            algorithm="PBKDF2/SHA-256", cost=5000, key_prefix="00",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            hmac_secret=self.captcha_key,
        ).to_dict()
        self.proof(f"captcha:{role}:{key_hash(ip)}", challenge_id(challenge), {})
        return challenge

    def require_captcha(self, role, ip, body):
        try:
            payload = text(body, "altcha", 8192)
            decoded = json.loads(base64.b64decode(payload, validate=True))
            identifier = challenge_id(decoded["challenge"])
            # Match and consume a locally issued challenge before running the verifier.
            issued = self.conn.execute(
                "DELETE FROM proofs WHERE scope=? AND owner=? AND expires>?",
                (f"captcha:{role}:{key_hash(ip)}", identifier, time.time()),
            )
            if issued.rowcount and verify_solution(payload, self.captcha_key).verified:
                return
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            pass
        raise AccessError("Complete the bot protection check and try again.")

    def session(self, role, token):
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return None
        row = self.conn.execute(
            "SELECT owner FROM sessions WHERE token=? AND role=? AND expires>?",
            (key_hash(token), role, time.time())).fetchone()
        if row is None or (role != "admin" and self.account(row["owner"], by_id=True) is None):
            return None
        return row["owner"]

    def issue(self, role, owner):
        token = secrets.token_urlsafe(32)
        hours = {"admin": 2, "user": 12, "pending": 5 / 60}[role]
        self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                          (key_hash(token), role, owner, time.time() + hours * 3600))
        return token

    def revoke(self, owner):
        self.conn.execute("DELETE FROM sessions WHERE owner=?", (owner,))
        self.conn.execute("DELETE FROM proofs WHERE owner=?", (owner,))

    def proof(self, scope, owner, data, seconds=300):
        self.conn.execute("INSERT OR REPLACE INTO proofs VALUES (?,?,?,?,0)",
                          (scope, owner, self.encrypt(data), time.time() + seconds))

    def consume(self, scope, owner, code=None):
        row = self.conn.execute("SELECT * FROM proofs WHERE scope=? AND owner=? AND expires>?",
                                (scope, owner, time.time())).fetchone()
        if row is None or row["attempts"] >= 5:
            raise AccessError("The challenge expired or has too many attempts.")
        data = self.decrypt(row["value"])
        if code is not None and not hmac.compare_digest(key_hash(code), data["code"]):
            self.conn.execute("UPDATE proofs SET attempts=attempts+1 WHERE scope=? AND owner=?",
                              (scope, owner))
            raise AccessError("Invalid code.")
        self.conn.execute("DELETE FROM proofs WHERE scope=? AND owner=?", (scope, owner))
        return data

    def active_alerts(self, owner):
        row = self.conn.execute("SELECT active FROM account_alerts WHERE owner=?", (owner,)).fetchone()
        return json.loads(row["active"]) if row else {}

    def check_alerts(self, telemetry, now):
        rows = self.conn.execute("SELECT id, settings FROM accounts WHERE settings != '{}'").fetchall()
        smtp = self.smtp()
        candidates = {}
        outgoing = []
        readings = None
        with self.conn:
            for row in rows:
                cfg = self.config(row)
                preferences = cfg.get("alerts")
                if not preferences:
                    continue
                preferences = {**alerts.DEFAULTS, **preferences}
                if readings is None and preferences["temperature"] and preferences["sensors"] != [INDOOR_SENSOR]:
                    readings = self.temperature_sensors()
                owner = row["id"]
                active = self.active_alerts(owner)
                updated = dict(active)
                for rule, message in alerts.conditions(preferences, telemetry, active, readings or {}).items():
                    if message is False:
                        updated.pop(rule, None)
                    elif message and rule not in active:
                        key = (owner, rule)
                        started = self.alert_candidates.get(key, now)
                        if now - started < alerts.DELAY:
                            candidates[key] = started
                            continue
                        updated[rule] = {"message": message, "since": time.time()}
                        if smtp:
                            for address in cfg.get("emails", []):
                                outgoing.append((address, message))
                if updated != active:
                    self.conn.execute("INSERT OR REPLACE INTO account_alerts VALUES (?,?)",
                                      (owner, json.dumps(updated)))
        self.alert_candidates = candidates
        for address, message in outgoing:
            self.mailer.queue(smtp, address, "Heat pump alert", message)

    def health_view(self):
        row = self.conn.execute("SELECT data FROM system_health WHERE id=1").fetchone()
        return json.loads(row["data"]) if row else {"active": {}, "history": [], "clock_boot": None}

    def check_health(self, checks, now, clock=None):
        view = self.health_view()
        events = []
        wall = time.time()
        for key, (state, failure, recovery) in checks.items():
            active = key in view["active"]
            if state is not True or active:
                self.health_candidates.pop(key, None)
            if state is True and not active:
                first = self.health_candidates.setdefault(key, now)
                if now - first < 5:
                    continue
                view["active"][key] = {"message": failure, "since": wall}
                events.append({"message": failure, "since": wall, "recovered": False})
            elif state is False and active:
                del view["active"][key]
                events.append({"message": recovery, "since": wall, "recovered": True})
        if clock and clock[0] != view["clock_boot"]:
            view["clock_boot"] = clock[0]
            if clock[1]:
                events.append({"message": f"ESP32 clock synchronization recovered after {clock[1]} seconds at startup.",
                               "since": wall, "recovered": True})
        elif not events:
            return
        view["history"] = (list(reversed(events)) + view["history"])[:20]
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO system_health VALUES (1,?)", (json.dumps(view),))
        if not events or not (smtp := self.smtp()):
            return
        recipients = {email for row in self.conn.execute("SELECT settings FROM accounts")
                      for email in self.config(row).get("emails", [])}
        for event in events:
            subject = "Heat pump system recovery" if event["recovered"] else "Heat pump system alert"
            for address in recipients:
                self.mailer.queue(smtp, address, subject, event["message"])

    def smtp(self):
        row = self.conn.execute("SELECT data FROM smtp WHERE id=1").fetchone()
        return self.decrypt(row["data"]) if row else None

    def send_code(self, scope, owner, recipients, payload=None):
        settings = self.smtp()
        if not settings:
            raise AccessError("Email delivery is unavailable.", 503)
        self.rate("mail:" + scope + ":" + owner, 3, 600)
        code = f"{secrets.randbelow(10**8):08d}"
        self.proof(scope, owner, {"code": key_hash(code), **(payload or {})})
        subjects = {"verify-email": "Verify your email address", "email-mfa": "Your sign-in code",
                    "recovery": "Your password recovery code"}
        for address in recipients:
            self.mailer.queue(settings, address, subjects[scope],
                              f"Your CZ25 Controller code is {code}. It expires in five minutes.")

    def encrypt(self, data):
        return self.cipher.encrypt(json.dumps(data).encode()).decode()

    def decrypt(self, value):
        return json.loads(self.cipher.decrypt(value.encode()))

    def config(self, row):
        return self.decrypt(row["settings"]) if row["settings"] != "{}" else {}

    def settings(self, owner, cfg):
        self.conn.execute("UPDATE accounts SET settings=? WHERE id=?", (self.encrypt(cfg), owner))

    def methods(self, cfg):
        return [name for name in ("passkey", "totp", "email") if cfg.get(name)]

    def device_token(self):
        row = self.conn.execute("SELECT data FROM esp32 WHERE id=1").fetchone()
        return self.decrypt(row["data"])["token"] if row else None

    def device_timing(self):
        row = self.conn.execute("SELECT data FROM device_timing_cache WHERE id=1").fetchone()
        return json.loads(row["data"]) if row else None

    def store_device_timing(self, timing):
        with self.conn:
            if timing is None:
                self.conn.execute("DELETE FROM device_timing_cache")
            else:
                self.conn.execute("INSERT OR REPLACE INTO device_timing_cache VALUES (1,?)", (json.dumps(timing),))

    def portal_name(self):
        row = self.conn.execute("SELECT name FROM portal_display WHERE id=1").fetchone()
        return row["name"] if row else "Panasonic CS-CZ25TKE"

    def weather_configs(self):
        return {row["id"]: self.decrypt(row["data"]) for row in
                self.conn.execute("SELECT id, data FROM weather_integrations ORDER BY id")}

    def weather_readings(self):
        readings = []
        for identifier, config in self.weather_configs().items():
            result = self.weather.snapshot(identifier, config)
            stations = []
            for station in result["stations"]:
                sensors = []
                for sensor in station["sensors"]:
                    legacy = sensor.get("legacy", {})
                    sensors.append({
                        "name": sensor["name"], "online": sensor["online"], "unverified": sensor["unverified"],
                        "temperature_c": sensor["temperature_c"], "humidity": sensor["humidity"],
                        "last_reported_temperature_c": legacy.get("va_temperature"),
                        "last_reported_humidity": legacy.get("va_humidity"),
                    })
                stations.append({"name": station["name"], "online": station["online"], "sensors": sensors})
            readings.append({"name": config["name"], "checked_at": result["checked_at"],
                             "error": bool(result["error"]), "stations": stations})
        return readings

    def temperature_sensors(self):
        catalog = {}
        for identifier, config in self.weather_configs().items():
            result = self.weather.snapshot(identifier, config)
            if result["checked_at"] is None:
                continue
            for station in result["stations"]:
                for sensor in station["sensors"]:
                    if not sensor["has_temperature"]:
                        continue
                    key = key_hash(identifier + ":" + sensor["id"])[:16]
                    online = station["online"] and sensor["online"] and result["fresh_for_s"] > 0
                    catalog[key] = {"name": f'{config["name"]} / {station["name"]} / {sensor["name"]}',
                                    "online": online, "unverified": sensor["unverified"],
                                    "temperature_c": sensor["temperature_c"] if online else None,
                                    "fresh_for_s": sensor.get("fresh_for_s", 0) if online else 0}
        return catalog

    def room_sensor_drafts(self):
        row = self.conn.execute("SELECT data FROM room_sensor_drafts WHERE id=1").fetchone()
        return json.loads(row["data"]) if row else {}

    def store_room_sensor_drafts(self, drafts):
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO room_sensor_drafts VALUES (1,?)",
                              (json.dumps(drafts),))

    def schedule_snapshot(self):
        row = self.conn.execute("SELECT data FROM schedule_cache WHERE id=1").fetchone()
        return json.loads(row["data"]) if row else None

    def store_schedule_snapshot(self, snapshot):
        with self.conn:
            if snapshot is None:
                self.conn.execute("DELETE FROM schedule_cache")
            else:
                self.conn.execute("INSERT OR REPLACE INTO schedule_cache VALUES (1,?)", (json.dumps(snapshot),))

    def weather_admin(self, action, body):
        configs = self.weather_configs()
        if action == "weather-integrations":
            return {"integrations": [
                {"id": identifier, "poll_minutes": DEFAULT_POLL_MINUTES,
                 "freshness_minutes": DEFAULT_FRESHNESS_MINUTES,
                 **{key: value for key, value in config.items() if key != "secret"},
                 "reading": self.weather.snapshot(identifier, config)}
                for identifier, config in configs.items()
            ], "regions": list(ENDPOINTS)}
        identifier = text(body, "id", 32)
        old = configs.get(identifier)
        if identifier and old is None:
            raise AccessError("Unknown weather integration.", 404)
        if action == "weather-test" and old:
            self.weather.test(identifier)
            return {"previous_check": self.weather.snapshot(identifier, old)["checked_at"]}
        if action == "weather-status" and old:
            return {"reading": self.weather.snapshot(identifier, old)}
        if action == "weather-delete" and old:
            self.conn.execute("DELETE FROM weather_integrations WHERE id=?", (identifier,))
            return {}
        if action != "weather-save":
            raise AccessError("Unknown weather integration action.", 404)
        if not old and len(configs) >= 8:
            raise AccessError("You can configure up to eight weather integrations.")
        name = text(body, "name", 80).strip()
        region = text(body, "region", 32)
        access_id = text(body, "access_id", 128).strip()
        secret = text(body, "secret", 256).strip()
        if not secret and old and (region, access_id) == (old["region"], old["access_id"]):
            secret = old["secret"]
        poll_minutes = body.get("poll_minutes", old.get("poll_minutes", DEFAULT_POLL_MINUTES)
                                if old else DEFAULT_POLL_MINUTES)
        if type(poll_minutes) is not int or not DEFAULT_POLL_MINUTES <= poll_minutes <= MAX_POLL_MINUTES:
            raise AccessError("Choose a polling interval from 1 to 60 minutes.")
        freshness_minutes = body.get("freshness_minutes", (old or {}).get("freshness_minutes",
                                                                         DEFAULT_FRESHNESS_MINUTES))
        if (type(freshness_minutes) is not int or
                not MIN_FRESHNESS_MINUTES <= freshness_minutes <= MAX_FRESHNESS_MINUTES):
            raise AccessError("Choose a reading freshness limit from 15 to 120 minutes.")
        ipv4 = body.get("ipv4", False)
        if not name or region not in ENDPOINTS or not access_id or not secret or type(ipv4) is not bool:
            raise AccessError("Enter a name, region, Access ID and Access Secret.")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", access_id):
            raise AccessError("Enter a valid Tuya Access ID.")
        gateways = []
        seen = set()
        for line in text(body, "gateways", 4096).splitlines():
            if not line.strip():
                continue
            gateway, _, label = (part.strip() for part in line.partition("|"))
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", gateway) or len(label) > 80:
                raise AccessError("Enter one gateway device ID per line, optionally followed by | and a label.")
            if gateway in seen:
                raise AccessError("A gateway device ID can only appear once per integration.")
            seen.add(gateway)
            gateways.append({"id": gateway, "name": label or f"Station {len(gateways) + 1}"})
        if not 1 <= len(gateways) <= 8:
            raise AccessError("Enter between one and eight weather station gateway IDs.")
        config = dict(name=name, region=region, access_id=access_id, secret=secret, ipv4=ipv4, gateways=gateways,
                      poll_minutes=poll_minutes, freshness_minutes=freshness_minutes)
        identifier = identifier or secrets.token_hex(16)
        self.conn.execute("INSERT OR REPLACE INTO weather_integrations VALUES (?,?)",
                          (identifier, self.encrypt(config)))
        return {"id": identifier}

    def admin_login_networks(self):
        row = self.conn.execute("SELECT networks FROM admin_login_policy WHERE id=1").fetchone()
        return json.loads(row["networks"]) if row else []

    def save_admin_login_networks(self, body, ip):
        if "networks" not in body:
            raise AccessError("Provide the administrator sign-in allowlist.")
        entries = re.split(r"[,\s]+", text(body, "networks", 4096).strip(" ,\r\n\t"))
        entries = [entry for entry in entries if entry]
        if len(entries) > 64:
            raise AccessError("Enter at most 64 IP addresses or networks.")
        networks = []
        for entry in entries:
            try:
                if "%" in entry:
                    raise ValueError
                if "/" not in entry:
                    address = ipaddress.ip_address(entry)
                    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                        address = address.ipv4_mapped
                    networks.append(str(address))
                else:
                    network = ipaddress.ip_network(entry)
                    if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped:
                        network = ipaddress.IPv4Network(
                            (network.network_address.ipv4_mapped, network.prefixlen - 96))
                    networks.append(str(network))
            except ValueError:
                raise AccessError(f"Invalid IP address or network: {entry[:80]}") from None
        networks = list(dict.fromkeys(networks))
        if not address_in_networks(ip, networks):
            raise AccessError("Include your current IP address or network before saving.")
        self.conn.execute("INSERT OR REPLACE INTO admin_login_policy VALUES (1,?)",
                          (json.dumps(networks),))
        return {"networks": networks}

    def price_market(self):
        row = self.conn.execute("SELECT zone FROM price_market WHERE id=1").fetchone()
        return row["zone"] if row and row["zone"] in MARKETS else "FI"

    def device_supplies_market(self):
        row = self.conn.execute("SELECT device FROM price_market WHERE id=1").fetchone()
        return bool(row and row["device"])

    def store_price_market(self, market, device=False):
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO price_market VALUES (1,?,?)", (market, device))

    def admin(self, action, body, ip):
        if action == "price-market":
            return {"market": self.price_market(), "markets": {key: market[0] for key, market in MARKETS.items()}}
        if action == "save-price-market":
            market = text(body, "market", 24)
            if market not in MARKETS:
                raise AccessError("Choose a supported electricity market.")
            revision = body.get("revision")
            if revision is not None and (type(revision) is not int or not 0 <= revision < 2**31):
                raise AccessError("Reload the market selection.")
            return {"zone": market, "revision": revision}
        if action in ("weather-integrations", "weather-test", "weather-status", "weather-save", "weather-delete"):
            return self.weather_admin(action, body)
        if action == "display":
            return {"name": self.portal_name()}
        if action == "display-save":
            name = text(body, "name", 80).strip()
            if not name or not name.isprintable():
                raise AccessError("Enter a header name with 1 to 80 printable characters.")
            self.conn.execute("INSERT OR REPLACE INTO portal_display VALUES (1,?)", (name,))
            return {"name": name}
        if action == "esp32":
            return {"configured": self.device_token() is not None}
        if action in ("room-sensors", "save-room-sensors", "save-room-sensor-slot", "save-room-reference",
                      "save-ble-receiver", "save-ble-sensor"):
            return {}
        if action == "esp32-save-timing":
            poll, offline = body.get("poll_interval_s"), body.get("offline_timeout_s")
            if type(poll) is not int or not 1 <= poll <= MAX_POLL_INTERVAL:
                raise AccessError("Enter a whole polling interval from 1 to 60 seconds.")
            if type(offline) is not int or not 2 * poll + 3 <= offline <= MAX_OFFLINE_TIMEOUT:
                raise AccessError(f"Enter an offline timeout from {2 * poll + 3} to 600 seconds for this polling interval.")
            revision = body.get("revision")
            if type(revision) is not int or not 0 <= revision < 2**31:
                raise AccessError("Reload the ESP32 timing before editing.")
            proposal = dict(poll_interval_s=poll, offline_timeout_s=offline, revision=revision)
            if "passive" in body:
                if type(body["passive"]) is not bool:
                    raise AccessError("Select a valid passive mode setting.")
                proposal["passive"] = body["passive"]
            return proposal
        if action == "esp32-reveal":
            return {"token": self.device_token()}
        if action == "esp32-save":
            token = secrets.token_hex(32) if body.get("generate") is True else text(body, "token", 64).strip()
            if not DEVICE_TOKEN.fullmatch(token):
                raise AccessError("Enter a token with 64 lowercase hexadecimal characters.")
            changed = self.device_token() != token
            if changed:
                self.conn.execute("INSERT OR REPLACE INTO esp32 VALUES (1,?)", (self.encrypt({"token": token}),))
                self.conn.execute("DELETE FROM schedule_cache")
                self.conn.execute("DELETE FROM device_timing_cache")
            return {"changed": changed}
        if action == "login-policy":
            return {"networks": self.admin_login_networks(), "client_ip": ip}
        if action == "save-login-policy":
            return self.save_admin_login_networks(body, ip)
        if action == "users":
            rows = self.conn.execute("SELECT id, username FROM accounts ORDER BY username")
            return {"users": [dict(row) for row in rows]}
        if action == "smtp":
            settings = self.smtp()
            return {"smtp": {k: v for k, v in settings.items() if k != "password"}
                    if settings else None}
        if action == "save-smtp":
            settings = {key: text(body, key).strip() for key in ("host", "mode", "sender", "username")}
            settings["password"] = text(body, "password", 1024)
            old = self.smtp()
            if not settings["password"] and old and all(
                settings[key] == old[key] for key in ("host", "mode", "username")
            ) and text(body, "port", 5) == str(old["port"]):
                settings["password"] = old["password"]
            port = text(body, "port", 5)
            if (not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535
                or not re.fullmatch(r"[A-Za-z0-9:.%-]+", settings["host"])
                or settings["mode"] not in ("tls", "starttls")
                or not EMAIL.fullmatch(settings["sender"])
                or not settings["username"] or not settings["password"]):
                raise AccessError("Enter a valid SMTP server, port, sender and credentials.")
            settings["port"] = int(port)
            self.conn.execute("INSERT OR REPLACE INTO smtp VALUES (1,?)", (self.encrypt(settings),))
            return {}
        owner = text(body, "id", 64)
        row = self.account(owner, by_id=True) if owner else None
        if action == "reset-mfa" and row:
            cfg = self.config(row)
            for method in ("passkey", "totp", "last_step", "email"):
                cfg.pop(method, None)
            self.settings(owner, cfg)
            self.revoke(owner)
            return {}
        if action == "delete-user" and row:
            self.conn.execute("DELETE FROM account_alerts WHERE owner=?", (row["id"],))
            self.revoke(owner)
            self.conn.execute("DELETE FROM accounts WHERE id=?", (owner,))
            return {}
        if action != "save-user" or (owner and not row):
            raise AccessError("Unknown account or action.", 404)
        username = text(body, "username", 64).strip().lower()
        if not USER.fullmatch(username):
            raise AccessError("Use letters, digits, periods, underscores or hyphens for the username.")
        collision = self.account(username)
        if collision and collision["id"] != owner:
            raise AccessError("Username is already in use.", 409)
        password = text(body, "password")
        record = password_hash(password) if password or not row else row["password"]
        if row:
            self.revoke(owner)
            self.conn.execute("UPDATE accounts SET username=?, password=? WHERE id=?",
                              (username, record, owner))
        else:
            self.conn.execute("INSERT INTO accounts(id,username,password) VALUES (?,?,?)",
                              (secrets.token_hex(16), username, record))
        return {}

    def credentials(self, cfg):
        return [AttestedCredentialData(websafe_decode(cfg["passkey"]))] if cfg.get("passkey") else []

    def passkey(self, operation, subject, owner, row, cfg, body):
        scope = "passkey-" + operation
        if subject == "start":
            if operation == "register":
                user = PublicKeyCredentialUserEntity(
                    id=bytes.fromhex(row["id"]), name=row["username"], display_name=row["username"])
                options, state = self.fido.register_begin(
                    user, self.credentials(cfg), user_verification="required", resident_key_requirement="preferred")
            else:
                options, state = self.fido.authenticate_begin(
                    self.credentials(cfg), user_verification="required")
            self.proof(scope, owner, state, 120)
            return json.loads(json.dumps(dict(options)))
        state = self.consume(scope, owner)
        try:
            if operation == "register":
                result = self.fido.register_complete(state, body.get("credential", {}))
                if result.credential_data is None:
                    raise ValueError
                cfg["passkey"] = websafe_encode(result.credential_data)
            else:
                self.fido.authenticate_complete(state, self.credentials(cfg), body.get("credential", {}))
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError):
            raise AccessError("Passkey verification failed.") from None
        return {}

    def handle(self, role, action, body, token, pending_token, ip):
        """Run an action and return a response and any new session cookie."""
        with self.conn:
            try:
                return self.dispatch(role, action, body, token, pending_token, ip)
            except AccessError as exc:
                # Failed proofs and throttled attempts must be recorded.
                return {"error": str(exc)}, None, exc.status

    def dispatch(self, role, action, body, token, pending_token, ip):
        if (role == "admin" and action in ("login", "login-challenge")
                and not address_in_networks(ip, self.admin_login_networks())):
            raise AccessError("Administrator sign-in is not allowed from this IP address.", 403)
        if action == "login-challenge":
            return self.captcha_challenge(role, ip), None, 200
        owner = self.session(role, token)
        if action == "logout":
            if owner:
                self.conn.execute("DELETE FROM sessions WHERE token=?", (key_hash(token),))
            if role == "user" and self.session("pending", pending_token):
                self.conn.execute("DELETE FROM sessions WHERE token=?", (key_hash(pending_token),))
            return {}, ("clear", ""), 200
        if action == "login":
            self.rate("login:" + role + ":" + ip, 20, 300)
            self.require_captcha(role, ip, body)
            username = text(body, "username", 64).strip().lower()
            row = self.account(username) if role == "user" and USER.fullmatch(username) else None
            # Known accounts have a per-account limit in addition to the source limit.
            if role == "admin" or row:
                self.rate("account:" + (row["id"] if row else "admin"), 15, 300)
            record = self.admin_hash if role == "admin" else row["password"] if row else self.dummy_hash
            valid = password_ok(text(body, "password"), record)
            if not valid or (role == "user" and not row):
                raise AccessError("Invalid username or password." if role == "user" else "Invalid password.", 401)
            account_id = row["id"] if row else "admin"
            if owner:
                self.conn.execute("DELETE FROM sessions WHERE token=?", (key_hash(token),))
            methods = self.methods(self.config(row)) if row else []
            if methods:
                if self.session("pending", pending_token):
                    self.conn.execute("DELETE FROM sessions WHERE token=?", (key_hash(pending_token),))
                return {"methods": methods}, ("pending", self.issue("pending", account_id)), 200
            return {}, (role, self.issue(role, account_id)), 200
        if role == "admin":
            if not owner:
                raise AccessError("Sign in to continue.", 401)
            return self.admin(action, body, ip), None, 200
        if action in ("recover-start", "recover-finish"):
            return self.recover(action, body, ip), None, 200
        if action in ("email-send", "passkey-start", "verify"):
            return self.verify_login(action, body, pending_token, ip)
        if not owner:
            raise AccessError("Sign in to continue.", 401)
        row = self.account(owner, by_id=True)
        return self.account_action(action, body, owner, row, token), None, 200

    def verify_login(self, action, body, token, ip):
        owner = self.session("pending", token)
        if not owner:
            raise AccessError("Sign in again to continue.", 401)
        challenge_owner = key_hash(token)
        row = self.account(owner, by_id=True)
        cfg = self.config(row)
        self.rate("mfa-ip:" + ip, 30, 300)
        self.rate("mfa:" + owner, 15, 300)
        method = {"email-send": "email", "passkey-start": "passkey"}.get(action)
        method = method or text(body, "method", 12)
        if method not in self.methods(cfg):
            raise AccessError("That sign-in method is unavailable.")
        if action == "email-send":
            self.rate("mfa-mail:" + owner, 3, 600)
            self.send_code("email-mfa", challenge_owner, cfg["emails"])
            return {}, None, 200
        if action == "passkey-start":
            return self.passkey("authenticate", "start", challenge_owner, row, cfg, body), None, 200
        code = text(body, "code", 16)
        if method == "email":
            self.consume("email-mfa", challenge_owner, code)
        elif method == "totp":
            step = totp_step(cfg["totp"], code, cfg.get("last_step", -1))
            if step is None:
                raise AccessError("Invalid authenticator code.")
            cfg["last_step"] = step
            self.settings(owner, cfg)
        else:
            self.passkey("authenticate", "finish", challenge_owner, row, cfg, body)
        self.conn.execute("DELETE FROM sessions WHERE token=?", (challenge_owner,))
        return {}, ("user", self.issue("user", owner)), 200

    def recover(self, action, body, ip):
        self.rate("recovery-ip:" + ip, 15, 600)
        row = self.account(text(body, "username", 64).strip().lower())
        cfg = self.config(row) if row else {}
        if action == "recover-start":
            if cfg.get("emails") and self.smtp():
                try:
                    self.send_code("recovery", row["id"], cfg["emails"])
                except AccessError:
                    pass
            return {}
        if not row or not cfg.get("emails"):
            raise AccessError("Invalid or expired recovery code.")
        self.rate("recovery:" + row["id"], 10, 600)
        password = text(body, "password")
        if not 12 <= len(password) <= 256:
            raise AccessError("Use a password of 12 to 256 characters.")
        try:
            self.consume("recovery", row["id"], text(body, "code", 16))
        except AccessError:
            raise AccessError("Invalid or expired recovery code.") from None
        self.conn.execute("UPDATE accounts SET password=? WHERE id=?", (password_hash(password), row["id"]))
        self.revoke(row["id"])
        return {}

    def account_action(self, action, body, owner, row, token):
        cfg = self.config(row)
        emails = cfg.get("emails", [])
        if action in ("alerts", "save-alerts"):
            previous = {**alerts.DEFAULTS, **cfg.get("alerts", {})}
            catalog = self.temperature_sensors()
            labels = cfg.get("alert_sensor_names", {})
            if action == "alerts":
                sensors = [{"id": INDOOR_SENSOR, "name": alerts.INDOOR_NAME}]
                ids = set(catalog) | (set(previous["sensors"]) - {INDOOR_SENSOR})
                sensors.extend({"id": sensor, "name": catalog.get(sensor, {}).get("name",
                                            labels.get(sensor, "Unavailable saved sensor")),
                                "available": catalog.get(sensor, {}).get("temperature_c") is not None,
                                "offline": not catalog.get(sensor, {}).get("online", False)
                                and not catalog.get(sensor, {}).get("unverified", False)}
                               for sensor in sorted(ids))
                health = self.health_view()
                return {"preferences": previous, "sensors": sensors,
                        "health": {"active": list(health["active"].values()), "history": health["history"]},
                        "active": list(self.active_alerts(owner).values()),
                        "email_available": bool(emails and self.smtp())}
            self.rate("alerts:" + owner, 30, 300)
            try:
                preferences = alerts.validate(body, {*catalog, *previous["sensors"], INDOOR_SENSOR})
            except ValueError as exc:
                raise AccessError(str(exc)) from None
            if preferences != previous:
                changed = {key for key in preferences if preferences[key] != previous[key]}
                if "temperature" in changed:
                    changed.update(alerts.TEMPERATURE_RULES)
                removed = set(previous["sensors"]) - set(preferences["sensors"])

                def keep_alert(key):
                    rule, _, sensor = key.partition(":")
                    return (rule not in changed and
                            (rule not in alerts.TEMPERATURE_RULES or (sensor or INDOOR_SENSOR) not in removed))

                cfg["alerts"] = preferences
                cfg["alert_sensor_names"] = {
                    sensor: catalog.get(sensor, {}).get("name", labels.get(sensor, "Unavailable saved sensor"))
                    for sensor in preferences["sensors"] if sensor != INDOOR_SENSOR
                }
                self.settings(owner, cfg)
                active = {key: value for key, value in self.active_alerts(owner).items() if keep_alert(key)}
                self.conn.execute("INSERT OR REPLACE INTO account_alerts VALUES (?,?)", (owner, json.dumps(active)))
                self.alert_candidates = {key: value for key, value in self.alert_candidates.items()
                                         if key[0] != owner or keep_alert(key[1])}
            return {}
        if action == "account":
            return {"username": row["username"], "emails": emails, "methods": self.methods(cfg)}
        self.rate("settings:" + owner, 30, 300)
        if action not in ("verify-address", "totp-finish", "register-finish"):
            if not password_ok(text(body, "password"), row["password"]):
                raise AccessError("Current password is incorrect.", 401)
        binding = key_hash(token)
        if action == "add-address":
            address = text(body, "address", 254).strip().lower()
            if len(emails) >= 2 or address in emails or not EMAIL.fullmatch(address):
                raise AccessError("Enter a new email address. You can add up to two.")
            self.send_code("verify-email", owner, [address], {"address": address, "session": binding})
            return {}
        if action == "verify-address":
            data = self.consume("verify-email", owner, text(body, "code", 16))
            if data["session"] != binding or len(emails) >= 2 or data["address"] in emails:
                raise AccessError("Start email verification again.")
            cfg["emails"] = emails + [data["address"]]
        elif action == "remove-address":
            address = text(body, "address", 254)
            if address not in emails:
                raise AccessError("Unknown email address.")
            if len(emails) == 1 and cfg.get("email"):
                raise AccessError("Turn off email MFA before removing the last address.")
            cfg["emails"] = [email for email in emails if email != address]
        elif action == "enable-email":
            if not emails or not self.smtp():
                raise AccessError("Add a verified address and configure SMTP first.")
            cfg["email"] = True
        elif action == "totp-start":
            if cfg.get("totp"):
                raise AccessError("Remove the existing authenticator before enrolling another.")
            seed = base64.b32encode(secrets.token_bytes(20)).decode()
            self.proof("totp-enroll", owner, {"seed": seed, "session": binding})
            return {"seed": seed}
        elif action == "totp-finish":
            data = self.consume("totp-enroll", owner)
            step = totp_step(data["seed"], text(body, "code", 16), -1)
            if data["session"] != binding or step is None:
                raise AccessError("Invalid code. Start authenticator setup again.")
            cfg.update(totp=data["seed"], last_step=step)
        elif action == "register-start":
            if cfg.get("passkey"):
                raise AccessError("Remove the existing passkey before enrolling another.")
            return self.passkey("register", "start", binding, row, cfg, body)
        elif action == "register-finish":
            self.passkey("register", "finish", binding, row, cfg, body)
        elif action == "disable":
            method = text(body, "method", 12)
            if method not in self.methods(cfg):
                raise AccessError("That method is not enabled.")
            del cfg[method]
            if method == "totp":
                cfg.pop("last_step", None)
        else:
            raise AccessError("Unknown action.", 404)
        self.settings(owner, cfg)
        self.conn.execute("DELETE FROM proofs WHERE owner=?", (owner,))
        # Other sessions and pending sign-ins must satisfy the new settings.
        self.conn.execute("DELETE FROM sessions WHERE owner=? AND token!=?",
                          (owner, binding))
        return {}
