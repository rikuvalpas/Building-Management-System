"""RVD125 gateway invitation protocol shared with the standalone relay."""
import base64
import re
import secrets

PROFILE = "rvd125-gateway-pair-v1"
CODE = re.compile(r"[A-Z2-7]{16}")
TOKEN = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"[0-9][a-zA-Z0-9.+-]{0,31}")
MAX_BODY = 1024
LIFETIME = 300
SCHEMA = """
CREATE TABLE IF NOT EXISTS gateway_invites (
 gateway TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 asset TEXT NOT NULL REFERENCES assets(id), code_hash TEXT UNIQUE NOT NULL,
 expires REAL NOT NULL, previous_hash TEXT, staged_hash TEXT, claimed_hash TEXT,
 invalidated INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS gateway_invites_expires ON gateway_invites(expires);
"""


class PairingError(ValueError):
    def __init__(self, status, description):
        super().__init__(description)
        self.status = status


class DevicePairing:
    def __init__(self, state, digest):
        self.state, self.db, self.digest = state, state.db, digest

    def register(self, asset_id):
        asset = self.state.find("assets", asset_id)
        if not asset or asset["kind"] != "district":
            raise PairingError(404, "Select a district heating asset.")
        device = self.state.one("SELECT id FROM devices WHERE asset_id=?", asset_id)
        if device:
            return device["id"]
        identifier = secrets.token_hex(16)
        self.db.execute("INSERT INTO devices(id,asset_id) VALUES(?,?)", (identifier, asset_id))
        return identifier

    def invite(self, asset_id, origin, now):
        gateway = self.state.one("""SELECT devices.id, devices.token FROM devices JOIN assets
                                  ON assets.id=devices.asset_id WHERE asset_id=? AND kind='district'""", asset_id)
        if not gateway:
            raise PairingError(404, "Register a BSB-LAN gateway for this district heating asset first.")
        code = base64.b32encode(secrets.token_bytes(10)).decode("ascii")
        self.db.execute("""INSERT OR REPLACE INTO gateway_invites(gateway,asset,code_hash,expires,previous_hash)
                        VALUES(?,?,?,?,?)""", (gateway["id"], asset_id, self.digest(code), now + LIFETIME, gateway["token"]))
        return {"code": code, "expires_in_s": LIFETIME, "exchange_url": origin + "/device/exchange"}

    def invalidate(self, gateway):
        self.db.execute("UPDATE gateway_invites SET invalidated=1 WHERE gateway=?", (gateway,))

    def cleanup(self, now):
        self.db.execute("DELETE FROM gateway_invites WHERE expires<=?", (now,))

    def redeem(self, body, now, bearer=None):
        if (set(body) != {"profile", "operation", "device_type", "firmware_version", "code", "token"}
                or body["operation"] not in ("stage", "commit")
                or body["profile"] != PROFILE or body["device_type"] != "rvd125-gateway"
                or not all(isinstance(body[key], str) and pattern.fullmatch(body[key])
                           for key, pattern in (("firmware_version", VERSION), ("code", CODE), ("token", TOKEN)))):
            raise PairingError(400, "Invalid gateway pairing request.")
        if bearer is not None and bearer != "Bearer " + body["token"]:
            raise PairingError(400, "The bearer does not match the candidate credential.")
        invite = self.state.one("SELECT * FROM gateway_invites WHERE code_hash=? AND expires>?",
                                self.digest(body["code"]), now)
        if not invite:
            raise PairingError(403, "Pairing code is invalid or expired. Generate a new code in the portal.")
        asset, device = invite["asset"], invite["gateway"]
        gateway = self.state.one("""SELECT devices.token FROM devices JOIN assets ON assets.id=devices.asset_id
                                 WHERE devices.id=? AND asset_id=? AND kind='district'""", device, asset)
        if gateway is None:
            raise PairingError(409, "The gateway assignment changed. Generate a new code.")
        if invite["invalidated"]:
            raise PairingError(409, "Gateway credentials changed. Generate a new code.")
        candidate = self.digest(body["token"])
        committed = invite["claimed_hash"] is not None
        if committed:
            if invite["claimed_hash"] != candidate or gateway["token"] != candidate:
                raise PairingError(409, "This pairing code was already used or the credential changed.")
        else:
            if gateway["token"] != invite["previous_hash"]:
                raise PairingError(409, "Gateway credentials changed. Generate a new code.")
            if self.state.one("SELECT 1 FROM devices WHERE token=?", candidate) or self.state.one(
                    """SELECT 1 FROM gateway_invites WHERE gateway!=? AND staged_hash=?
                       AND expires>? AND invalidated=0 AND claimed_hash IS NULL""", device, candidate, now):
                raise PairingError(409, "Generate a fresh gateway credential and try again.")
            if invite["staged_hash"] and invite["staged_hash"] != candidate:
                raise PairingError(409, "This pairing code is already staged for another credential.")
            if body["operation"] == "stage":
                self.db.execute("UPDATE gateway_invites SET staged_hash=? WHERE gateway=?", (candidate, device))
            else:
                if invite["staged_hash"] != candidate:
                    raise PairingError(409, "Stage the gateway credential before committing it.")
                if self.state.device_cipher is None:
                    raise PairingError(503, "Pairing storage is temporarily unavailable.")
                encrypted = self.state.device_cipher.encrypt(body["token"].encode()).decode()
                result = self.db.execute("UPDATE devices SET token=? WHERE id=? AND asset_id=? AND token IS ?",
                                         (candidate, device, asset, invite["previous_hash"]))
                if not result.rowcount:
                    raise PairingError(409, "Gateway credentials changed. Generate a new code.")
                self.db.execute("""INSERT INTO device_credentials VALUES(?,?)
                               ON CONFLICT(device_id) DO UPDATE SET encrypted_token=excluded.encrypted_token""",
                                (device, encrypted))
                self.db.execute("UPDATE gateway_invites SET claimed_hash=? WHERE gateway=?", (candidate, device))
                adapter = self.state.adapters.get(asset)
                if adapter is not None:
                    adapter.require_full_report()
                committed = True
        return {"paired": committed, "state": "committed" if committed else "staged", "profile": PROFILE,
                "device_id": device, "asset_id": asset, "service": "rvd125-gateway-v3", "protocol_version": 3}
