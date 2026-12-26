"""Site-scoped LAN HTTPS certificate inventory and enrollment."""
import hashlib
import re
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

if __package__:
    from .rvd125_certificate_policy import (PROFILE, MAX_CSR_BYTES, PkiError, _dns_name, _validated_csr,
                                            create_site_ca, issue_gateway_certificate, sha256_fingerprint)
else:
    from rvd125_certificate_policy import (PROFILE, MAX_CSR_BYTES, PkiError, _dns_name, _validated_csr,
                                          create_site_ca, issue_gateway_certificate, sha256_fingerprint)

PATH = "/device/local-pki"
MAX_BODY = 8192
ID = re.compile(r"[0-9a-f]{32}")
PEM_CSR = re.compile(r"-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*")
FAILURES = {"chain_invalid", "name_mismatch", "key_mismatch", "clock_invalid", "storage_failed", "listener_failed"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS lan_ca (
 id TEXT PRIMARY KEY, site TEXT NOT NULL REFERENCES entities(id), generation INTEGER NOT NULL,
 pem TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, encrypted_key BLOB NOT NULL,
 starts TEXT NOT NULL, expires TEXT NOT NULL, state TEXT NOT NULL, UNIQUE(site,generation));
CREATE TABLE IF NOT EXISTS lan_assignment (
 device TEXT PRIMARY KEY REFERENCES devices(id), asset TEXT NOT NULL REFERENCES assets(id),
 site TEXT NOT NULL REFERENCES entities(id), ca TEXT NOT NULL REFERENCES lan_ca(id),
 hostname TEXT NOT NULL, approved INTEGER NOT NULL, rollover INTEGER NOT NULL DEFAULT 0,
 UNIQUE(site,hostname));
CREATE TABLE IF NOT EXISTS lan_request (
 sequence INTEGER PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id), asset TEXT NOT NULL,
 request_id TEXT NOT NULL, ca TEXT NOT NULL REFERENCES lan_ca(id), hostname TEXT NOT NULL,
 csr TEXT NOT NULL, csr_digest TEXT NOT NULL, created TEXT NOT NULL, state TEXT NOT NULL,
 leaf TEXT, fingerprint TEXT, serial TEXT, starts TEXT, expires TEXT, reason TEXT, installed_at TEXT, offline INTEGER NOT NULL DEFAULT 0,
 UNIQUE(device,request_id));
CREATE INDEX IF NOT EXISTS lan_request_device ON lan_request(device,sequence);
CREATE TABLE IF NOT EXISTS lan_audit (
 id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, site TEXT NOT NULL,
 action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lan_rate (
 device TEXT PRIMARY KEY REFERENCES devices(id), window INTEGER NOT NULL, attempts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lan_operator (
 account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 site TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE, PRIMARY KEY(account,site));
CREATE TABLE IF NOT EXISTS lan_mfa (
 session TEXT PRIMARY KEY, actor TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lan_admin_authenticator (
 id INTEGER PRIMARY KEY CHECK(id=1), seed BLOB);
CREATE TABLE IF NOT EXISTS lan_admin_enrollment (
 id INTEGER PRIMARY KEY CHECK(id=1), session TEXT NOT NULL, seed BLOB NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lan_admin_totp (
 id INTEGER PRIMARY KEY CHECK(id=1), last_step INTEGER NOT NULL);
"""


def utc(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def check(condition, status, code, message):
    if not condition:
        raise PkiError(status, code, message)


class LocalPki:
    def __init__(self, db, cipher):
        self.db = db
        self.cipher = cipher

    def one(self, query, *args):
        return self.db.execute(query, args).fetchone()

    def audit(self, now, actor, site, action, target, detail=""):
        self.db.execute("INSERT INTO lan_audit(at,actor,site,action,target,detail) VALUES(?,?,?,?,?,?)",
                        (utc(now), actor, site, action, target, detail))

    def capability(self, device, asset, site):
        assignment = self.assignment(device, asset, site)
        return {"profile": PROFILE, "path": PATH, **({"hostname": assignment["hostname"]} if assignment else {})}

    def assignment(self, device, asset, site):
        return self.one("SELECT * FROM lan_assignment WHERE device=? AND asset=? AND site=?", device, asset, site)

    def ca(self, ca_id, site):
        return self.one("SELECT * FROM lan_ca WHERE id=? AND site=?", ca_id, site)

    def add_ca(self, ca_id, site, ca, key, now, actor, action="create_ca"):
        check(self.cipher, 503, "issuer_unavailable", "Issuer key storage is unavailable.")
        generation = self.one("SELECT coalesce(max(generation),0)+1 FROM lan_ca WHERE site=?", site)[0]
        data = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        fingerprint = sha256_fingerprint(ca)
        check(not self.one("SELECT 1 FROM lan_ca WHERE fingerprint=?", fingerprint),
              409, "ca_exists", "This CA already exists in the issuer inventory.")
        self.db.execute("INSERT INTO lan_ca VALUES(?,?,?,?,?,?,?,?,?)",
                        (ca_id, site, generation, pem(ca), fingerprint, self.cipher.encrypt(data),
                         utc(ca.not_valid_before_utc), utc(ca.not_valid_after_utc), "active" if generation == 1 else "staged"))
        self.audit(now, actor, site, action, ca_id, fingerprint)

    def assign(self, device, asset, site, ca_id, hostname, now, actor):
        _dns_name(hostname)
        ca = self.ca(ca_id, site)
        check(ca and ca["state"] == "active", 403, "issuer_unavailable", "Select the active CA for this site.")
        prior = self.one("SELECT * FROM lan_assignment WHERE device=?", device)
        check(not prior, 409, "assignment_exists", "This gateway already has an assignment.")
        check(not self.one("SELECT 1 FROM lan_assignment WHERE site=? AND hostname=?", site, hostname),
              409, "hostname_conflict", "Another gateway already uses that hostname at this site.")
        self.db.execute("INSERT INTO lan_assignment VALUES(?,?,?,?,?,0,0)", (device, asset, site, ca_id, hostname))
        self.audit(now, actor, site, "assign", device, hostname + " " + ca["fingerprint"])

    def approve(self, assignment, enabled, now, actor):
        self.db.execute("UPDATE lan_assignment SET approved=? WHERE device=?", (enabled, assignment["device"]))
        self.audit(now, actor, assignment["site"], "approval", assignment["device"],
                   f"{assignment['approved']} → {int(enabled)}")

    def rename(self, assignment, hostname, now, actor):
        _dns_name(hostname)
        check(hostname != assignment["hostname"] and not self.one(
            "SELECT 1 FROM lan_assignment WHERE site=? AND hostname=?", assignment["site"], hostname),
            409, "hostname_conflict", "Choose an unused hostname at this site.")
        self.db.execute("UPDATE lan_assignment SET hostname=?,approved=0,rollover=1 WHERE device=?",
                        (hostname, assignment["device"]))
        self.db.execute("""UPDATE lan_request SET state='superseded'
                        WHERE device=? AND state IN ('pending_approval','issued','failed')""", (assignment["device"],))
        self.audit(now, actor, assignment["site"], "rename", assignment["device"],
                   assignment["hostname"] + " → " + hostname)

    def switch(self, assignment, ca_id, now, actor):
        ca = self.ca(ca_id, assignment["site"])
        check(ca and ca["state"] in ("staged", "active") and ca_id != assignment["ca"], 409,
              "issuer_unchanged", "Choose a different available CA for this site.")
        self.db.execute("UPDATE lan_assignment SET ca=?,approved=0,rollover=1 WHERE device=?",
                        (ca_id, assignment["device"]))
        self.db.execute("""UPDATE lan_request SET state='superseded'
                        WHERE device=? AND state IN ('pending_approval','issued','failed')""", (assignment["device"],))
        self.audit(now, actor, assignment["site"], "switch_ca", assignment["device"],
                   assignment["ca"] + " → " + ca["fingerprint"])

    def limit(self, device, now):
        window = int(now.timestamp()) // 60
        count = self.db.execute("""INSERT INTO lan_rate VALUES(?,?,1)
            ON CONFLICT(device) DO UPDATE SET attempts=CASE WHEN window=excluded.window THEN attempts+1 ELSE 1 END,
            window=excluded.window RETURNING attempts""", (device, window)).fetchone()[0]
        check(count <= 12, 429, "rate_limited", "Retry certificate enrollment later.")

    def exchange(self, device, asset, site, body, now, *, offline_actor=None, automatic=False):
        fields = {"profile", "operation", "request_id"}
        check(body.get("profile") == PROFILE, 409, "profile_unsupported", "Unsupported local certificate profile.")
        request_id = body.get("request_id")
        check(isinstance(request_id, str) and ID.fullmatch(request_id), 400, "request_invalid", "Invalid request ID.")
        assignment = self.assignment(device, asset, site)
        check(assignment, 403, "assignment_missing", "Assign this gateway a site and hostname first.")
        if offline_actor is None:
            self.limit(device, now)
        record = self.one("SELECT * FROM lan_request WHERE device=? AND request_id=?", device, request_id)
        operation = body.get("operation")
        if operation == "ack" and offline_actor is None:
            check(set(body) in (fields | {"leaf_sha256", "state"}, fields | {"leaf_sha256", "state", "reason"}),
                  400, "request_invalid", "Invalid acknowledgement fields.")
            check(not assignment["rollover"] or automatic, 409, "rollout_not_authorized",
                  "Use the authorized rollout to confirm an issuer change.")
            return self.ack(assignment, record, body, now)
        check(operation == "enroll" and set(body) == fields | {"csr_pem"}, 400, "request_invalid",
              "Invalid certificate operation or payload.")
        csr = body["csr_pem"]
        check(isinstance(csr, str) and csr.isascii() and len(csr) <= MAX_CSR_BYTES and PEM_CSR.fullmatch(csr),
              400, "csr_invalid", "Provide a single PEM CSR of at most 4096 bytes.")
        csr_digest = hashlib.sha256(csr.encode()).hexdigest()
        if record:
            check(csr_digest == record["csr_digest"], 409, "request_conflict",
                  "This request ID already belongs to a different CSR.")
            check(record["ca"] == assignment["ca"] and record["state"] not in ("retired", "superseded")
                  and (not record["expires"] or record["expires"] > utc(now)),
                  409, "request_superseded", "Start a fresh certificate request.")
        issuer = self.ca(assignment["ca"], site)
        check(issuer and issuer["state"] != "retired", 403, "issuer_unavailable", "The assigned CA is unavailable.")
        if not record or not record["leaf"]:
            try:
                _validated_csr(csr.encode(), assignment["hostname"])
            except (ValueError, UnsupportedAlgorithm, x509.DuplicateExtension) as exc:
                raise PkiError(400, "csr_invalid", "CSR signature, key, or assigned hostname is invalid.") from exc
            if not record:
                check(self.one("SELECT count(*) FROM lan_request WHERE device=? AND created>=?",
                               device, utc(now - timedelta(days=1)))[0] < 12,
                      429, "request_limit", "Too many new certificate requests for this gateway.")
                self.db.execute("""INSERT INTO lan_request(device,asset,request_id,ca,hostname,csr,csr_digest,created,state)
                                VALUES(?,?,?,?,?,?,?,?,'pending_approval')""",
                                (device, asset, request_id, issuer["id"], assignment["hostname"], csr, csr_digest, utc(now)))
                # Bound per-gateway history while retaining all live and confirmed state.
                self.db.execute("""DELETE FROM lan_request WHERE device=? AND sequence NOT IN
                    (SELECT sequence FROM lan_request WHERE device=? ORDER BY sequence DESC LIMIT 64)
                    AND state!='installed'""", (device, device))
                self.audit(now, offline_actor or device, site, "request", request_id, csr_digest)
            if not assignment["approved"] or (assignment["rollover"] and offline_actor is None and not automatic):
                return 202, {"state": "pending_approval", "retry_after_s": 60}
            ca = x509.load_pem_x509_certificate(issuer["pem"].encode())
            try:
                key = serialization.load_der_private_key(self.cipher.decrypt(issuer["encrypted_key"]), password=None)
                leaf = issue_gateway_certificate(ca, key, csr.encode(), assignment["hostname"], now)
            except (ValueError, InvalidToken, AttributeError, UnsupportedAlgorithm) as exc:
                raise PkiError(503, "issuer_unavailable", "Signing is unavailable. Check the site CA and its validity.") from exc
            fingerprint = sha256_fingerprint(leaf)
            self.db.execute("""UPDATE lan_request SET leaf=?,fingerprint=?,serial=?,starts=?,expires=?,offline=?,state='issued'
                            WHERE device=? AND request_id=?""", (pem(leaf), fingerprint, format(leaf.serial_number, "x"),
                            utc(leaf.not_valid_before_utc), utc(leaf.not_valid_after_utc), int(offline_actor is not None), device, request_id))
            record = self.one("SELECT * FROM lan_request WHERE device=? AND request_id=?", device, request_id)
            self.audit(now, offline_actor or device, site, "issue", request_id, fingerprint)
        if not assignment["approved"] or (assignment["rollover"] and offline_actor is None and not automatic):
            return 202, {"state": "pending_approval", "retry_after_s": 60}
        return 200, self.bundle(record, issuer)

    @staticmethod
    def bundle(record, issuer):
        return {"profile": PROFILE, "request_id": record["request_id"], "state": "issued",
                "hostname": record["hostname"], "leaf_pem": record["leaf"], "ca_pem": issuer["pem"],
                "leaf_sha256": record["fingerprint"], "ca_sha256": issuer["fingerprint"], "not_after": record["expires"]}

    def ack(self, assignment, record, body, now):
        state, reason = body.get("state"), body.get("reason")
        check((state == "installed" and "reason" not in body) or
              (state == "failed" and isinstance(reason, str) and reason in FAILURES), 400,
              "ack_invalid", "Invalid deployment acknowledgement.")
        check(record and record["fingerprint"] and record["fingerprint"] == body.get("leaf_sha256")
              and record["ca"] == assignment["ca"] and record["hostname"] == assignment["hostname"] and record["state"] not in ("superseded", "retired"),
              409, "ack_conflict", "The acknowledgement does not match a current issued certificate.")
        check(not self.one("SELECT 1 FROM lan_request WHERE device=? AND sequence>? AND state='installed'",
                           record["device"], record["sequence"]),
              409, "ack_superseded", "A newer installation is already confirmed.")
        if record["state"] == state and record["reason"] == reason:
            return 200, {"accepted": True}
        check(record["state"] != "installed" and record["expires"] > utc(now), 409, "ack_conflict",
              "This deployment cannot replace the recorded installation.")
        if state == "installed":
            self.db.execute("UPDATE lan_request SET state='superseded' WHERE device=? AND sequence<? AND state='installed'",
                            (record["device"], record["sequence"]))
        self.db.execute("UPDATE lan_request SET state=?,reason=?,installed_at=? WHERE sequence=?",
                        (state, reason, utc(now) if state == "installed" else None, record["sequence"]))
        self.audit(now, record["device"], assignment["site"], state, record["request_id"], record["fingerprint"])
        return 200, {"accepted": True}
