"""Opt-in trust rollout for gateways and panels that implement the rollover profile."""
import base64
from datetime import timedelta
import json
import re

from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

if __package__:
    from .local_pki import PROFILE, PkiError, check, utc
else:
    from local_pki import PROFILE, PkiError, check, utc

ROLLOVER_PROFILE = "rvd125-ca-rollover-v1"
PANEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
SCHEMA = """
CREATE TABLE IF NOT EXISTS lan_rollover (
 device TEXT PRIMARY KEY REFERENCES devices(id), rollout TEXT NOT NULL UNIQUE,
 asset TEXT NOT NULL REFERENCES assets(id), site TEXT NOT NULL REFERENCES entities(id),
 old_ca TEXT NOT NULL REFERENCES lan_ca(id), new_ca TEXT NOT NULL REFERENCES lan_ca(id),
 hostname TEXT NOT NULL, manifest TEXT NOT NULL, signature TEXT NOT NULL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lan_rollover_panel (
 rollout TEXT NOT NULL REFERENCES lan_rollover(rollout) ON DELETE CASCADE,
 panel TEXT NOT NULL, ready INTEGER NOT NULL DEFAULT 0, connected INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(rollout,panel));
"""


class AutoRollover:
    def __init__(self, pki):
        self.pki, self.db = pki, pki.db

    def start(self, assignment, ca_id, panels, rollout, now, actor):
        device, site = assignment["device"], assignment["site"]
        previous = self.pki.one("SELECT * FROM lan_rollover WHERE device=?", device)
        check(previous is None or previous["state"] in ("installed", "canceled"), 409, "rollout_in_progress",
              "Finish or cancel the current trust rollout first.")
        check(assignment["approved"] and not assignment["rollover"], 409, "assignment_pending",
              "Approve the current gateway assignment before starting a trust rollout.")
        check(isinstance(panels, list) and 0 < len(panels) <= 32 and
              all(isinstance(panel, str) and PANEL.fullmatch(panel) for panel in panels) and
              len(set(panels)) == len(panels), 400, "panel_list_invalid",
              "List every paired panel using its unique device ID.")
        current = self.pki.ca(assignment["ca"], site)
        replacement = self.pki.ca(ca_id, site)
        installed = self.pki.one("""SELECT 1 FROM lan_request WHERE device=? AND ca=? AND hostname=?
                                   AND state='installed' AND expires>?""",
                                 device, assignment["ca"], assignment["hostname"], utc(now))
        check(installed, 409, "installation_unconfirmed", "Confirm the currently installed gateway identity first.")
        check(current and replacement and current["id"] != replacement["id"] and
              current["state"] != "retired" and replacement["state"] in ("staged", "active") and
              replacement["generation"] > current["generation"] and
              current["expires"] > utc(now + timedelta(days=7)) and
              replacement["expires"] > utc(now + timedelta(days=90)), 409, "issuer_unavailable",
              "Choose a newer issuing CA with enough validity remaining for a live rollout.")
        manifest = json.dumps({
            "profile": ROLLOVER_PROFILE, "rollout_id": rollout, "device_id": device, "asset_id": assignment["asset"],
            "site_id": site, "hostname": assignment["hostname"], "generation": replacement["generation"],
            "old_ca_sha256": current["fingerprint"], "new_ca_sha256": replacement["fingerprint"],
            "new_ca_pem": replacement["pem"], "expires": current["expires"],
        }, sort_keys=True, separators=(",", ":"))
        try:
            key = serialization.load_der_private_key(self.pki.cipher.decrypt(current["encrypted_key"]), None)
            signature = key.sign(manifest.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        except (InvalidToken, AttributeError, ValueError) as exc:
            raise PkiError(503, "issuer_unavailable", "Could not sign the trust rollout with the current CA.") from exc
        self.db.execute("DELETE FROM lan_rollover WHERE device=?", (device,))
        self.db.execute("INSERT INTO lan_rollover VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (device, rollout, assignment["asset"], site, current["id"], ca_id, assignment["hostname"],
                         manifest, base64.b64encode(signature).decode(), "distributing"))
        self.db.executemany("INSERT INTO lan_rollover_panel(rollout,panel) VALUES(?,?)",
                            ((rollout, panel) for panel in sorted(panels)))
        self.pki.audit(now, actor, site, "rollover_distributing", device, replacement["fingerprint"])

    def change(self, assignment, action, now, actor):
        plan = self.pki.one("SELECT * FROM lan_rollover WHERE device=?", assignment["device"])
        check(plan and plan["state"] == "distributing", 409, "rollout_state",
              "This action requires a trust rollout that is still distributing.")
        if action == "authorize":
            old = self.pki.ca(plan["old_ca"], plan["site"])
            new = self.pki.ca(plan["new_ca"], plan["site"])
            check(assignment["approved"] and assignment["ca"] == old["id"] and
                  old["expires"] > utc(now) and new["expires"] > utc(now + timedelta(days=90)),
                  409, "issuer_unavailable", "The original assignment or issuer validity changed.")
            check(not self.pki.one("SELECT 1 FROM lan_rollover_panel WHERE rollout=? AND ready=0", plan["rollout"]),
                  409, "panels_pending", "Wait until all listed panels have confirmed the new trust.")
            self.pki.switch(assignment, plan["new_ca"], now, actor)
            self.db.execute("UPDATE lan_assignment SET approved=1 WHERE device=?", (plan["device"],))
        self.db.execute("UPDATE lan_rollover SET state=? WHERE rollout=?",
                        ("authorized" if action == "authorize" else "canceled", plan["rollout"]))
        self.pki.audit(now, actor, plan["site"], "rollover_" + action, plan["device"], plan["rollout"])

    def exchange(self, device, asset, site, body, now):
        assignment = self.pki.assignment(device, asset, site)
        check(assignment, 403, "assignment_missing", "The gateway has no certificate assignment.")
        plan = self.pki.one("SELECT * FROM lan_rollover WHERE device=? AND asset=? AND site=?", device, asset, site)
        fields = {"profile", "operation"}
        operation = body.get("operation")
        if operation == "status" and set(body) == fields:
            self.pki.limit(device, now)
            if not plan or plan["state"] == "canceled":
                return 200, {"state": "none"}
            return 200, {"state": plan["state"], "rollout_id": plan["rollout"],
                         "manifest": plan["manifest"], "signature": plan["signature"]}
        check(plan and body.get("rollout_id") == plan["rollout"], 409, "rollout_missing", "Unknown trust rollout.")
        fields.add("rollout_id")
        if operation in ("panel-ready", "panel-connected") and set(body) == fields | {"panel_id", "ca_sha256"}:
            self.pki.limit(device, now)
            connected = operation == "panel-connected"
            allowed = ("verifying", "installed") if connected else ("distributing", "authorized", "verifying", "installed")
            ca = self.pki.ca(plan["new_ca"], site)
            panel = body["panel_id"]
            check(plan["state"] in allowed and isinstance(panel, str)
                  and PANEL.fullmatch(panel) and ca["fingerprint"] == body["ca_sha256"], 409,
                  "panel_confirmation_invalid", "Panel or CA fingerprint does not match the trust rollout.")
            entry = self.pki.one("SELECT ready,connected FROM lan_rollover_panel WHERE rollout=? AND panel=?", plan["rollout"], panel)
            check(entry, 409, "panel_confirmation_invalid", "The panel is not listed in the trust rollout.")
            column = "connected" if connected else "ready"
            if not entry[column]:
                self.db.execute(f"UPDATE lan_rollover_panel SET {column}=1 WHERE rollout=? AND panel=?", (plan["rollout"], panel))
                self.pki.audit(now, device, site, "rollover_panel_" + column, panel, ca["fingerprint"])
            if connected and not self.pki.one("SELECT 1 FROM lan_rollover_panel WHERE rollout=? AND connected=0", plan["rollout"]):
                self.db.execute("UPDATE lan_rollover SET state='installed' WHERE rollout=?", (plan["rollout"],))
            if plan["state"] == "distributing" and not self.pki.one(
                    "SELECT 1 FROM lan_rollover_panel WHERE rollout=? AND ready=0", plan["rollout"]):
                self.change(assignment, "authorize", now, device)
            return 200, {"accepted": True}
        phase_fields = fields | {"request_id"}
        if ((operation == "enroll" and set(body) == phase_fields | {"csr_pem"}) or
                (operation == "ack" and set(body) in (phase_fields | {"leaf_sha256", "state"},
                                                      phase_fields | {"leaf_sha256", "state", "reason"}))):
            check(plan["state"] in ("authorized", "verifying", "installed") and assignment["ca"] == plan["new_ca"] and
                  assignment["hostname"] == plan["hostname"], 409, "rollout_not_authorized",
                  "Wait for the rollout to be authorized.")
            request = {key: value for key, value in body.items() if key != "rollout_id"}
            request["profile"] = PROFILE
            result = self.pki.exchange(device, asset, site, request, now, automatic=True)
            if operation == "ack" and result[0] == 200 and body.get("state") == "installed" and plan["state"] == "authorized":
                self.db.execute("UPDATE lan_assignment SET rollover=0 WHERE device=?", (device,))
                self.db.execute("UPDATE lan_rollover SET state='verifying' WHERE rollout=?", (plan["rollout"],))
                self.pki.audit(now, device, site, "rollover_gateway_installed", device, body["leaf_sha256"])
            return result
        raise PkiError(400, "request_invalid", "Invalid automatic rollover operation or fields.")

    def describe(self, device):
        plan = self.pki.one("SELECT rollout,old_ca,new_ca,state FROM lan_rollover WHERE device=?", device)
        if not plan:
            return None
        return {**dict(plan), "panels": [dict(row) for row in self.db.execute(
            "SELECT panel,ready,connected FROM lan_rollover_panel WHERE rollout=? ORDER BY panel", (plan["rollout"],))]}
