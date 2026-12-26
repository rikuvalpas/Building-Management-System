"""BMS authorization and operator actions for district heating LAN certificates."""
import base64
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

if __package__:
    from .auth.access import AccessError, password_ok, totp_step
    from .local_pki import PROFILE, PkiError, _dns_name, check, create_site_ca, utc
else:
    from auth.access import AccessError, password_ok, totp_step
    from local_pki import PROFILE, PkiError, _dns_name, check, create_site_ca, utc


class CertificatePortal:
    def __init__(self, state, access):
        self.state, self.access, self.pki = state, access, state.local_pki

    def sites(self, user):
        if user["admin"]:
            return self.state.rows("SELECT id,name FROM entities WHERE kind='location' ORDER BY name")
        return self.state.rows("""SELECT entities.id,entities.name FROM entities JOIN lan_operator ON site=entities.id
                               WHERE account=? AND kind='location' ORDER BY name""", user["id"])

    def admin_seed(self):
        enrolled = self.state.one("SELECT seed FROM lan_admin_authenticator WHERE id=1")
        if enrolled is None:
            return self.state.pki_admin_totp
        return self.access.cipher.decrypt(enrolled["seed"]).decode("ascii") if enrolled["seed"] else None

    def rate_mfa(self, key):
        try:
            # Commit account-independent throttling before the operation writes.
            with self.access.conn:
                self.access.rate(key, 8, 300)
        except AccessError as exc:
            raise PkiError(exc.status, "mfa_rate", str(exc)) from exc

    def admin_step(self, seed, code):
        check(isinstance(code, str) and re.fullmatch(r"[0-9]{6}", code), 400, "mfa_invalid",
              "Enter the six-digit authenticator code.")
        record = self.state.one("SELECT last_step FROM lan_admin_totp WHERE id=1")
        step = totp_step(seed, code, record["last_step"] if record else -1)
        check(step is not None, 403, "mfa_invalid", "Incorrect or already used code. Wait for a new code if needed.")
        self.state.db.execute("INSERT OR REPLACE INTO lan_admin_totp VALUES(1,?)", (step,))
        return step

    def admin_enrollment(self, session, action, body):
        db = self.state.db
        now = int(time.time())
        if action == "status":
            return {"configured": bool(self.admin_seed())}
        if action == "cancel":
            db.execute("DELETE FROM lan_admin_enrollment WHERE session=?", (session,))
            return {"saved": True}
        if action in ("start", "disable"):
            self.rate_mfa("certificate-admin-enrollment-start")
            password = body.get("password")
            check(isinstance(password, str) and len(password) <= 256 and
                  password_ok(password, self.access.admin_hash), 403, "password_invalid",
                  "The administrator password is incorrect.")
            current = self.admin_seed()
            if current:
                self.admin_step(current, body.get("current_code"))
            if action == "disable":
                check(current, 409, "mfa_disabled", "No administrator authenticator is enabled.")
                db.execute("INSERT OR REPLACE INTO lan_admin_authenticator VALUES(1,NULL)")
                db.execute("DELETE FROM lan_admin_enrollment WHERE id=1")
                db.execute("DELETE FROM lan_mfa WHERE actor='admin'")
                self.pki.audit(datetime.now(timezone.utc), "admin", "", "authenticator_disabled", "certificate-admin")
                return {"configured": False}
            seed = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
            db.execute("INSERT OR REPLACE INTO lan_admin_enrollment VALUES(1,?,?,?)",
                       (session, self.access.cipher.encrypt(seed.encode()), now + 300))
            return {"seed": seed, "expires_in_s": 300}
        if action == "finish":
            self.rate_mfa("certificate-admin-enrollment-finish")
            pending = self.state.one("SELECT seed FROM lan_admin_enrollment WHERE session=? AND expires>?", session, now)
            check(pending, 409, "enrollment_expired", "Start authenticator setup again.")
            code = body.get("code")
            check(isinstance(code, str) and re.fullmatch(r"[0-9]{6}", code), 400, "mfa_invalid",
                  "Enter the six-digit code from the new authenticator.")
            seed = self.access.cipher.decrypt(pending["seed"]).decode("ascii")
            step = totp_step(seed, code, -1)
            check(step is not None, 403, "mfa_invalid", "The new authenticator code is incorrect.")
            db.execute("INSERT OR REPLACE INTO lan_admin_authenticator VALUES(1,?)", (pending["seed"],))
            db.execute("INSERT OR REPLACE INTO lan_admin_totp VALUES(1,?)", (step,))
            db.execute("DELETE FROM lan_admin_enrollment WHERE id=1")
            db.execute("DELETE FROM lan_mfa WHERE actor='admin'")
            self.pki.audit(datetime.now(timezone.utc), "admin", "", "authenticator_enrolled", "certificate-admin")
            return {"configured": True}
        raise PkiError(404, "operation_unknown", "Unknown authenticator operation.")

    def verify(self, user, session, code, now):
        state = self.state
        check(isinstance(code, str) and re.fullmatch(r"[0-9]{6}", code), 400, "mfa_invalid",
              "Enter the six-digit authenticator code.")
        self.rate_mfa("local-pki-mfa:" + user["id"])
        if user["admin"]:
            seed = self.admin_seed()
            check(seed, 403, "mfa_required", "Set up an authenticator in System Settings → Multi-Factor Authentication.")
            self.admin_step(seed, code)
        else:
            row = self.access.account(user["id"], by_id=True)
            settings = self.access.config(row)
            seed = settings.get("totp")
            check(seed, 403, "mfa_required", "Set up an authenticator under Account security first.")
            step = totp_step(seed, code, settings.get("last_step", -1))
            check(step is not None, 403, "mfa_invalid", "Incorrect or already used code. Wait for a new code if needed.")
            settings["last_step"] = step
            state.db.execute("UPDATE accounts SET settings=? WHERE id=?", (self.access.encrypt(settings), user["id"]))
        state.db.execute("DELETE FROM lan_mfa WHERE expires<=?", (now,))
        state.db.execute("INSERT OR REPLACE INTO lan_mfa VALUES(?,?,?)", (session, user["id"], now + 600))

    def handle(self, user, session, action, body):
        state, pki = self.state, self.pki
        now = datetime.now(timezone.utc)
        stamp = int(now.timestamp())
        sites = self.sites(user)
        allowed = {site["id"] for site in sites}
        check(user["admin"] or allowed, 403, "site_forbidden", "Certificate administration is unavailable.")
        if action == "unlock":
            self.verify(user, session, body.get("code"), stamp)
            return 200, {"unlocked": True}
        check(state.one("SELECT 1 FROM lan_mfa WHERE session=? AND actor=? AND expires>?",
                        session, user["id"], stamp), 403, "mfa_required",
              "Verify your authenticator code to manage certificates.")
        if action == "inventory":
            return 200, self.inventory(user, sites, now)
        site = body.get("site")
        check(isinstance(site, str) and site in allowed, 403, "site_forbidden", "Select an authorized location.")
        actor = user["id"]
        if action == "prepare":
            return 200, self.prepare(user, site, body, now)
        if action == "create-ca":
            check(user["admin"], 403, "site_forbidden", "Only the system administrator can create a CA.")
            name = body.get("name")
            check(isinstance(name, str) and 1 <= len(name.strip()) <= 64 and name.isprintable(), 400, "name_invalid", "Enter a printable CA name.")
            ca, key = create_site_ca(name.strip(), now)
            pki.add_ca(body["id"], site, ca, key, now, actor)
        elif action in ("grant", "revoke"):
            check(user["admin"], 403, "site_forbidden", "Only the system administrator can delegate site access.")
            account = state.find("accounts", body.get("account"))
            check(account, 404, "account_missing", "Select an existing user account.")
            values = (account["id"], site)
            if action == "grant":
                state.db.execute("INSERT OR IGNORE INTO lan_operator VALUES(?,?)", values)
            else:
                state.db.execute("DELETE FROM lan_operator WHERE account=? AND site=?", values)
            pki.audit(now, actor, site, action, account["id"])
        elif action == "ca-state":
            check(user["admin"], 403, "site_forbidden", "Only the system administrator can change CA status.")
            ca = pki.ca(body.get("ca") if isinstance(body.get("ca"), str) else "", site)
            status = body.get("state")
            check(ca and ((ca["state"] == "staged" and status == "active") or
                          (ca["state"] in ("active", "staged") and status == "retired")),
                  409, "ca_state", "Choose an eligible CA and transition.")
            if status == "active":
                check(not pki.one("SELECT 1 FROM lan_ca WHERE site=? AND state='active'", site),
                      409, "active_ca_exists", "Retire the previous active CA before promoting this one.")
            else:
                check(not pki.one("""SELECT 1 FROM lan_rollover WHERE (old_ca=? OR new_ca=?)
                                     AND state IN ('distributing','authorized','verifying')""", ca["id"], ca["id"]),
                      409, "ca_in_use", "Finish the CA rollout before retiring this issuer.")
                check(not pki.one("SELECT 1 FROM lan_assignment WHERE ca=?", ca["id"]) and
                      not pki.one("SELECT 1 FROM lan_request WHERE ca=? AND state='installed' AND expires>?",
                                  ca["id"], utc(now)), 409, "ca_in_use",
                      "Move its gateways and confirm replacement installations before retiring this CA.")
            state.db.execute("UPDATE lan_ca SET state=? WHERE id=?", (status, ca["id"]))
            pki.audit(now, actor, site, status, ca["id"], ca["state"] + " → " + ca["fingerprint"])
        else:
            asset = state.find("assets", body.get("asset"))
            check(asset and asset["kind"] == "district" and state.asset_site(asset) == site,
                  403, "site_forbidden", "Select a district heating asset at this location.")
            device = state.one("SELECT id,token FROM devices WHERE asset_id=?", asset["id"])
            check(device and device["token"], 409, "device_missing", "Register an active gateway credential first.")
            gateway = device["id"]
            if action == "assign":
                hostname, ca = body.get("hostname"), body.get("ca")
                check(isinstance(hostname, str) and isinstance(ca, str), 400, "assignment_invalid",
                      "Choose a CA and enter the gateway DNS name.")
                pki.assign(gateway, asset["id"], site, ca, hostname, now, actor)
            else:
                assignment = pki.assignment(gateway, asset["id"], site)
                check(assignment, 404, "assignment_missing", "Assign this gateway first.")
                rollout = state.ca_rollover.describe(gateway)
                in_progress = rollout and rollout["state"] in ("distributing", "authorized", "verifying")
                if action == "rollover-start":
                    check(isinstance(body.get("ca"), str), 400, "issuer_invalid", "Select the replacement CA.")
                    state.ca_rollover.start(assignment, body["ca"], body.get("panels"), body["id"], now, actor)
                elif action == "rollover-cancel":
                    state.ca_rollover.change(assignment, "cancel", now, actor)
                elif action in ("rename", "switch", "offline", "confirm-usb", "retire-leaf") and in_progress:
                    raise PkiError(409, "rollout_in_progress", "Finish or cancel the automatic CA rollout first.")
                elif action == "approve":
                    check(type(body.get("enabled")) is bool, 400, "approval_invalid", "Choose an enrollment state.")
                    pki.approve(assignment, body["enabled"], now, actor)
                elif action == "rename":
                    check(body.get("usb_ready") is True and isinstance(body.get("hostname"), str), 400,
                          "usb_required", "Confirm the new LAN name is ready for USB commissioning.")
                    pki.rename(assignment, body["hostname"], now, actor)
                elif action == "switch":
                    check(body.get("panels_ready") is True and isinstance(body.get("ca"), str), 400, "trust_rollout",
                          "Confirm that all panels already trust both CAs.")
                    pki.switch(assignment, body["ca"], now, actor)
                elif action == "offline":
                    return pki.exchange(gateway, asset["id"], site, {
                        "profile": PROFILE, "operation": "enroll", "request_id": body.get("request_id"),
                        "csr_pem": body.get("csr_pem")}, now, offline_actor=actor)
                elif action in ("retire-leaf", "confirm-usb"):
                    request_id = body.get("request_id")
                    check(isinstance(request_id, str), 400, "request_invalid", "Select a certificate request.")
                    record = pki.one("SELECT * FROM lan_request WHERE device=? AND request_id=?", gateway, request_id)
                    check(record and record["fingerprint"], 404, "request_missing", "Select an issued certificate.")
                    if action == "confirm-usb":
                        check(record["offline"] and body.get("fingerprint") == record["fingerprint"], 409,
                              "ack_conflict", "Enter the active leaf fingerprint verified on the gateway over USB.")
                        pki.ack(assignment, record, {"state": "installed", "leaf_sha256": record["fingerprint"]}, now)
                        state.db.execute("UPDATE lan_assignment SET rollover=0 WHERE device=?", (gateway,))
                    else:
                        state.db.execute("UPDATE lan_request SET state='retired' WHERE sequence=?", (record["sequence"],))
                        state.db.execute("UPDATE lan_assignment SET approved=0 WHERE device=?", (gateway,))
                    pki.audit(now, actor, site, action, request_id, record["fingerprint"])
                else:
                    raise PkiError(404, "operation_unknown", "Unknown certificate operation.")
        return 200, {"saved": True}

    def prepare(self, user, site, body, now):
        state, pki = self.state, self.pki
        asset = state.find("assets", body.get("asset"))
        check(asset and asset["kind"] == "district" and state.asset_site(asset) == site,
              403, "site_forbidden", "Select a district heating asset at this location.")
        hostname, rotate = body.get("hostname"), body.get("replace_token", False)
        invitation = body.get("use_invitation", False)
        check(isinstance(hostname, str) and type(rotate) is bool and type(invitation) is bool and not (invitation and rotate),
              400, "assignment_invalid", "Enter the LAN DNS name and choose one pairing method.")
        if invitation:
            check(user["admin"], 403, "token_forbidden", "Ask an administrator to open a pairing invitation.")
        try:
            _dns_name(hostname)
        except ValueError as exc:
            raise PkiError(400, "hostname_invalid", str(exc)) from exc
        device = state.one("SELECT id,token FROM devices WHERE asset_id=?", asset["id"])
        assignment = pki.assignment(device["id"], asset["id"], site) if device else None
        if assignment:
            check(not assignment["rollover"] and assignment["hostname"] == hostname, 409, "advanced_required",
                  "An existing hostname or issuer change requires the advanced USB workflow.")
            issuer = pki.ca(assignment["ca"], site)
        else:
            issuer = pki.one("SELECT * FROM lan_ca WHERE site=? AND state='active' ORDER BY generation DESC", site)
            if not issuer:
                check(user["admin"], 403, "site_forbidden", "Ask an administrator to create this location’s CA.")
                check(not pki.one("SELECT 1 FROM lan_ca WHERE site=?", site),
                      409, "advanced_required", "Review the existing CA generations in advanced settings first.")
                location = state.find("entities", site)
                ca, key = create_site_ca((location["name"] + " Gateway CA")[:64], now)
                pki.add_ca(body["id"], site, ca, key, now, user["id"])
                issuer = pki.ca(body["id"], site)
        check(issuer and issuer["state"] == "active" and issuer["expires"] > utc(now),
              409, "advanced_required", "Review the assigned CA in advanced settings.")
        credential = None
        if invitation:
            device_id = state.device_pairing.register(asset["id"])
        elif not device or not device["token"] or rotate:
            check(user["admin"], 403, "token_forbidden", "Ask an administrator to issue a gateway token.")
            credential = state.admin_change("issue", {"asset": asset["id"]}, user)
            pki.audit(now, user["id"], site, "issue_gateway_token", credential["device"])
            device_id = credential["device"]
        else:
            device_id = device["id"]
            if user["admin"] and state.one("SELECT 1 FROM device_credentials WHERE device_id=?", device_id):
                credential = state.admin_change("reveal-device", {"asset": asset["id"]}, user)
        if not assignment:
            pki.assign(device_id, asset["id"], site, issuer["id"], hostname, now, user["id"])
            assignment = pki.assignment(device_id, asset["id"], site)
        if not assignment["approved"]:
            pki.approve(assignment, True, now, user["id"])
        if invitation:
            return {"hostname": hostname, **state.device_pairing.invite(asset["id"], self.access.origins["user"], now.timestamp())}
        return {"hostname": hostname, "exchange_url": self.access.origins["user"] + "/device/exchange",
                "token": credential["token"] if credential else None}

    def inventory(self, user, sites, now):
        state = self.state
        locations = {site["id"] for site in sites}
        assets, gateways = [], []
        for asset in state.rows("SELECT * FROM assets WHERE kind='district' ORDER BY name"):
            site = state.asset_site(asset)
            if site not in locations:
                continue
            device = state.one("SELECT id,token IS NOT NULL AS active FROM devices WHERE asset_id=?", asset["id"])
            assets.append({"id": asset["id"], "name": asset["name"], "site": site, "active": bool(device and device["active"])})
            assignment = self.pki.assignment(device["id"], asset["id"], site) if device else None
            if not assignment:
                continue
            adapter = state.adapters.get(asset["id"])
            seen = getattr(getattr(adapter, "relay", None), "seen", float("-inf"))
            last_seen = utc(now - timedelta(seconds=max(0, time.monotonic() - seen))) if seen != float("-inf") else None
            requests = state.rows("""SELECT sequence,request_id,ca,hostname,csr,csr_digest,leaf,fingerprint,serial,starts,expires,state,reason,offline,installed_at
                                  FROM lan_request WHERE device=? ORDER BY installed_at IS NOT NULL AND state='installed' DESC,
                                  sequence DESC LIMIT 65""", device["id"])
            requests.sort(key=lambda record: record["sequence"], reverse=True)
            for record in requests:
                if record["expires"] and record["state"] in ("issued", "installed"):
                    remaining = datetime.fromisoformat(record["expires"].replace("Z", "+00:00")) - now
                    record["expiry"] = ("expired" if remaining.total_seconds() <= 0 else "urgent" if remaining <= timedelta(days=7)
                                        else "warning" if remaining <= timedelta(days=30) else "valid")
            gateways.append({**dict(assignment), "last_seen": last_seen, "requests": requests,
                             "automatic_rollover": state.ca_rollover.describe(device["id"])})
        authorities, audit, operators = [], [], []
        for site in locations:
            authorities += state.rows("""SELECT id,site,generation,pem,fingerprint,starts,expires,state FROM lan_ca
                                      WHERE site=? ORDER BY generation""", site)
            audit += state.rows("SELECT * FROM lan_audit WHERE site=? ORDER BY id DESC LIMIT 25", site)
            if user["admin"]:
                operators += state.rows("""SELECT site,account,username FROM lan_operator JOIN accounts
                                         ON account=accounts.id WHERE site=?""", site)
        return {"sites": sites, "assets": assets, "gateways": gateways, "authorities": authorities,
                "audit": sorted(audit, key=lambda row: row["id"], reverse=True)[:50], "operators": operators,
                "accounts": state.rows("SELECT id,username FROM accounts ORDER BY username") if user["admin"] else []}
