#!/usr/bin/env python3
"""Import a standalone Panasonic portal into one existing BMS Panasonic asset."""
import argparse
from contextlib import closing
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import shlex
import sqlite3
import sys
import uuid


class MigrationError(Exception):
    pass


def read_config(path):
    values = {}
    if path:
        for line in path.read_text().splitlines():
            key, separator, raw = line.strip().partition("=")
            if separator and key in {"CZ25_ACCESS_KEY", "CZ25_DEVICE_TOKEN"}:
                words = shlex.split(raw, comments=True)
                if len(words) > 1:
                    raise MigrationError("Invalid Panasonic configuration assignment for " + key)
                values[key] = words[0] if words else ""
    return values


def source_data(args):
    config = read_config(args.panasonic_env)
    key = config.get("CZ25_ACCESS_KEY") or os.environ.get("CZ25_ACCESS_KEY")
    cipher = None

    def decrypt(value):
        nonlocal cipher
        if not key:
            raise MigrationError("Supply the Panasonic encryption key using --panasonic-env or CZ25_ACCESS_KEY")
        try:
            from cryptography.fernet import Fernet, InvalidToken
        except ImportError:
            raise MigrationError("Run with the Panasonic virtualenv Python or install python3-cryptography") from None
        try:
            cipher = cipher or Fernet(key.encode())
            data = json.loads(cipher.decrypt(value.encode()))
        except (InvalidToken, ValueError, AttributeError, TypeError):
            raise MigrationError("Could not decrypt settings with the Panasonic encryption key") from None
        if not isinstance(data, dict):
            raise MigrationError("Invalid Panasonic settings record")
        return data

    mapping = json.loads(args.email_map.read_text()) if args.email_map else {}
    if not isinstance(mapping, dict) or any(not isinstance(email, str) for email in mapping.values()):
        raise MigrationError("The email map must be a JSON object mapping usernames to email addresses")

    accounts, used, emails, errors = [], set(), set(), []
    with closing(sqlite3.connect(args.panasonic_db.resolve().as_uri() + "?mode=ro", uri=True)) as source:
        source.execute("BEGIN")
        for old_id, username, password, raw_settings in source.execute(
                "SELECT id,username,password,settings FROM accounts ORDER BY username"):
            settings = {} if raw_settings == "{}" else decrypt(raw_settings)
            verified = settings.get("emails", [])
            email = mapping.get(username)
            if email is not None:
                used.add(username)
            elif isinstance(verified, list) and len(verified) == 1:
                email = verified[0]
            if not isinstance(email, str) or len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                errors.append(f"{username}: supply a valid email in --email-map")
                continue
            email = email.lower()
            if email in emails:
                errors.append(f"{username}: the destination email is already mapped from another account")
            emails.add(email)
            if not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{128}", password or ""):
                errors.append(f"{username}: unsupported password hash")
            if any(settings.get(method) for method in ("passkey", "totp", "email")) and not args.allow_password_only:
                errors.append(f"{username}: uses MFA. Review --allow-password-only before importing")
            user_id = uuid.uuid5(uuid.NAMESPACE_URL, f"bms:panasonic:{old_id}:{username}").hex
            accounts.append((user_id, username, email, password))
        exists = source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='esp32'").fetchone()
        row = source.execute("SELECT data FROM esp32 WHERE id=1").fetchone() if exists else None
        token = decrypt(row[0]).get("token") if row else config.get("CZ25_DEVICE_TOKEN", "")
        if token and (not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token)):
            errors.append("The Panasonic device token is not a supported 64-character hex credential")
    if mapping.keys() - used:
        errors.append("The email map contains usernames absent from the Panasonic database")
    if errors:
        raise MigrationError("\n".join(errors))
    return accounts, hashlib.sha256(token.encode()).hexdigest() if token else None


def import_data(args, accounts, token_hash):
    with closing(sqlite3.connect(args.bms_db.resolve().as_uri() + ("?mode=rw" if args.apply else "?mode=ro"),
                                 uri=True, timeout=10)) as target, target:
        target.row_factory = sqlite3.Row
        target.execute("PRAGMA foreign_keys=ON")
        target.execute("BEGIN IMMEDIATE" if args.apply else "BEGIN")
        asset = target.execute("SELECT kind FROM assets WHERE id=?", (args.asset,)).fetchone()
        if not asset or asset["kind"] != "panasonic":
            raise MigrationError("--asset must be the ID of an existing Panasonic asset")

        pending_users = []
        for user_id, username, email, password in accounts:
            prior = target.execute("SELECT id,email FROM users WHERE id=? OR email=?", (user_id, email)).fetchall()
            if prior:
                if len(prior) != 1 or prior[0]["id"] != user_id or prior[0]["email"] != email:
                    raise MigrationError(f"{username}: destination account already exists with a different identity")
                # A repeat import preserves password resets and any grant changes.
                continue
            pending_users.append((user_id, email, password))

        register_device = False
        if token_hash:
            device = target.execute("SELECT asset_id,token FROM devices WHERE asset_id=? OR token=?",
                                    (args.asset, token_hash)).fetchall()
            if device and (len(device) != 1 or device[0]["asset_id"] != args.asset or device[0]["token"] != token_hash):
                raise MigrationError("Device credential conflicts with an existing BMS registration. No token was changed")
            register_device = not device

        if args.apply:
            target.executemany("INSERT INTO users(id,email,password,admin) VALUES(?,?,?,0)", pending_users)
            target.executemany("INSERT INTO grants(user_id,scope,scope_id,role) VALUES(?,'asset',?,?)",
                               ((user_id, args.asset, args.role) for user_id, _, _ in pending_users))
            if register_device:
                target.execute("INSERT INTO devices(id,asset_id,token) VALUES(?,?,?)",
                               (uuid.uuid4().hex, args.asset, token_hash))
        return len(pending_users), len(accounts) - len(pending_users), register_device


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panasonic-db", type=Path, required=True)
    parser.add_argument("--panasonic-env", type=Path, help="Old relay.env containing CZ25_ACCESS_KEY")
    parser.add_argument("--bms-db", type=Path, default=Path("/var/lib/bms/bms.sqlite3"))
    parser.add_argument("--asset", required=True, help="Destination Panasonic asset ID")
    parser.add_argument("--email-map", type=Path, help="JSON mapping of Panasonic usernames to BMS email addresses")
    parser.add_argument("--role", choices=("view", "control"), default="view", help="Access for new users (default: view)")
    parser.add_argument("--allow-password-only", action="store_true", help="Import MFA-enabled users into password-only BMS sign-in")
    parser.add_argument("--as-user", help="Read the source, then drop root privileges to this OS user before opening BMS")
    parser.add_argument("--apply", action="store_true", help="Write the import. The default is a read-only preview")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.panasonic_db.samefile(args.bms_db):
            raise MigrationError("Source and destination databases must be different files")
        accounts, token_hash = source_data(args)
        if args.as_user:
            if os.geteuid() != 0:
                raise MigrationError("--as-user requires root to switch OS users")
            try:
                owner = pwd.getpwnam(args.as_user)
            except KeyError:
                raise MigrationError("Unknown destination OS user") from None
            if owner.pw_uid == 0 or owner.pw_uid != args.bms_db.stat().st_uid:
                raise MigrationError("--as-user must be the unprivileged owner of the destination database")
            os.initgroups(owner.pw_name, owner.pw_gid)
            os.setgid(owner.pw_gid)
            os.setuid(owner.pw_uid)
        if args.apply and os.geteuid() != args.bms_db.stat().st_uid:
            raise MigrationError("Run --apply as the owner of the destination database or use --as-user")
        new, existing, register = import_data(args, accounts, token_hash)
    except (MigrationError, OSError, sqlite3.Error, ValueError) as exc:
        print(f"Migration stopped: {exc}", file=sys.stderr)
        return 1
    print("Applied." if args.apply else "Dry run. No changes written.")
    print(f"New accounts: {new} ({args.role} access to selected asset); already imported: {existing}.")
    token_status = "import" if register else "already registered" if token_hash else "no source token found"
    print(f"Device credential: {token_status}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
