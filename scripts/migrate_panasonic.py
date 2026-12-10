#!/usr/bin/env python3
"""Import a standalone Panasonic portal into a new or existing BMS Panasonic asset."""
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

    accounts = []
    passkeys_omitted = 0
    with closing(sqlite3.connect(args.panasonic_db.resolve().as_uri() + "?mode=ro", uri=True)) as source:
        source.execute("BEGIN")

        def singleton(table):
            exists = source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            row = source.execute(f"SELECT data FROM {table} WHERE id=1").fetchone() if exists else None
            return decrypt(row[0]) if row else None

        for account_id, username, password, raw_settings in source.execute(
                "SELECT id,username,password,settings FROM accounts ORDER BY username"):
            if not re.fullmatch(r"[0-9a-f]{32}", account_id or "") or not re.fullmatch(
                    r"[a-z0-9][a-z0-9_.-]{0,63}", username or ""):
                raise MigrationError("Invalid Panasonic account identity")
            if not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{128}", password or ""):
                raise MigrationError(f"{username}: unsupported password hash")
            settings = {} if raw_settings == "{}" else decrypt(raw_settings)
            passkeys_omitted += bool(settings.get("passkey"))
            keep = {key: settings[key] for key in ("emails", "email", "totp", "last_step") if key in settings}
            if keep.get("email") and not keep.get("emails"):
                raise MigrationError(f"{username}: email MFA has no verified address")
            accounts.append((account_id, username, password, keep))
        device = singleton("esp32")
        token = device.get("token") if device is not None else config.get("CZ25_DEVICE_TOKEN", "")
        if token and (not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token)):
            raise MigrationError("The Panasonic device token is not a supported 64-character hex credential")
        smtp = singleton("smtp")
    return accounts, token or None, smtp, passkeys_omitted


def import_data(args, accounts, token, smtp):
    from cryptography.fernet import Fernet
    config = json.loads(args.bms_db.with_name("auth.json").read_text())
    cipher = Fernet(config["key"].encode())
    token_hash = hashlib.sha256(token.encode()).hexdigest() if token else None

    def encrypt(data):
        return cipher.encrypt(json.dumps(data).encode()).decode()

    with closing(sqlite3.connect(args.bms_db.resolve().as_uri() + ("?mode=rw" if args.apply else "?mode=ro"),
                                 uri=True, timeout=10)) as target, target:
        target.row_factory = sqlite3.Row
        target.execute("PRAGMA foreign_keys=ON")
        target.execute("BEGIN IMMEDIATE" if args.apply else "BEGIN")
        asset_name = getattr(args, "create_asset", None)
        asset_id = args.asset
        if asset_name is not None:
            asset_name = asset_name.strip()
            if not 0 < len(asset_name) <= 120:
                raise MigrationError("Enter an asset name of up to 120 characters")
            asset_id = uuid.uuid5(uuid.NAMESPACE_URL, "urn:bms:panasonic-import:asset:" + asset_name).hex
        asset = target.execute("SELECT kind FROM assets WHERE id=?", (asset_id,)).fetchone()
        create_asset = asset is None and asset_name is not None
        if not create_asset and (not asset or asset["kind"] != "panasonic"):
            raise MigrationError("The destination must be a Panasonic asset")

        pending_users = []
        for user_id, username, password, settings in accounts:
            prior = target.execute("SELECT id,username FROM accounts WHERE id=? OR username=?", (user_id, username)).fetchall()
            if prior:
                if len(prior) != 1 or prior[0]["id"] != user_id or prior[0]["username"] != username:
                    raise MigrationError(f"{username}: destination account already exists with a different identity")
                continue
            pending_users.append((user_id, username, password, settings))
        existing_smtp = target.execute("SELECT 1 FROM smtp WHERE id=1").fetchone()
        import_smtp = bool(smtp and not existing_smtp)
        if not existing_smtp and not import_smtp and any(settings.get("email") for _, _, _, settings in pending_users):
            raise MigrationError("Configure BMS SMTP before importing accounts with email MFA")

        device_id = None
        register_device = False
        if token_hash:
            device = target.execute("SELECT id,asset_id,token FROM devices WHERE asset_id=? OR token=?",
                                    (asset_id, token_hash)).fetchall()
            if device and (len(device) != 1 or device[0]["asset_id"] != asset_id or device[0]["token"] != token_hash):
                raise MigrationError("Device credential conflicts with an existing BMS registration. No token was changed")
            register_device = not device
            device_id = uuid.uuid4().hex if register_device else device[0]["id"]

        if args.apply:
            if create_asset:
                organization_id = uuid.uuid5(uuid.NAMESPACE_URL, "urn:bms:panasonic-import:organization").hex
                location_id = uuid.uuid5(uuid.NAMESPACE_URL, "urn:bms:panasonic-import:location").hex
                target.execute("INSERT INTO entities VALUES(?,'organization',?,NULL) ON CONFLICT(id) DO NOTHING",
                               (organization_id, "Imported equipment"))
                target.execute("INSERT INTO entities VALUES(?,'location',?,?) ON CONFLICT(id) DO NOTHING",
                               (location_id, "Panasonic imports", organization_id))
                target.execute("INSERT INTO assets VALUES(?,'panasonic',?,?)", (asset_id, asset_name, location_id))
            target.executemany("INSERT INTO accounts(id,username,password,settings) VALUES(?,?,?,?)",
                               ((user_id, username, password, encrypt(settings) if settings else "{}")
                                for user_id, username, password, settings in pending_users))
            target.executemany("INSERT INTO grants(user_id,scope,scope_id,role) VALUES(?,'asset',?,?)",
                               ((user_id, asset_id, args.role) for user_id, _, _, _ in pending_users))
            if import_smtp:
                target.execute("INSERT INTO smtp VALUES(1,?)", (encrypt(smtp),))
            if register_device:
                target.execute("INSERT INTO devices(id,asset_id,token) VALUES(?,?,?)",
                               (device_id, asset_id, token_hash))
            if device_id:
                target.execute("INSERT INTO device_credentials VALUES(?,?) ON CONFLICT(device_id) DO NOTHING",
                               (device_id, cipher.encrypt(token.encode()).decode()))
        if asset_name is not None:
            status = ("created" if args.apply else "would create") if create_asset else "already exists"
            print(f"Panasonic asset: {asset_name} ({asset_id}) — {status}.")
        return len(pending_users), len(accounts) - len(pending_users), register_device, import_smtp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panasonic-db", type=Path, required=True)
    parser.add_argument("--panasonic-env", type=Path, help="Old relay.env containing CZ25_ACCESS_KEY")
    parser.add_argument("--bms-db", type=Path, default=Path("/var/lib/bms/bms.sqlite3"))
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--asset", help="Existing destination Panasonic asset ID")
    destination.add_argument("--create-asset", metavar="NAME", help="Create a Panasonic asset for this relay")
    parser.add_argument("--role", choices=("view", "control"), default="view", help="Access for new users (default: view)")
    parser.add_argument("--as-user", help="Read the source, then drop root privileges to this OS user before opening BMS")
    parser.add_argument("--apply", action="store_true", help="Write the import. The default is a read-only preview")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.panasonic_db.samefile(args.bms_db):
            raise MigrationError("Source and destination databases must be different files")
        accounts, token, smtp, omitted = source_data(args)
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
        new, existing, register, import_smtp = import_data(args, accounts, token, smtp)
    except (MigrationError, OSError, sqlite3.Error, ValueError, ImportError, KeyError) as exc:
        print(f"Migration stopped: {exc}", file=sys.stderr)
        return 1
    print("Applied." if args.apply else "Dry run. No changes written.")
    print(f"New accounts: {new} ({args.role} access to selected asset); already imported: {existing}.")
    token_status = "import" if register else "already registered" if token else "no source token found"
    print(f"Device credential: {token_status}. Source passkeys omitted: {omitted}.")
    if import_smtp:
        print("Panasonic SMTP credentials selected for migration.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
