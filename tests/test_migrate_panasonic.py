import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from cryptography.fernet import Fernet

from bms.auth.access import Access, password_hash
from bms.server import State, digest
from scripts.migrate_panasonic import MigrationError, import_data, source_data


class MigrationTest(unittest.TestCase):
    def test_preserves_identity_and_supported_mfa(self):
        self.check_import(create_asset=False)

    def test_creates_asset_in_empty_database(self):
        self.check_import(create_asset=True)

    def check_import(self, create_asset):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            old_key, new_key = (Fernet.generate_key().decode() for _ in range(2))
            args = SimpleNamespace(panasonic_env=root / "relay.env", panasonic_db=root / "old.sqlite3",
                                   bms_db=root / "new.sqlite3", asset="pump", role="control", apply=False)
            args.panasonic_env.write_text("CZ25_ACCESS_KEY=" + old_key + "\n")
            (root / "auth.json").write_text(json.dumps({"key": new_key}))
            hashed = password_hash("fixture password 123")
            old = Access(args.panasonic_db, hashed, "https://old.test", "https://old-admin.test", old_key)
            self.addCleanup(old.conn.close)
            state = State(args.bms_db, root / "modules", root / "widgets")
            self.addCleanup(state.db.close)
            new = Access(args.bms_db, hashed, "https://new.test", "https://new-admin.test", new_key)
            self.addCleanup(new.conn.close)
            user_id = "1" * 32
            settings = {"emails": ["resident@example.test"], "email": True, "totp": "fixture",
                        "last_step": 1, "passkey": "old-credential"}
            smtp = {"host": "mail.example.test", "password": "fixture"}
            token = "a" * 64
            with old.conn:
                old.conn.execute("INSERT INTO accounts VALUES(?,?,?,?)", (user_id, "resident", hashed, old.encrypt(settings)))
                old.conn.execute("INSERT INTO smtp VALUES(1,?)", (old.encrypt(smtp),))
                old.conn.execute("INSERT INTO esp32 VALUES(1,?)", (old.encrypt({"token": token}),))
            if create_asset:
                args.asset = None
                args.create_asset = "Heat pump"
            else:
                with state.db:
                    state.db.execute("INSERT INTO entities VALUES('room','room','Room',NULL)")
                    state.db.execute("INSERT INTO assets VALUES('pump','panasonic','Heat pump','room')")
            accounts, source_token, source_smtp, omitted = source_data(args)
            self.assertEqual(omitted, 1)
            self.assertEqual(import_data(args, accounts, source_token, source_smtp), (1, 0, True, True))
            self.assertIsNone(new.account("resident"))
            if create_asset:
                self.assertIsNone(state.one("SELECT id FROM assets"))
                self.assertIsNone(state.one("SELECT id FROM entities"))
            args.apply = True
            import_data(args, accounts, source_token, source_smtp)
            account = new.account("resident")
            self.assertEqual((account["id"], account["password"]), (user_id, hashed))
            del settings["passkey"]
            self.assertEqual(new.config(account), settings)
            self.assertEqual(new.smtp(), smtp)
            self.assertEqual(state.one("SELECT token FROM devices")["token"], digest(token))
            encrypted = state.one("SELECT encrypted_token FROM device_credentials")["encrypted_token"]
            self.assertEqual(new.cipher.decrypt(encrypted.encode()).decode(), token)
            self.assertEqual(state.one("SELECT role FROM grants")["role"], "control")
            self.assertEqual(import_data(args, accounts, source_token, source_smtp), (0, 1, False, False))
            self.assertEqual(state.one("SELECT count(*) AS n FROM assets")["n"], 1)
            self.assertEqual(state.one("SELECT id FROM assets")["id"], state.one("SELECT scope_id FROM grants")["scope_id"])
            with state.db:
                state.db.execute("UPDATE devices SET token=NULL")
            with self.assertRaises(MigrationError):
                import_data(args, accounts, source_token, source_smtp)
