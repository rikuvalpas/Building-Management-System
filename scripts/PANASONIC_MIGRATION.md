# Migrate the Panasonic portal to BMS

The migration copies Panasonic user password hashes and the current ESP32 device token into the existing BMS database. Users sign in with an email address and their existing password. The script grants each new user access to one Panasonic asset and stores only the SHA-256 digest of the device token. The Panasonic database is opened read-only.

The standalone administrator password, sessions, passkeys, authenticator settings, and email MFA settings are outside the import. A source account with MFA blocks the import by default. Use `--allow-password-only` if you explicitly accept password-only sign-in for those accounts in this BMS release.

## Prepare

1. Install BMS and its Panasonic module. In the BMS admin site, register the Panasonic asset and leave its device token unset. A conflicting or revoked BMS token registration stops the migration.
2. Keep a consistent backup of the BMS database. To find the asset ID on Ubuntu, run:

   ```sh
   sudo -u bms sqlite3 -readonly /var/lib/bms/bms.sqlite3 \
     "SELECT id, name FROM assets WHERE kind = 'panasonic';"
   ```

3. If a user has exactly one verified email, the script can use it. Supply a private JSON mapping for users with zero or multiple verified emails, or to override an address:

   ```json
   {
     "old-panasonic-username": "resident@example.com"
   }
   ```

## Preview and apply

On an Ubuntu host that has both portals, use the Panasonic virtual environment, which already includes the encryption library. The script reads the Panasonic database and encryption key, then drops to the BMS OS user before opening the destination database.

```sh
sudo /opt/cz25-relay/venv/bin/python -B ./migrate_panasonic.py \
  --panasonic-db /var/lib/cz25-relay/access.sqlite3 \
  --panasonic-env /etc/cz25-relay/relay.env \
  --as-user bms \
  --asset YOUR_PANASONIC_ASSET_ID \
  --email-map ./emails.json
```

Omit `--email-map` if everyone has exactly one verified email. The default grant is `view`. Add `--role control` to the preview and apply commands if the imported users should operate the heat pump. Review the preview, then run the same command with `--apply`.

For different hosts, use a consistent SQLite backup of the Panasonic database and a private copy of its `relay.env` on the BMS host. Use Ubuntu's system Python with `python3-cryptography` installed if the Panasonic virtual environment is unavailable there. Keep those files accessible only to the operator running the import.

After applying, verify a user can sign in and see the intended asset. Point the ESP32 at `https://YOUR_BMS_USER_HOST/device/exchange` during pairing and enter its existing token. Verify the asset comes online and check a command acknowledgment if control access was granted.

Applying twice leaves previously imported accounts, password changes, and access grants in place. If a user email belongs to another BMS account or the token belongs to another asset, the migration stops before writing any changes.
