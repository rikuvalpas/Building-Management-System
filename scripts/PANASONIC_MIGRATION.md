# Migrate Panasonic accounts and the ESP32 token to BMS 0.5.1

The import preserves Panasonic usernames, password hashes, verified email addresses, email MFA, and authenticator settings. Old passkeys are omitted. Users can register new passkeys on the BMS hostname after signing in. Users who had only a passkey as their second factor will sign in with their existing password and can enroll a new method under **Account security**.

The import also transfers the current device credential and copies SMTP settings if BMS has none. Account and SMTP settings are encrypted with the BMS key. The BMS administrator password and existing sessions are set up independently.

## Prepare

1. Install BMS 0.5.1 and the Panasonic module, initialize the administrator password, and start BMS to initialize its database. You can start with an empty asset list. Each standalone relay supplies one Panasonic controller credential.
2. Back up the BMS database and its `auth.json` file.

3. Confirm the BMS host can reach the configured SMTP server before moving users who depend on email MFA.

## Preview and apply

```sh
sudo /opt/bms/venv/bin/python -B /usr/share/bms/migrate_panasonic.py \
  --panasonic-db /var/lib/cz25-relay/access.sqlite3 \
  --panasonic-env /etc/cz25-relay/relay.env \
  --as-user bms \
  --create-asset "Panasonic heat pump" \
  --role control
```

This previews asset creation and the import without writing anything. Apply creates the asset under **Imported equipment → Panasonic imports**. You can move it to the correct location afterward. Use the same asset name on retries. To target an existing BMS asset, replace `--create-asset` with `--asset BMS_ASSET_ID` and leave its token unset. Repeat the command with `--apply` when ready. Omit `--role control` to grant view access only. The script reads the old encrypted settings and drops to the BMS OS user before opening the destination. On separate hosts, use a consistent SQLite backup of the old database and a private copy of its `relay.env` file.

Repeat imports preserve existing BMS passwords, MFA enrollments, and grants. A conflicting username or device registration stops the transaction. Both the old portal and BMS can be available during validation, but the ESP32 should pair with only the endpoint you intend to use.

After applying, verify username sign-in and each MFA method in use. Re-pair the ESP32 to `https://YOUR_BMS_USER_HOST/device/exchange` with its existing token.
