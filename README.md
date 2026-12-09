# Building Management System

One Python service and SQLite database serve two HTTPS hostnames. Users sign in to view their dashboard, browse accessible spaces, and operate authorized equipment. System administrators use the second hostname to configure the property hierarchy, accounts, access, and devices. Both sites use the Panasonic authentication engine and separate hostname-bound sessions. Users sign in with a username. System administrators sign in with the administrator password and CAPTCHA.

## Install on Ubuntu

Build the four architecture-independent packages with `python3 packaging/build.py`, or use the packages in `dist/`.

```sh
sudo apt install ./dist/bms-server_0.2.0_all.deb ./dist/bms-district_0.2.0_all.deb \
  ./dist/bms-panasonic_0.2.0_all.deb ./dist/bms-widget-energy_0.2.0_all.deb
sudo install -d -m 0755 /etc/bms
sudo install -m 0644 /usr/share/bms/examples/server.env /etc/bms/server.env
sudoedit /etc/bms/server.env
sudo python3 -m venv /opt/bms/venv
sudo /opt/bms/venv/bin/python -m pip install -r /usr/share/bms/auth/requirements.txt
sudo -u bms /opt/bms/venv/bin/python -B /usr/share/bms/server.py --create-admin
sudo systemctl enable --now bms
```

### Configure Caddy for both portals

The BMS package ships a Caddy example. Adding the routes to your active Caddy configuration is a required installation step.

1. Set `BMS_USER_HOST` and `BMS_ADMIN_HOST` in `/etc/bms/server.env` to two distinct lowercase hostnames. Point both DNS names at the Ubuntu host. Caddy serves both hostnames on HTTPS port 443 by default. Keep `BMS_PORT` at 8795 unless you need a different internal port. If you change it, update the proxy target and restart BMS.
2. Install Caddy with `sudo apt install caddy` if it is missing. Copy the packaged example into a dedicated directory.

   ```sh
   sudo install -d -m 0755 /etc/caddy/bms.d
   sudo install -m 0644 /usr/share/bms/examples/Caddyfile /etc/caddy/bms.d/portals.caddy
   sudoedit /etc/caddy/bms.d/portals.caddy
   ```

3. Replace the example hostnames with the exact BMS hostnames. The site addresses can share port 443. Keep the proxy target on IPv4 loopback and preserve the incoming Host header. The `header_up` directive overwrites the client IP header.

   ```caddyfile
   buildings.example.com, buildings-admin.example.com {
       reverse_proxy 127.0.0.1:8795 {
           header_up X-BMS-Client {remote_host}
       }
   }
   ```

4. Edit `/etc/caddy/Caddyfile` and add the line below once, outside the global options block. Keep existing relay imports. Check the imported site files for duplicate BMS site addresses before reloading.

   ```caddyfile
   import /etc/caddy/bms.d/*.caddy
   ```

5. Reload Caddy and check the listener. Reload through systemd so Caddy gets the environment configured by any service drop-ins.

   ```sh
   sudo systemctl reload caddy &&
   sudo ss -ltnp 'sport = :443'
   ```

### Verify the installation

Use `systemctl is-active` for a quick check if reading the journal makes `systemctl status` slow. Then test the backend and both HTTPS routes from the Ubuntu host.

```sh
sudo systemctl is-active bms caddy
sudo sh -c '
. /etc/bms/server.env
curl --noproxy "*" --max-time 5 -sS -o /dev/null -w "Backend: HTTP %{http_code}\n" \
  -H "Host: $BMS_USER_HOST" "http://127.0.0.1:${BMS_PORT:-8795}/login"
for portal_host in "$BMS_USER_HOST" "$BMS_ADMIN_HOST"; do
  curl --noproxy "*" --max-time 8 -sS -o /dev/null \
    -w "$portal_host: HTTP %{http_code}\n" \
    --resolve "$portal_host:443:127.0.0.1" "https://$portal_host/login"
done
'
```

- Backend HTTP 200 confirms that BMS answers. If it returns 404, check that the Host header matches the configured hostname. If it refuses the connection, check the BMS service and its port.
- HTTPS HTTP 502 points to the proxy target or backend. A certificate or connection error points to the TLS configuration or the Caddy listener.
- HTTPS HTTP 200 for both hostnames confirms local routing and TLS. If browser access still fails, check DNS and network access to port 443.

Sign in on the admin site, create an organization and location, then create the relevant buildings, apartments, rooms, and zones. Register an asset against a location or space. Add users and grant view or control access at an entity or individual asset. Entity grants extend to descendants. To operate equipment on the user site, create a user account and grant it control access.

## Sign-in and recovery

Accounts use the Panasonic username format. Verified recovery addresses are managed separately in **Account security**. Users can enroll an authenticator app, a new passkey, or email MFA. Set up **Accounts → Users → SMTP gateway** in the admin site for email verification, email MFA, and password recovery. The admin site uses one administrator password, CAPTCHA, and an optional IP allowlist. Reset the administrator password with `--create-admin`, then restart the service to invalidate existing admin sessions.

Version 0.2.0 upgrades an empty 0.1.x account database in place and keeps existing properties, assets, and device tokens. It stops if it detects existing 0.1.x users. Back up both `/var/lib/bms/bms.sqlite3` and `/var/lib/bms/auth.json` securely after setup. The JSON file holds the encryption key needed for account settings.

## Pair equipment

Install the relevant equipment package, then restart `bms` to load it. In **Equipment → Device tokens**, issue a token and copy it to the controller's pairing settings. Tokens are displayed when issued and are stored as hashes. Issue a new token to rotate a credential.

- **District heating** uses the user hostname and `/device/exchange`. The adapter supports RVD125 protocol 2 and protocol 3, including the v3 pairing probe and resync. The building controller continues to operate locally through the BSB-LAN gateway. The user site exposes the room offset. The gateway must already support pairing or be configured with the URL and token in its firmware.
- **Panasonic** uses the same URL and accepts the existing pairing probe, full and incremental reports, and firmware command acknowledgments. The user site exposes power and set temperature. The original standalone portal's schedule, market and sensor configuration editors are outside this release.
- **Sensors and meters** use the same URL and bearer token with a flat JSON object. Supported fields are `room_c`, `outside_c`, `energy_kwh`, and `price_per_kwh`. A report replaces the previous sample. Choose a consistent currency and interval for the supplying integration. Energy widgets display supplied readings and prices.

An asset has one credentialed cloud endpoint. The server routes each request using the credential's registered asset. Moving an asset between spaces preserves the endpoint and credential. Controller state, in-flight commands, and report baselines are held in memory. Devices resynchronize after service restarts. Account data, tokens, permissions, widget layouts, last sensor samples, and queued-command audit entries are stored in SQLite.

## Install dashboard widgets

From **Dashboard → Widgets**, choose a reading and an accessible asset. Add, remove, or reorder cards. The layout is saved by account.

Widget packages install a JSON array into `/usr/share/bms/widget-modules/`. Each entry has a unique `id`, a display `label`, a `metric` supplied by an equipment module or sensor, a display `unit`, and an integer `decimals` from 0 to 6. The core renders the data. A new widget definition can reuse a metric from any equipment type. Restart the service after installing or removing packages.

Equipment packages are trusted server-side Python code under `/usr/share/bms/modules/<name>/`. Each exposes `KIND`, `TITLE`, `METRICS`, `CONTROLS`, and an `Adapter` with `exchange`, `status`, and `command` methods. It receives its own adapter instance per asset. See the installed district and Panasonic adapters for examples.

## Development checks

```sh
python3 -m pip install -r bms/auth/requirements.txt
python3 -B -m unittest discover -s tests -v
node --check bms/web/app.js
node --check bms/web/auth.js
python3 packaging/build.py
```

Use `journalctl -u bms` for service diagnostics. For backups, use SQLite's backup facility or stop the service before copying the database and its associated files.

## Migrate an existing Panasonic portal

See [Panasonic migration](scripts/PANASONIC_MIGRATION.md) for the account and ESP32 device token import.
