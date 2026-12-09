# Building Management System

One Python service and SQLite database serve two HTTPS hostnames. Users sign in to view their dashboard, browse accessible spaces, and operate authorized equipment. System administrators use the second hostname to configure the property hierarchy, accounts, access, and devices. Both sites use the same account records and separate hostname-bound sessions.

## Install on Ubuntu

Build the four architecture-independent packages with `python3 packaging/build.py`, or use the packages in `dist/`.

```sh
sudo apt install ./dist/bms-server_0.1.0_all.deb ./dist/bms-district_0.1.0_all.deb \
  ./dist/bms-panasonic_0.1.0_all.deb ./dist/bms-widget-energy_0.1.0_all.deb
sudo install -d -m 0755 /etc/bms
sudo install -m 0644 /usr/share/bms/examples/server.env /etc/bms/server.env
sudoedit /etc/bms/server.env
sudo -u bms python3 -B /usr/share/bms/server.py --create-admin admin@example.com
sudo systemctl enable --now bms
```

Point both DNS names at the Ubuntu host. Merge the supplied Caddy example into your HTTPS reverse proxy configuration and replace both example hostnames with the exact lowercase values in `/etc/bms/server.env`. The proxy must preserve the request Host and overwrite `X-BMS-Client` with the client IP. The application binds to IPv4 loopback on port 8795 by default. The package does not install or replace the reverse proxy configuration.

Sign in on the admin site, create an organization and location, then create the relevant buildings, apartments, rooms, and zones. Register an asset against a location or space. Add users and grant view or control access at an entity or individual asset. Entity grants extend to descendants. Administrators can see and control all assets.

## Pair equipment

Install the relevant equipment package, then restart `bms` to load it. In **Equipment → Device tokens**, issue a token and copy it to the controller's pairing settings. Tokens are displayed when issued and are stored as hashes. Issue a new token to rotate a credential.

- **District heating** uses the user hostname and `/device/exchange`. The adapter supports RVD125 protocol 2 and protocol 3, including the v3 pairing probe and resync. The building controller continues to operate locally through the BSB-LAN gateway. The user site exposes the room offset. The gateway must already support pairing or be configured with the URL and token in its firmware.
- **Panasonic** uses the same URL and accepts the existing pairing probe, full and incremental reports, and firmware command acknowledgments. The user site exposes power and set temperature. The original standalone portal's schedule, market and sensor configuration editors are outside this release.
- **Sensors and meters** use the same URL and bearer token with a flat JSON object. Supported fields are `room_c`, `outside_c`, `energy_kwh`, and `price_per_kwh`. A report replaces the previous sample. Choose a consistent currency and interval for the supplying integration. Energy widgets display supplied readings and prices.

An asset has one credentialed cloud endpoint. The server routes each request using the credential's registered asset. Moving an asset between spaces preserves the endpoint and credential. Controller state, in-flight commands, and report baselines are held in memory. Devices resynchronize after service restarts. Account data, tokens, permissions, widget layouts, last sensor samples, and queued-command audit entries are stored in SQLite. This release uses password sign-in.

## Install dashboard widgets

From **Dashboard → Widgets**, choose a reading and an accessible asset. Add, remove, or reorder cards. The layout is saved by account.

Widget packages install a JSON array into `/usr/share/bms/widget-modules/`. Each entry has a unique `id`, a display `label`, a `metric` supplied by an equipment module or sensor, a display `unit`, and an integer `decimals` from 0 to 6. The core renders the data. A new widget definition can reuse a metric from any equipment type. Restart the service after installing or removing packages.

Equipment packages are trusted server-side Python code under `/usr/share/bms/modules/<name>/`. Each exposes `KIND`, `TITLE`, `METRICS`, `CONTROLS`, and an `Adapter` with `exchange`, `status`, and `command` methods. It receives its own adapter instance per asset. See the installed district and Panasonic adapters for examples.

## Development checks

```sh
python3 -B -m unittest discover -s tests -v
node --check bms/web/app.js
python3 packaging/build.py
```

Use `journalctl -u bms` for service diagnostics. For backups, use SQLite's backup facility or stop the service before copying the database and its associated files.

## Migrate an existing Panasonic portal

See [Panasonic migration](scripts/PANASONIC_MIGRATION.md) for the account and ESP32 device token import.
