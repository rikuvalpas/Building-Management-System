# Building Management System

One Python service and SQLite database serve two HTTPS hostnames. Users sign in to view their dashboard, browse accessible spaces, and operate authorized equipment. System administrators use the second hostname to configure the property hierarchy, accounts, access, and devices. Both sites use the Panasonic authentication engine and separate hostname-bound sessions. Users sign in with a username. System administrators sign in with the administrator password and CAPTCHA.

## Install on Ubuntu

Build the four architecture-independent packages with `python3 packaging/build.py`, or use the packages in `dist/`.

```sh
sudo apt install ./dist/bms-server_0.9.6_all.deb ./dist/bms-district_0.9.6_all.deb \
  ./dist/bms-panasonic_0.9.6_all.deb ./dist/bms-widget-energy_0.9.6_all.deb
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

Sign in on the admin site, create an organization and location, then create the relevant buildings, apartments, rooms, and zones. Use **Properties → Entities** to rename, move, or change an entity type. Before deleting an entity, move its children and assigned assets. Deleting it also removes its direct permissions. Register or move an asset using the location picker, which groups entities by parent and lists siblings alphabetically. Add users and grant view or control access at an entity or individual asset. Entity grants extend to descendants. To operate equipment on the user site, create a user account and grant it control access.

## Sign-in and recovery

Accounts use the Panasonic username format. Verified recovery addresses are managed separately in **Account security**. Users can enroll an authenticator app, a new passkey, or email MFA. Set up **System Settings → SMTP gateway** in the admin site for email verification, email MFA, and password recovery. The admin site uses one administrator password and CAPTCHA. Configure the optional IP allowlist under **System Settings → Administrator sign-in access**. Reset the administrator password with `--create-admin`, then restart the service to invalidate existing admin sessions.

Version 0.2.0 upgrades an empty 0.1.x account database in place and keeps existing properties, assets, and device tokens. It stops if it detects existing 0.1.x users. Back up both `/var/lib/bms/bms.sqlite3` and `/var/lib/bms/auth.json` securely after setup. The JSON file holds the encryption key needed for account settings.

## Pair equipment

Install the relevant equipment package, then restart `bms` to load it. In **Equipment → Device tokens**, issue a token and copy it to the controller's pairing settings. Select **View token** to reveal an active token issued or imported by 0.5.2. BMS uses a hash to authenticate the device and encrypts a separate copy for administrator viewing. Older hash-only tokens remain valid. Issue a replacement and re-pair the device if you need a viewable token.

- **District heating** uses the user hostname and `/device/exchange`. The adapter supports RVD125 protocol 2 and protocol 3, including the v3 pairing probe and resync. The building controller continues to operate locally through the BSB-LAN gateway. The user site shows the room target in °C and offers a temperature roller with half-degree adjustments within ±3 °C of the Siemens comfort temperature. Reduced mode disables normal target changes. Recent BTHome BLE readings include temperature, humidity, and sample age. Under **Equipment → District heating**, administrators can turn BLE reception on or off independently of the reduced room setpoint, name sensors per asset, and change the gateway’s room feedback settings. BLE readings are for monitoring. The gateway must already support pairing or be configured with the URL and token in its firmware.
- **Panasonic** uses the same URL and accepts the existing pairing probe, full and incremental reports, and firmware command acknowledgments. The user site has a power switch and a horizontal target-temperature roller in 0.5 °C increments. Choose a temperature and select **Apply temperature**. The **Room temperature** widget uses the selected external room sensor when it reports a value, including slot 1, and falls back to the controller’s room reading when the sensor is unavailable. Power uses the state reported by the controller, and controls pause while a command awaits confirmation. The original standalone portal's market and sensor configuration editors are outside this release.
- **Sensors and meters** use the same URL and bearer token with a flat JSON object. Supported fields are `room_c`, `outside_c`, `energy_kwh`, and `price_per_kwh`. A report replaces the previous sample. Choose a consistent currency and interval for the supplying integration. Energy widgets display supplied readings and prices.

An asset has one credentialed cloud endpoint. The server routes each request using the credential's registered asset. Moving an asset between spaces preserves the endpoint and credential. Controller state, in-flight commands, and report baselines are held in memory. Devices resynchronize after service restarts. Account data, tokens, permissions, widget layouts, last sensor samples, and queued-command audit entries are stored in SQLite.

On the **User Portal → Equipment** page, open the district heating asset’s **Reduced mode** box. Users with control access can switch the mode on or off. The box shows the state confirmed by the gateway. Set the reduced temperature on the Siemens heating controller.

## Panasonic scheduling and temperature alerts

Open **Scheduling → Heat pump heating schedules**, then choose an assigned Panasonic heat pump. Select **Weekly timer** for fixed start and stop times, or **Cheapest hours** to let the ESP32 choose its operating intervals from the controller's configured electricity market. The optional minimum room temperature forces heating below the threshold using the selected controller temperature sources. Firmware that supports it also offers a price override and weekly timer time zone. BMS displays the last confirmed schedule when the ESP32 is offline. Saving requires control access and a writable ESP32 that has reported its schedule. BMS shows pending changes until the controller acknowledges them.

Open **Alerts** to configure temperature rules for each Panasonic heat pump. Default low and high limits are 10/23 °C for heating, 18/28 °C for cooling, and 5/30 °C for other modes, including dry, fan, off and offline. Select the inlet, configured controller LAN sensors, or room temperature sensor assets you can access. The rule needs an available reading outside the threshold for one minute. BMS displays active alerts and sends email to verified addresses when SMTP is configured. Alert preferences are saved separately for each user and heat pump.

## Pair a v1.11.0 district heating gateway

In **Admin → Equipment → Assets**, select **Register gateway** if the district heating asset has no gateway row. Select **Pair gateway** to open a five-minute invitation. In the gateway’s USB console at 115200 baud, enter **PAIR → Cloud relay** and provide the HTTPS exchange URL and the code shown in BMS. Disable serial command echo before entering the code.

A replacement invitation invalidates the previous invitation for the same asset. The old device token remains active until the new gateway commits pairing. Use **STATUS** on the gateway to verify the pairing, then check for a fresh report in BMS. If the HTTPS request is interrupted, the gateway can retry with its staged credential. After pairing, follow **Local Certificates** for LAN HTTPS. Continue using the microSD workflow for the Indoor GUI.

The device-facing reverse proxy must forward `/device/pair` on the BMS user HTTPS origin and overwrite incoming `X-BMS-Client` with the connection’s source IP. The bundled Caddy example already overwrites it. If your configuration routes device paths individually, add `/device/pair` there.

## Configure district heating BLE room sensors

In **Admin → Equipment → District heating**, turn on **BLE receiver**. The switch shows the setting confirmed by the gateway. Save a display name under a recent advertisement, then use **Assign to room slot** to configure one of the gateway’s four shared BLE and IP slots. To use the reading for control, select the slot under **Room feedback source** and enable **Room feedback**. Naming a sensor, assigning its slot, and selecting the source are separate actions.

Under **Room sensor slots**, use **Add room sensor** to enter a private IPv4 address or a BLE address directly. This also lets you configure a BLE sensor before it appears in discovery.

BLE room slots require the v1.12.1 gateway build with BLE room slot support or later. The initial v1.12.1 scanner build needs an update. A configured slot remains listed when its reading becomes unavailable. The gateway controls staleness and outdoor fallback.

## District heating LAN certificates

BMS 0.9.2 uses the Panasonic controller’s Main Display Room temperature selection for the room-temperature dashboard widget. Select an external sensor on the controller. In Panasonic Scheduling, choose external sensors before enabling a minimum temperature. Update BMS before flashing controller firmware v1.9.8.

BMS 0.9.2 manages gateway LAN certificates separately from the public web server certificate. Follow the [Local Certificates guide](docs/LOCAL_CERTIFICATES.md) to set up certificate administration, enroll gateways, and commission Indoor GUI units.

## Install dashboard widgets

In **Dashboard → Widgets**, choose a widget type, optionally enter a name, and select **Create widget**. Use **Configure** on that card to change its name or choose its data source. You can add multiple cards of the same type with different settings.

Add **Heat pump operation mode** and select a Panasonic heat pump to show its reported mode or **Off**. The widget shows a dash when the controller has no current mode reading.

Use **Configure → Appearance** to set or reset each widget’s background and text colors. Add a **Horizontal separator** or **Vertical separator** to divide the dashboard into groups. Separators can be moved and resized like other widgets. Set their line and background colors in **Appearance**.

- **Electricity market price** uses the selected market and shows its current price in euro cents per kWh. Finnish data includes VAT. Choose **Price display** to show a bar chart, a table, or both, then switch between **Today** and **Tomorrow** in the widget. The current interval is highlighted in amber, and **Show current price as a number** controls the separate numeric reading. Times use the selected market’s time zone. The separate **Meter-reported electricity price** widget uses a sensor or meter asset that sends `price_per_kwh` to BMS.
- Asset widgets list compatible equipment and sensors available to the signed-in user.
- In the electricity market price widget, choose **Bar chart** or **Bar chart and table** and configure **Cheapest hours on bar chart**. Enter a manual count or use the count from a Panasonic heat pump set to **Cheapest hours**. Green bars mark the cheapest complete hours for the selected market day, ranked by average price when the market publishes quarter-hour prices. The widget uses the schedule’s last confirmed hour count and the widget’s selected market.
- Choose **Edit layout** on the dashboard. Drag a card by its title onto another card to swap their positions and sizes. If the dragged card overlaps other cards when you drop it between them, those cards shift right and down to make room. Resize cards from their lower-right corners. You can also enter the exact column, row, width and height under **Configure**. On narrow screens cards stack in dashboard order. Layout and configuration are saved per account, and widgets saved before 0.3.0 keep their existing sources.

Widget packages install a JSON array into `/usr/share/bms/widget-modules/`. Each entry has a unique `id`, a display `label`, a `metric`, a display `unit`, and an integer `decimals` from 0 to 6. Asset definitions can reuse a metric from an equipment type or sensor. A definition with `"source": "market"` uses the built-in electricity market price feed. Restart the service after installing or removing packages.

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
