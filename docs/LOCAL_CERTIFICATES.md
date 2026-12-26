# District heating LAN certificates

BMS 0.9.1 supports the RVD125 `rvd125-local-pki-v1` profile. The certificate secures the Olimex gateway’s local HTTPS listener. Caddy continues to handle the public BMS certificate. The installed local firmware must support this profile. Legacy heating and cloud check-in continue with their existing certificates and protocols.

## Enable certificate administration

Sign in to the Admin Portal and open **System Settings → Multi-Factor Authentication**. Choose **Set up authenticator**, enter the administrator password, add the displayed setup key as a time-based account, then verify a code from the app. No service restart is needed. Open **Local Certificates** and use a fresh code to unlock access for ten minutes.

The same settings page can replace or turn off the authenticator. Both require the administrator password and the current authenticator code. Turning MFA off closes existing certificate unlocks and locks global certificate administration until MFA is enabled again. Gateway certificate enrollment and renewal continue under their existing approvals. Administrator sign-in still uses the Panasonic-style password and CAPTCHA flow.

For recovery if the authenticator is lost, use `--setup-certificate-mfa` as the BMS OS user on Ubuntu, then restart BMS. Existing CLI enrollments work in the browser without re-enrollment.

A global administrator can create CAs and delegate certificate administration for specific locations. A delegate opens **Local Certificates** on the user site after signing in and verifies a fresh code from the authenticator configured under **Account security**. If sign-in already used the current code, wait for the next one.

The certificate site is the BMS **Location** containing the district heating asset. Prepare the gateway’s existing device credential under **Equipment → Device tokens** and arrange LAN DNS for the exact lowercase hostname. The default local port is 8443.

## v1.11.0 gateway pairing and certificates

Open **Local Certificates → Set up a gateway**, select the asset and enter its LAN DNS name. Leave **Use a pairing code** selected. BMS prepares the site CA, approves certificate enrollment, and opens an invitation without issuing a manual token. In the gateway’s USB console, enter **PAIR → Cloud relay** and supply the displayed HTTPS URL and five-minute code. The gateway generates its own cloud token and can then enroll for its LAN HTTPS certificate when supported by the installed firmware.

The Indoor GUI still imports its LAN trust and token from microSD. The code-based LAN pairing protocol depends on matching gateway and Indoor GUI firmware and is outside this release.

## Guided gateway and Indoor GUI setup

1. In **Local Certificates → Set up a gateway**, clear **Use a pairing code**, then select the district heating asset and enter its exact LAN DNS name. **Prepare gateway** creates the location’s first CA when needed, reuses its active CA thereafter, and approves enrollment. An active token is kept unless you explicitly request a replacement.
2. Download the USB setup tool. On the Mac, close Serial Monitor and run the command shown in BMS. If you already have the commissioning Python environment, use it. For a new environment, install `pyserial` first. Example for the simulator:

   ```sh
   ~/.venvs/rvd125/bin/python ~/Downloads/provision_gateway.py \
     --port /dev/cu.usbserial-0001 \
     --url https://BMS_USER_HOST/device/exchange --output ~/gateway-panel
   ```

   Add `--board olimex` for an Olimex gateway. The tool asks privately for the cloud token, opens the USB port before prompting for the physical button, and checks the gateway’s HTTPS pairing. It retries while the clock is unsynchronized and reports a DNS or NTP troubleshooting step if the clock stays unavailable. It then requests and stages the LAN certificate, prompts for a reboot, and verifies the fingerprint running on the gateway before recording the activation in BMS.
3. Copy `gateway.txt` and `gateway-ca.pem` from the resulting folder to the root of the **Indoor GUI’s** FAT-formatted microSD card. Select **System Settings → BSB-LAN Gateway → Import from SD**. The simulator and Olimex gateway use USB and do not need the card.

For an existing gateway, the tool requires `--replace-local-identity` before replacing the active LAN identity. The firmware generates a new local token on USB installation, so re-pair any existing Indoor GUI units after an intentional replacement. If commissioning stops after the output directory and CSR checkpoint are created, rerun the same command with `--resume`. The checkpoint contains public certificate material only. The tool writes the local token only to the private `gateway.txt` file.

## Manual enrollment and commissioning

1. Create a site CA, assign the active CA and DNS name to the gateway, then approve enrollment. A typed pairing probe advertises the separate local certificate endpoint and the assigned name. Existing Caddy configurations that proxy the BMS user hostname to BMS already forward the endpoint. The admin hostname does not serve it.
2. For online enrollment, pair the gateway with the BMS user hostname and its own device token. The gateway generates its private key and submits the CSR. Renewal under the same assigned name and CA is automatic while enrollment is approved. Confirm **Last confirmed installed leaf** in the portal after the gateway activates it.
3. For offline commissioning, enter the gateway’s physical commissioning mode and use the district heating project's `gateway/commission.py` utility to generate a CSR for the assigned name. In **Offline signing request**, select the CSR, sign it and download the leaf and public CA. Install them over USB, reboot, and compare the active fingerprint using the utility’s `status` command. Enter that fingerprint under **Confirm USB installation**. A download alone leaves the leaf in the issued state.
4. For the Indoor GUI, export the gateway’s **local bearer** using the physical commissioning utility. Enter it in **Indoor GUI microSD files** to download `gateway.txt`. Download `gateway-ca.pem` separately. Copy both to the root of a FAT-formatted card and use **System Settings → BSB-LAN Gateway → Import from SD**. Keep `gateway.txt` private. The browser builds it locally and clears the bearer after export.

The UI distinguishes pending approval, issued, installed, failed, retired and superseded requests. Certificates due within 30 days are flagged, with an urgent warning within seven days. Expiry is shown independently of deployment state. Retiring a leaf pauses issuance in BMS. An offline Indoor GUI continues to trust a previously installed leaf until its trust or the gateway’s identity changes.

## Roll over a site CA

1. Create a replacement CA. BMS stages it alongside the current issuer.
2. Before switching a gateway, use the **dual-trust** download to place both public CAs on every paired panel. Verify that the existing gateway still works.
3. Confirm panel trust in BMS and switch the gateway’s issuing CA. Approve enrollment again, sign a fresh CSR offline, install the new leaf over USB and confirm the active fingerprint. The portal blocks online delivery during this transition.
4. After every gateway and panel works with the replacement, retire the old CA, promote the replacement to active and distribute the replacement-only trust file. Keep the previous valid gateway identity available for rollback throughout the rollout.

Changing a LAN hostname also requires reapproval and USB commissioning. Update DNS first and reconfigure the panels with the new hostname when the new leaf is active.

## Migrate an existing site CA

Keep the existing hostname, local bearer and CA if BMS will continue issuing for an installed site. An authorized operator can import the matching public CA and P-256 signing key locally, using temporary files readable only by the BMS OS user. Use an approved key-store transfer process to prepare those files on the BMS host.

```sh
sudo -u bms /opt/bms/venv/bin/python -B /usr/share/bms/server.py \
  --import-site-ca LOCATION_ID /secure/transfer/ca.pem /secure/transfer/ca-key.pem
```

The import is audited under the local operator identity and encrypts the signing key with the BMS key. If the location already has a CA, the import is staged. First test BMS cloud pairing with its new device token, then revoke the standalone cloud token. If the signing key is unavailable, use staged rollover. Back up `bms.sqlite3` and the corresponding `auth.json` together and protect access to both.

## Release verification

Server tests cover authority creation, scoped approval, proof of possession, online issuance, retries, acknowledgements, USB-issued rollover and rejected requests. Verify the full workflow with the actual gateway and Indoor GUI boards before production deployment, including reboots, offline SD import and rollback. Device firmware and commissioning tools are maintained in the district heating project.

## Automatic trust rollover profile for firmware integration

BMS can coordinate a rollover without new pairing credentials using
`rvd125-ca-rollover-v1`. This profile requires gateway and Indoor GUI firmware
that implements the following contract. Existing firmware continues to use the
USB and microSD rollover procedure.

1. Stage a replacement CA in **Advanced certificates and CA rollover**. Start an
   **Automatic CA rollover** and list every paired Indoor GUI by the 12-character ID shown under
   **System Settings → Pair BSB-LAN Gateway**. BMS treats this as the complete required panel list. A panel that
   misses the rollout keeps the gateway on its old issuer during distribution.
2. The paired gateway recognizes `local_pki.rollover_profile` in the authenticated
   protocol-3 probe and uses the same bearer and `/device/local-pki` endpoint.
   POST `{"profile":"rvd125-ca-rollover-v1","operation":"status"}`. BMS returns
   `state`, `rollout_id`, the signed JSON string `manifest`, and `signature` in
   standard Base64. Decode the signature as ASN.1 DER ECDSA and verify it over
   the exact UTF-8 bytes of the manifest string with SHA-256 and the currently
   pinned CA public key. Verify the hostname, gateway assignment, old CA
   fingerprint, new CA fingerprint, generation format and expiry before staging
   any material. The active issuer and gateway assignment bind each rollout.
3. Deliver the signed manifest over the existing authenticated LAN connection.
   Panel firmware must verify it independently with the currently trusted CA
   and persist old and new CA trust atomically before acknowledging. The
   gateway forwards each durable acknowledgement to BMS as
   `{"profile":"rvd125-ca-rollover-v1","operation":"panel-ready","rollout_id":"…","panel_id":"…","ca_sha256":"…"}`.
   The gateway accepts confirmations over the paired LAN bearer and BMS checks
   that each panel ID is on the required list. Panels that share a LAN bearer
   have equal authorization. Repeated confirmations are safe.
4. BMS changes from `distributing` to `authorized` after all listed panels
   confirm. Use the existing CSR and activation response shapes, replacing the
   request profile with `rvd125-ca-rollover-v1` and adding `rollout_id` to
   `enroll` and `ack` requests. The issued certificate response retains the
   existing certificate profile. Generate or reuse a staged key using the
   existing recoverable key workflow. Verify the downloaded issuer against the
   signed manifest. Retain the existing local bearer and do not overwrite the
   working identity until the new listener is verified. On failure, keep the
   old identity and report a failed acknowledgement. A lost reply is retried
   with the same request ID.
5. Confirm installation with the active leaf fingerprint. BMS moves to
   `verifying`. Each panel must then verify the new HTTPS chain and the
   normal local protocol using its existing bearer. Forward the successful
   check as `panel-connected`, with the same fields as `panel-ready`. BMS
   only permits old CA retirement after every listed panel confirms the new
   connection. Each panel removes the old issuer from its active trust after
   proving the new chain and saving the replacement trust.

Verify the firmware on the actual hardware before deployment. Exercise an offline
panel, interruption between trust save and acknowledgement, failure to start
the new listener, and loss of the final acknowledgement. Begin rollover while
the current issuer and gateway certificate still validate. A device that loses
all trust material or remains offline through the whole transition needs a
recovery path.
