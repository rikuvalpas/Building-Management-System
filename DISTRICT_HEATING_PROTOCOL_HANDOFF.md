# District heating communication protocol

## Objective

Make the BSB-LAN gateway portable between compatible HTTPS servers through local pairing. Give each gateway its own credential and keep telemetry and commands scoped to the gateway's assigned heating asset. Preserve the display/controller ESP32's local connection and the existing heating controls.

## 1. Document the cloud contract

- Use HTTPS POST with certificate and hostname validation. Accept a configurable endpoint and authenticate requests with `Authorization: Bearer <token>`.
- Assign each registered gateway a stable device ID and a unique, revocable token. Resolve the authenticated device and its assigned asset on the server. For one heating asset per gateway, infer the asset from the assignment. If multi-asset gateways are added later, validate any explicit asset ID against the authenticated device's assignments.
- Retain the current RVD125 v3 request and response formats. Document `service`, `protocol_version`, `boot_id`, `sequence`, `change_mask`, field and mask definitions, and command and reading replies. Include representative payloads and expected responses, including HTTP 409 for incompatible protocols and HTTP 428 for full-state resync.
- Define an authenticated pairing probe on the configured endpoint. Have it report protocol compatibility without advancing the report sequence, changing the telemetry baseline, consuming a command, or marking the gateway online.

## 2. Update the BSB-LAN gateway ESP32

Start with `gateway/rvd125-network.h` and `gateway/rvd125-network-config.example.h`.

- Store the HTTPS endpoint and token in persistent device settings. Expose them through an authenticated local setup flow. Use existing compile-time values as defaults when no pairing has been saved.
- Verify proposed settings with the pairing probe before committing them. If verification or saving fails, retain the previous pairing. Mask the token in setup screens and omit it from logs and diagnostics.
- Keep the current v3 exchange behavior, including incremental reports, command and reading handling, and full-state resync. Send a full report on the first check-in after changing the endpoint or credential.
- Show actionable errors for connection, TLS, rejected credentials, and protocol incompatibility. Keep local heating operation available during a cloud outage.

## 3. Verify the display/controller ESP32

The display/controller uses the gateway's local protocol from `firmware/main/heating.c`. Retain the existing `/api/v2/state`, `/api/v2/settings`, and `/api/v2/reading` exchanges and local pairing credential. The display/controller can keep its current firmware while that interface remains compatible.

Check state display, setting changes, and reading forwarding with the cloud disconnected, after the gateway reboots, and after its cloud pairing changes.

## 4. Update the web server and administration site

Start with `server/daemon.py`, the existing access controls, and the admin interface.

- Let administrators register gateways, assign them to heating assets, and issue, rotate, or revoke their cloud tokens. Keep asset assignments and user permissions in server records.
- Authenticate each request before applying its payload. Scope online status, telemetry, sequence and resync state, pending commands, and reported command results to the registered device and asset.
- Check the signed-in user's asset permissions before returning telemetry or accepting a command. Distinguish a pending command from a confirmed result using the existing device feedback.
- Preserve support for deployed gateway protocol versions during rollout. Document which versions the server accepts and what triggers a full resync.

## 5. Test and roll out

1. Extend `tests/test_relay.py` with protocol fixtures and two registered gateways. Verify that telemetry, resync, and commands for one gateway cannot affect the other.
2. Verify that invalid or revoked tokens fail, the pairing probe has no operational side effects, and a user cannot read or control an unassigned asset.
3. Verify recovery after a server restart, gateway restart, and lost report baseline. Confirm that local controls continue working during a cloud outage.
4. Test the same gateway build against two endpoints implementing the documented contract. Switch endpoints and credentials through pairing and confirm telemetry and command handling without a reflash.
5. Deploy the server update first. Update and re-pair one gateway, verify both ESP32 devices and the web controls, then roll out to the remaining gateways. Keep the previous endpoint and credentials available for rollback until the pilot passes.
