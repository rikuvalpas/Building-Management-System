from . import protocol

TITLE = "District heating"
KIND = "district"
METRICS = ("room_c", "set_c", "outside_c")
CONTROLS = ({"key": "temperature", "label": "Room target (°C)"},)


class Adapter:
    def __init__(self):
        self.relay = protocol.Relay(None, None)

    def require_full_report(self):
        self.relay.report_baseline = None
        self.relay.seen = float("-inf")

    def exchange(self, body, now, device, asset):
        if body.get("probe") is True:
            if body != {"probe": True} and body != {
                "probe": True, "service": "rvd125-gateway-v3", "protocol_version": 3
            }:
                return 409, {"error": "Incompatible gateway protocol", "protocol_version": 3}
            return 200, {"paired": True, "service": "rvd125-gateway-v3",
                         "protocol_version": 3, "device_id": device, "asset_id": asset}
        try:
            result = self.relay.exchange(body, now)
        except protocol.GatewayBaselineRequired as exc:
            return 428, {"error": str(exc), "protocol_version": 3}
        except protocol.GatewayProtocolError as exc:
            return 409, {"error": str(exc), "protocol_version": 3}
        version = self.relay.telemetry["cloud_protocol"]
        if version == 2:
            return 200, {**result, "protocol_version": 2, "reading": None}
        command = result["command"]
        return 200, {"protocol_version": 3, "target_supported": True, "change_mask": int(bool(command)),
                     **({"command": command} if command else {})}

    def status(self, now):
        state = self.relay.status(now)
        nominal, offset = state.get("nominal_c"), state.get("offset")
        target = nominal + offset / 2 if nominal is not None and offset is not None and not state.get("reduced") else None
        persistent_target = state.get("target_supported") is True
        if persistent_target:
            target = state.get("target_c")
        return {**state, "set_c": target, "configuration_writable": state.get("writable") is True,
                "writable": persistent_target or (state.get("writable") is True and target is not None),
                "ble_sensors": self.relay.recent_ble(now)}

    def command(self, key, value, now):
        if key == "reduced":
            if not isinstance(value, dict) or set(value) != {"reduced", "revision"}:
                return 400, {"error": "Select an on or off setting with the current gateway revision."}
            return self.configure(value, now)
        if key == "offset":
            # Older equipment pages send a relative adjustment in half-degree steps.
            return self.relay.enqueue({"offset": value, "revision": self.relay.telemetry.get("revision")}, now)
        if key != "temperature" or not isinstance(value, dict) or set(value) not in ({"target_c", "revision"}, {"target_c", "nominal_c", "revision"}):
            return 400, {"error": "Refresh the equipment page, then select the room target again."}
        return self.relay.enqueue(value, now)

    def configure(self, settings, now):
        keys = set(settings) - {"revision"}
        if keys not in ({"ble_enabled"}, {"reduced"}, {"ble_enabled", "reduced"}, {"feedback"}, {"source", "stale_s"},
                        {"sensor_slot", "sensor_host"}):
            raise ValueError("Choose gateway settings to change.")
        return self.relay.enqueue(settings, now)
