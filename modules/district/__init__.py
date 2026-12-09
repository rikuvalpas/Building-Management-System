from . import protocol

TITLE = "District heating"
KIND = "district"
METRICS = ("room_c", "set_c", "outside_c")
CONTROLS = ({"key": "offset", "label": "Room offset (½ °C)", "min": -6, "max": 6, "step": 1},)


class Adapter:
    def __init__(self):
        self.relay = protocol.Relay(None, None)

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
        return 200, {"protocol_version": 3, "change_mask": int(bool(command)),
                     **({"command": command} if command else {})}

    def status(self, now):
        state = self.relay.status(now)
        return {**state, "set_c": state.get("nominal_c")}

    def command(self, key, value, now):
        if key != "offset":
            raise ValueError("Unknown control")
        return self.relay.enqueue({"offset": value, "revision": self.relay.telemetry.get("revision")}, now)
