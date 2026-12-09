from .panasonic import Relay

TITLE = "Panasonic heat pump"
KIND = "panasonic"
METRICS = ("room_c", "set_c")
CONTROLS = (
    {"key": "temperature", "label": "Set temperature (°C)", "min": 16, "max": 30, "step": 0.5},
    {"key": "power", "label": "Power", "options": {"0": "Off", "1": "On"}},
)


class Adapter:
    def __init__(self):
        self.relay = Relay()

    def exchange(self, body, now, device, asset):
        if body == {"probe": True} and body["probe"] is True:
            return 200, {"paired": True}
        self.relay.expire(now)
        report, baseline = self.relay.device_report(body)
        if report is None:
            return 409, {"resync": True}
        result = {}
        result["command"] = self.relay.exchange(report, now, result)
        self.relay.device_baseline = baseline
        if baseline:
            fields = ("command", "schedule", "room_sensor_config", "timing", "market", "external_minimum")
            if result["command"] is None:
                result.pop("command")
            result["change_mask"] = sum(1 << bit for bit, field in enumerate(fields) if result.get(field) is not None)
        return 200, result

    def status(self, now):
        self.relay.expire(now)
        state = self.relay.status(now)
        target = state.get("target_half_c") or (state["state"][1] if state["state"] else None)
        return {**state, "set_c": target / 2 if target else None}

    def command(self, key, value, now):
        if key == "temperature" and type(value) in (int, float) and 16 <= value <= 30 and value * 2 % 1 == 0:
            return self.relay.enqueue({"op": key, "value": int(value * 2)}, now)
        if key == "power":
            return self.relay.enqueue({"op": key, "value": value}, now)
        raise ValueError("Invalid controller setting")
