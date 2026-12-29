from .panasonic import Relay

TITLE = "Panasonic heat pump"
KIND = "panasonic"
METRICS = ("room_c", "set_c", "operation_mode")
OPERATION_MODES = {0: "Auto", 2: "Dry", 3: "Cool", 4: "Heat", 6: "Fan"}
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
        edit = self.relay.take_schedule()
        if edit is not None:
            result["schedule"] = edit
        poll = self.relay.timing["poll_interval_s"] if self.relay.timing_live else None
        external = self.relay.external_minimum(poll)
        if external is not None:
            result["external_minimum"] = external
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
        power = (state["state"][0] & 15) != 0 if state["state"] else None
        operation_mode = None
        if power is not None:
            operation_mode = OPERATION_MODES.get(state["state"][0] >> 4, "Unknown") if power else "Off"
        schedule = self.relay.schedule_status(now)[1]["settings"]
        cheapest_hours = schedule["hours"] if schedule and schedule["mode"] == "cheapest" else None
        room = next((sensor["temperature_c"] for sensor in state["room_sensors"]
                     if sensor["slot"] == state["room_reference"] and sensor["temperature_c"] is not None),
                    None)
        return {**state, "room_c": room, "set_c": target / 2 if target else None,
                "power_on": power, "operation_mode": operation_mode, "cheapest_hours": cheapest_hours}

    def schedule_status(self, now):
        self.relay.expire(now)
        return self.relay.schedule_status(now)[1]

    def save_schedule(self, body, now):
        self.relay.expire(now)
        return self.relay.queue_schedule(body, now)

    def alert_telemetry(self, now):
        online = self.relay.online(now)
        return (online, self.relay.pump_online if online else None,
                self.relay.state if online else None, self.relay.room_c if online else None)

    def command(self, key, value, now):
        if key == "temperature" and type(value) in (int, float) and 16 <= value <= 30 and value * 2 % 1 == 0:
            return self.relay.enqueue({"op": key, "value": int(value * 2)}, now)
        if key == "power":
            return self.relay.enqueue({"op": key, "value": value}, now)
        raise ValueError("Invalid controller setting")
