"""Monitor each account's Panasonic temperature rules independently."""

import json
import time

if __package__:
    from .auth import alerts
else:
    from auth import alerts

INDOOR = alerts.INDOOR_SENSOR
CHECK_INTERVAL = 10


class TemperatureAlerts:
    def __init__(self, state):
        self.state = state
        self.next_check = 0
        self.candidates = {}

    def saved(self, user, asset):
        row = self.state.one("SELECT settings, active FROM temperature_alerts WHERE user_id=? AND asset_id=?",
                             user["id"], asset["id"])
        if row:
            return json.loads(row["settings"]), json.loads(row["active"])
        return {**alerts.DEFAULTS, "sensors": []}, {}

    def sources(self, user, adapter, now):
        sensors = adapter.relay.sensor_catalog(adapter.relay.online(now))
        for asset in self.state.rows("SELECT * FROM assets WHERE kind='sensor' ORDER BY name"):
            if self.state.permission(user, asset["entity_id"], asset["id"]):
                reading = self.state.asset_status(asset)
                sensors["asset:" + asset["id"]] = {"name": asset["name"], "temperature_c": reading.get("room_c")}
        return sensors

    def view(self, user, asset, adapter):
        settings, active = self.saved(user, asset)
        sensors = self.sources(user, adapter, time.monotonic())
        visible = [event for rule, event in active.items()
                   if ":asset:" not in rule or rule.split(":", 1)[1] in sensors]
        return {"settings": {**settings, "sensors": [key for key in settings["sensors"] if key != INDOOR]}, "active": visible,
                "sensors": [{"id": key, "name": value["name"]} for key, value in sensors.items()]}

    def save(self, user, asset, adapter, submitted):
        previous, _ = self.saved(user, asset)
        known = set(self.sources(user, adapter, time.monotonic())) | set(previous["sensors"])
        rules = {**submitted, "esp_offline": False, "pump_offline": False}
        # Keep existing inlet rules while editing the visible external sensor choices.
        if INDOOR in previous["sensors"] and isinstance(rules.get("sensors"), list) and INDOOR not in rules["sensors"]:
            rules["sensors"] = [*rules["sensors"], INDOOR]
        settings = alerts.validate(rules, known, allow_empty=True)
        if settings == previous:
            return
        key = (user["id"], asset["id"])
        self.state.db.execute("INSERT OR REPLACE INTO temperature_alerts VALUES(?,?,?,?)",
                              (*key, json.dumps(settings), "{}"))
        self.candidates = {entry: start for entry, start in self.candidates.items() if entry[:2] != key}

    def check(self, access, now):
        if now < self.next_check:
            return
        self.next_check = now + CHECK_INTERVAL
        candidates = {}
        outgoing = []
        with self.state.db:
            for row in self.state.rows("SELECT * FROM temperature_alerts"):
                settings = json.loads(row["settings"])
                if not settings["temperature"]:
                    continue
                owner, asset_id = row["user_id"], row["asset_id"]
                asset = self.state.find("assets", asset_id)
                user = {"id": owner, "admin": False}
                if not asset or not self.state.permission(user, asset["entity_id"], asset_id):
                    continue
                adapter = self.state.adapter(asset)
                if adapter is None:
                    continue
                sensors = self.sources(user, adapter, now)
                active = json.loads(row["active"])
                updated = {rule: event for rule, event in active.items()
                           if ":asset:" not in rule or rule.split(":", 1)[1] in sensors}
                for rule, message in alerts.conditions(settings, adapter.alert_telemetry(now), updated, sensors).items():
                    if message is False:
                        updated.pop(rule, None)
                    elif message and rule not in updated:
                        key = (owner, asset_id, rule)
                        started = self.candidates.get(key, now)
                        if now - started < alerts.DELAY:
                            candidates[key] = started
                            continue
                        updated[rule] = {"message": message, "since": time.time()}
                        outgoing.append((owner, asset["name"], message))
                if active != updated:
                    self.state.db.execute("UPDATE temperature_alerts SET active=? WHERE user_id=? AND asset_id=?",
                                          (json.dumps(updated), owner, asset_id))
        self.candidates = candidates
        smtp = access.smtp() if outgoing else None
        if smtp:
            for owner, asset_name, message in outgoing:
                account = access.account(owner, by_id=True)
                if account:
                    for address in access.config(account).get("emails", []):
                        access.mailer.queue(smtp, address, "Heat pump temperature alert", asset_name + "\n\n" + message)
