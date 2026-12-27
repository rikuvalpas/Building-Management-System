"""CZ25 relay protocol from the Panasonic controller project."""
import re
import secrets
import time
from datetime import datetime, timezone
from .scheduling import DEFAULT, DEFAULT_TIMEZONE, INDOOR_SENSOR, SCHEDULE_TIMEZONES, validate_settings
from .market_prices import MARKETS, market_zone

DEFAULT_POLL_INTERVAL = 1
DEFAULT_OFFLINE_TIMEOUT = 9
MAX_POLL_INTERVAL = 60
MAX_OFFLINE_TIMEOUT = 600

RANGES = {
    "power": {0, 1}, "mode": {0, 2, 3, 4, 6},
    "temperature": range(32, 61), "fan": range(6),
    "swing": {1, 2, 3, 4, 5, 14, 15}, "preset": {0, 2, 4},
    "maintenance": {8, 15},
}
COMMAND_TTL = 8
ROOM_SENSOR_COUNT = 4
DEVICE_CHANGE_GROUPS = (
    frozenset(("state", "ack", "writable", "room_c", "clock_delay_s", "clock_overdue",
               "pump_online", "timing", "market", "target_half_c")),
    frozenset(("schedule",)),
    frozenset(("room_sensor_config", "room_sensors", "ble_discovered")),
    frozenset(("today", "tomorrow")),
)
DEVICE_BASELINE_MASK = 7
ADMIN_PAGES = {"/users", "/smtp", "/sign-in-access", "/integrations", "/esp32", "/display"}


def room_sensor_config(body):
    if type(body) is not dict:
        raise ValueError
    hosts, reference, revision = (body.get(key) for key in ("hosts", "reference", "revision"))
    if (type(hosts) is not list or len(hosts) != ROOM_SENSOR_COUNT
            or any(type(host) is not str or not re.fullmatch(r"(?:[A-Za-z0-9.-]{0,63}|ble:[0-9a-f]{12})", host) for host in hosts)
            or type(reference) is not int or not 0 <= reference <= ROOM_SENSOR_COUNT
            or type(revision) is not int or not 0 <= revision < 2**31):
        raise ValueError
    nonempty = [host.lower() for host in hosts if host]
    if len(nonempty) != len(set(nonempty)) or (reference and not hosts[reference - 1]):
        raise ValueError
    config = dict(hosts=hosts, reference=reference, revision=revision)
    if "names" in body:
        names = body["names"]
        if (type(names) is not list or len(names) != ROOM_SENSOR_COUNT
                or any(type(name) is not str or not re.fullmatch(r"[A-Za-z0-9 ._\-]{0,24}", name)
                       or (name and not host) for host, name in zip(hosts, names))):
            raise ValueError
        config["names"] = names
    if "ble_enabled" in body:
        if type(body["ble_enabled"]) is not bool:
            raise ValueError
        config["ble_enabled"] = body["ble_enabled"]
    return config


class Relay:
    def __init__(self):
        self.access = None
        self.reset_device()

    def reset_device(self):
        self.device_baseline = None
        self.state = None
        self.room_c = None
        self.room_sensors = []
        self.ble_discovered = []
        self.room_sensor_config = None
        self.room_sensor_change = None
        self.room_sensor_drafts = self.access.room_sensor_drafts() if self.access else {}
        self.target_half_c = None
        self.pump_online = False
        self.clock = None
        self.writable = False
        self.seen = float("-inf")
        self.command = None
        self.schedule = None
        self.saved_schedule = None
        self.schedule_change = None
        self.timing = None
        self.timing_live = False
        self.timing_change = None
        self.market = None
        self.market_supports_none = False
        self.market_change = None

    def device_report(self, body):
        """Reconstruct a snapshot before the existing device validation runs."""
        if "change_mask" not in body:
            return body, None
        mask, boot, sequence = (body.get(key) for key in ("change_mask", "boot_id", "sequence"))
        if (type(mask) is not int or not 0 <= mask < 16
                or type(sequence) is not int or not 0 <= sequence <= 0xffffffff
                or type(boot) is not str or not re.fullmatch(r"[0-9a-f]{16}", boot)):
            raise ValueError
        allowed = {"change_mask", "sequence", "boot_id"}
        for bit, fields in enumerate(DEVICE_CHANGE_GROUPS):
            if mask & (1 << bit):
                allowed.update(fields)
        if body.keys() - allowed:
            raise ValueError
        if mask & DEVICE_BASELINE_MASK == DEVICE_BASELINE_MASK:
            snapshot = {}
        else:
            previous = self.device_baseline
            if not previous or previous[0] != boot or sequence != ((previous[1] + 1) & 0xffffffff):
                return None, None
            snapshot = previous[2].copy()
        for bit, fields in enumerate(DEVICE_CHANGE_GROUPS[:3]):
            if mask & (1 << bit):
                for field in fields:
                    snapshot.pop(field, None)
                    if field in body:
                        snapshot[field] = body[field]
        snapshot["boot_id"] = boot
        forecasts = {field: body[field] for field in DEVICE_CHANGE_GROUPS[3] if field in body}
        return {**snapshot, **forecasts}, (boot, sequence, snapshot)

    def online(self, now):
        offline = self.timing["offline_timeout_s"] if self.timing else DEFAULT_OFFLINE_TIMEOUT
        return now - self.seen < offline

    def operation_timeout(self):
        poll = self.timing["poll_interval_s"] if self.timing_live else DEFAULT_POLL_INTERVAL
        if self.timing_change and self.timing_change["result"] in ("queued", "delivered"):
            poll = max(poll, self.timing_change["settings"]["poll_interval_s"])
        return max(COMMAND_TTL, 2 * poll + 6)

    def timing_status(self, now):
        change = self.timing_change
        return {"timing": self.timing, "timing_editable": self.timing_live and self.online(now),
                "timing_update": {key: change[key] for key in ("id", "result")} if change else None}

    def queue_timing(self, proposal, now):
        self.expire(now)
        if not self.timing_live or not self.online(now):
            return 409, {"error": "An online ESP32 running compatible firmware is required."}
        if self.timing_change and self.timing_change["result"] in ("queued", "delivered"):
            return 409, {"error": "A timing edit is pending."}
        if proposal["revision"] != self.timing["revision"]:
            return 409, {"error": "Timing changed on the ESP32. Review the reported values before saving."}
        if "passive" in self.timing:
            proposal = {"passive": self.timing["passive"], **proposal}
        elif "passive" in proposal:
            return 409, {"error": "Update the ESP32 firmware to configure passive mode."}
        if proposal == self.timing:
            return 200, {"result": "confirmed"}
        timeout = self.operation_timeout()
        self.timing_change = dict(id=secrets.token_hex(16), settings=proposal, result="queued",
                                  expires=now + timeout)
        return 202, {"id": self.timing_change["id"], "confirm_within_s": timeout}

    def update_timing(self, timing):
        self.timing_live = timing is not None
        if timing and timing != self.timing:
            for operation in (self.command, self.schedule_change):
                if operation and operation["result"] in ("queued", "delivered"):
                    operation["expires"] = max(operation["expires"],
                                               self.seen + 2 * timing["poll_interval_s"] + 6)
        if timing != self.timing:
            if self.access:
                self.access.store_device_timing(timing)
            self.timing = timing
        return self.confirm_device_edit(self.timing_change, timing)

    def market_status(self, now):
        change = self.market_change
        device = self.market is not None or (self.access and self.access.device_supplies_market())
        return {"revision": self.market["revision"] if self.market else None,
                "device_market": bool(device),
                "market_editable": not device or (self.market is not None and self.online(now)),
                "market_update": {key: change[key] for key in ("id", "result")} if change else None}

    def queue_market(self, proposal, now):
        self.expire(now)
        if self.market is None and not self.access.device_supplies_market():
            self.access.store_price_market(proposal["zone"])
            return 200, {"result": "confirmed"}
        if self.market is None or not self.online(now):
            return 409, {"error": "Connect the ESP32 before editing its market."}
        if self.market_change and self.market_change["result"] in ("queued", "delivered"):
            return 409, {"error": "A market edit is pending."}
        if proposal["zone"] == "none" and not self.market_supports_none:
            return 409, {"error": "Update the ESP32 to firmware 1.5.11 or newer to select None."}
        if proposal["revision"] != self.market["revision"]:
            return 409, {"error": "The market changed on the ESP32. Reload the page before saving."}
        if proposal == self.market:
            return 200, {"result": "confirmed"}
        timeout = self.operation_timeout()
        self.market_change = dict(id=secrets.token_hex(16), settings=proposal,
                                  result="queued", expires=now + timeout)
        return 202, {"id": self.market_change["id"], "confirm_within_s": timeout}

    def update_market(self, market):
        if self.access and (market != self.market or (market is None and self.access.device_supplies_market())):
            self.access.store_price_market(market["zone"] if market else self.access.price_market(),
                                           device=market is not None)
        self.market = market
        return self.confirm_device_edit(self.market_change, market)

    @staticmethod
    def confirm_device_edit(change, reported):
        if reported is None or not change or change["result"] not in ("queued", "delivered"):
            return None
        expected = change["settings"]
        if change["result"] == "delivered":
            if reported == {**expected, "revision": (expected["revision"] + 1) % 2**31}:
                change["result"] = "confirmed"
            else:
                change["result"] = "conflict" if reported["revision"] != expected["revision"] else "unconfirmed"
        elif reported["revision"] != expected["revision"]:
            change["result"] = "conflict"
        else:
            change["result"] = "delivered"
            return expected
        return None

    def named_room_sensors(self, online):
        names = (self.room_sensor_config or {}).get("names", [""] * ROOM_SENSOR_COUNT)
        return [dict(sensor, name=names[sensor["slot"] - 1] or f'Sensor {sensor["slot"]}',
                     temperature_c=sensor["temperature_c"] if online else None,
                     humidity_pct=sensor["humidity_pct"] if online else None)
                for sensor in self.room_sensors]

    def sensor_catalog(self, online=True):
        catalog = dict(self.access.temperature_sensors()) if self.access else {}
        if self.room_sensor_config and "names" in self.room_sensor_config:
            for sensor in self.named_room_sensors(online):
                catalog[f'lan{sensor["slot"]}'] = dict(
                    name=sensor["name"], online=sensor["temperature_c"] is not None,
                    temperature_c=sensor["temperature_c"])
        return catalog

    def remember_schedule(self, report):
        snapshot = {key: report[key] for key in ("settings", "revision")}
        labels = (self.saved_schedule or {}).get("sensor_labels", {})
        external = [sensor for sensor in report["settings"].get("minimum_sensors", []) if sensor != INDOOR_SENSOR]
        catalog = self.sensor_catalog() if external else {}
        snapshot["sensor_labels"] = {sensor: catalog.get(sensor, {}).get("name") or labels[sensor]
                                     for sensor in external
                                     if sensor in catalog or sensor in labels}
        checked = time.time()
        if (self.saved_schedule and 0 <= checked - self.saved_schedule["cached_at"] < 60
                and all(self.saved_schedule.get(key) == value for key, value in snapshot.items())):
            return
        snapshot["cached_at"] = checked
        if self.access:
            self.access.store_schedule_snapshot(snapshot)
        self.saved_schedule = snapshot

    def external_minimum(self, next_poll=None):
        if not self.schedule or not self.schedule["settings"]["minimum_c"]:
            return None
        sensors = [sensor for sensor in self.schedule["settings"].get("minimum_sensors", [])
                   if sensor != INDOOR_SENSOR and not re.fullmatch(r"lan[1-4]", sensor)]
        if not sensors:
            return None
        catalog = self.sensor_catalog()
        sources = [catalog.get(sensor, {}) for sensor in sensors]
        temperatures = [source.get("temperature_c") for source in sources]
        result = {"revision": self.schedule["revision"],
                  "tenths_c": round(min(temperatures) * 10) if all(t is not None for t in temperatures) else None}
        if next_poll is not None:
            fresh = min(source.get("fresh_for_s", 0) for source in sources)
            result["lease_s"] = min(max(10, next_poll + 5), fresh) if result["tenths_c"] is not None else 0
        return result

    def expire(self, now):
        for operation in (self.schedule_change, self.command, self.timing_change, self.market_change,
                          self.room_sensor_change):
            if (operation and operation["result"] in ("queued", "delivered")
                    and (now >= operation["expires"] or not self.online(now))):
                operation["result"] = "unconfirmed"

    def exchange(self, body, now, response=None):
        state, ack = body.get("state"), body.get("ack")
        room = body.get("room_c")
        config = room_sensor_config(body["room_sensor_config"]) if "room_sensor_config" in body else None
        sensors = body.get("room_sensors", [])
        discovered = body.get("ble_discovered", [])
        if (type(discovered) is not list or len(discovered) > 8
                or any(type(item) is not list or len(item) != 3
                       or type(item[0]) is not str or not re.fullmatch(r"[0-9a-f]{12}", item[0])
                       or type(item[1]) not in (int, float) or not -40 <= item[1] <= 125
                       or type(item[2]) not in (int, float) or not 0 <= item[2] <= 100
                       for item in discovered)):
            raise ValueError
        target = body.get("target_half_c", 0)
        if type(sensors) is not list or len(sensors) > ROOM_SENSOR_COUNT or type(target) is not int or not 0 <= target <= 60:
            raise ValueError
        readings = {}
        for sensor in sensors:
            if type(sensor) is not dict:
                raise ValueError
            slot, sensor_id, temperature, humidity = (
                sensor.get(key) for key in ("slot", "id", "temperature_c", "humidity_pct"))
            if (type(slot) is not int or not 1 <= slot <= ROOM_SENSOR_COUNT or slot in readings
                    or type(sensor_id) is not str):
                raise ValueError
            if sensor_id:
                if (not re.fullmatch(r"[0-9A-Fa-f]{12}", sensor_id)
                        or type(temperature) not in (int, float) or not -40 <= temperature <= 125
                        or type(humidity) not in (int, float) or not 0 <= humidity <= 100):
                    raise ValueError
            elif temperature is not None or humidity is not None:
                raise ValueError
            readings[slot] = dict(slot=slot, id=sensor_id, temperature_c=temperature, humidity_pct=humidity)
        configured_slots = {slot for slot, host in enumerate(config["hosts"], 1) if host} if config else set()
        if set(readings) != configured_slots:
            raise ValueError
        timing = body.get("timing")
        if "timing" in body:
            if type(timing) is not dict:
                raise ValueError
            poll, offline, revision = (timing.get(key) for key in ("poll_interval_s", "offline_timeout_s", "revision"))
            if (any(type(value) is not int for value in (poll, offline, revision))
                    or not 1 <= poll <= MAX_POLL_INTERVAL or not 2 * poll + 3 <= offline <= MAX_OFFLINE_TIMEOUT
                    or not 0 <= revision < 2**31):
                raise ValueError
            reported = timing
            timing = dict(poll_interval_s=poll, offline_timeout_s=offline, revision=revision)
            if "passive" in reported:
                if type(reported["passive"]) is not bool:
                    raise ValueError
                timing["passive"] = reported["passive"]
        if room is not None and (type(room) is not int or not -40 <= room <= 60):
            raise ValueError
        writable = body.get("writable", False)
        pump_online = body.get("pump_online", state is not None)
        if type(pump_online) is not bool or (state is not None and not pump_online):
            raise ValueError
        if type(writable) != bool:
            raise ValueError
        passive = bool(timing and timing.get("passive"))
        writable = writable and not passive
        if state is not None and (
            type(state) != list or len(state) != 6
            or any(type(v) != int or not 0 <= v <= 255 for v in state)
        ):
            raise ValueError
        if ack is not None and (
            type(ack) != dict or type(ack.get("id")) != str
            or ack.get("result") not in ("confirmed", "rejected", "unconfirmed")
        ):
            raise ValueError
        market = body.get("market")
        supports_none = False
        if "market" in body:
            if (type(market) is not dict or type(market.get("zone")) is not str or market["zone"] not in MARKETS
                    or type(market.get("revision")) is not int or not 0 <= market["revision"] < 2**31):
                raise ValueError
            supports_none = market.get("supports_none", False)
            if type(supports_none) is not bool:
                raise ValueError
            market = {key: market[key] for key in ("zone", "revision")}
        clock = None
        if "boot_id" in body:
            boot, delay, overdue = (body.get(key) for key in ("boot_id", "clock_delay_s", "clock_overdue"))
            if (type(boot) is not str or len(boot) != 16 or any(ch not in "0123456789abcdef" for ch in boot)
                    or type(delay) is not int or not 0 <= delay <= 0xffffffff or type(overdue) is not bool):
                raise ValueError
            clock = (boot, delay, overdue)
        market_changed = market != self.market
        schedule = decode_device_schedule(body) if "schedule" in body else None
        self.seen, self.state, self.writable = now, state, writable
        self.room_sensor_config = config
        self.room_sensors = list(readings.values())
        self.ble_discovered = discovered if config and config.get("ble_enabled") else []
        self.target_half_c = (target or state[1]) if state is not None else None
        sensor_edit = self.sync_room_sensor_drafts(config, now)
        if sensor_edit is not None and response is not None:
            response["room_sensor_config"] = sensor_edit
        timing_edit = self.update_timing(timing)
        if timing_edit is not None and response is not None:
            response["timing"] = timing_edit
        self.market_supports_none = supports_none or bool(market and market["zone"] == "none")
        market_edit = self.update_market(market)
        if market_edit is not None and response is not None:
            response["market"] = market_edit
        self.room_c = room if state is not None else None
        self.pump_online = pump_online
        self.clock = clock
        cmd = self.command
        if ack and cmd and ack["id"] == cmd["id"] and cmd["result"] == "delivered":
            cmd["result"] = ack["result"]
        if schedule is None:
            self.schedule = None
        else:
            if not market_changed and self.schedule and self.schedule["revision"] == schedule["revision"]:
                for day in ("today", "tomorrow"):
                    if day not in schedule and day in self.schedule:
                        schedule[day] = self.schedule[day]
            self.schedule = schedule
            self.remember_schedule(schedule)
            update = schedule["ack"]
            change = self.schedule_change
            if update and change and change["result"] == "delivered" and update["id"] == change["id"]:
                change["result"] = update["result"]
        cmd = self.command
        if passive:
            for operation in (cmd, self.schedule_change):
                if operation and operation["result"] == "queued":
                    operation["result"] = "rejected"
        if writable and state is not None and cmd and cmd["result"] == "queued":
            cmd["result"] = "delivered"
            return {key: cmd[key] for key in ("id", "op", "value")}
        return None

    def enqueue(self, body, now):
        op, value = body.get("op"), body.get("value")
        if type(op) != str or type(value) != int or value not in RANGES.get(op, ()):
            raise ValueError
        if not self.online(now) or self.state is None:
            return 503, {"error": "Heat pump unavailable"}
        if not self.writable:
            return 409, {"error": "Controller is in read-only commissioning"}
        if self.command and self.command["result"] in ("queued", "delivered"):
            return 409, {"error": "A command is pending"}
        self.command = dict(id=secrets.token_hex(16), op=op, value=value,
                            expires=now + self.operation_timeout(), result="queued")
        return 202, {"id": self.command["id"]}

    def status(self, now):
        online = self.online(now)
        return {"online": online, "state": self.state if online else None,
                "room_c": self.room_c if online else None,
                "target_half_c": self.target_half_c if online else None,
                "room_reference": self.room_sensor_config["reference"] if self.room_sensor_config else 0,
                "room_sensors": self.named_room_sensors(online),
                "writable": online and self.writable,
                "passive": bool(online and self.timing and self.timing.get("passive")),
                "command": {key: self.command[key] for key in ("id", "result")}
                if self.command else None}


    def store_room_sensor_drafts(self, drafts):
        if self.access:
            self.access.store_room_sensor_drafts(drafts)
        self.room_sensor_drafts = drafts

    def merge_room_sensor_drafts(self, config):
        proposal = dict(config, hosts=list(config["hosts"]), names=list(config["names"]))
        for slot, draft in self.room_sensor_drafts.items():
            if slot in ("reference", "ble_enabled"):
                continue
            index = int(slot) - 1
            proposal["hosts"][index] = draft["host"]
            proposal["names"][index] = draft["name"]
        reference = next((draft["reference"] for draft in self.room_sensor_drafts.values()
                          if "reference" in draft), proposal["reference"])
        proposal["reference"] = reference if not reference or proposal["hosts"][reference - 1] else 0
        if "ble_enabled" in self.room_sensor_drafts:
            proposal["ble_enabled"] = self.room_sensor_drafts["ble_enabled"]["enabled"]
        return proposal

    def sync_room_sensor_drafts(self, config, now):
        change = self.room_sensor_change
        if change and change["result"] in ("queued", "delivered"):
            edit = self.confirm_device_edit(change, config)
            if change["result"] == "confirmed" and "drafts" in change:
                self.store_room_sensor_drafts({slot: draft for slot, draft in self.room_sensor_drafts.items()
                                              if change["drafts"].get(slot) != draft})
            return edit
        if not self.room_sensor_drafts or not config or "names" not in config:
            return None
        if "ble_enabled" not in config and (
                "ble_enabled" in self.room_sensor_drafts or
                any(draft.get("host", "").startswith("ble:") for draft in self.room_sensor_drafts.values())):
            return None
        try:
            proposal = room_sensor_config(self.merge_room_sensor_drafts(config))
        except ValueError:
            return None
        if proposal == config:
            self.store_room_sensor_drafts({})
            return None
        self.room_sensor_change = dict(id=secrets.token_hex(16), result="delivered",
                                       settings=proposal, drafts=self.room_sensor_drafts,
                                       expires=now + self.operation_timeout())
        return proposal

    def save_room_sensor_slot(self, body, allow_ble=False):
        slot, host, name = (body.get(key) for key in ("slot", "host", "name"))
        reference = body.get("reference")
        if (type(slot) is not int or not 1 <= slot <= ROOM_SENSOR_COUNT or type(host) is not str
                or not re.fullmatch(r"(?:[A-Za-z0-9.-]{0,63}|ble:[0-9a-f]{12})" if allow_ble
                                    else r"[A-Za-z0-9.-]{0,63}", host) or type(name) is not str
                or not re.fullmatch(r"[A-Za-z0-9 ._\-]{0,24}", name)
                or (reference is not None and (type(reference) is not int or not 0 <= reference <= ROOM_SENSOR_COUNT))):
            return 400, {"error": "Enter a valid local address and a name of up to 24 letters, digits, spaces, dots, underscores or hyphens."}
        drafts = {key: dict(value) for key, value in self.room_sensor_drafts.items()}
        draft = dict(host=host, name=name if host else "")
        if reference is not None:
            drafts.pop("reference", None)
            for value in drafts.values():
                value.pop("reference", None)
            draft["reference"] = reference
        elif "reference" in drafts.get(str(slot), {}):
            draft["reference"] = drafts[str(slot)]["reference"]
        if host and any(key != str(slot) and value.get("host", "").lower() == host.lower()
                        for key, value in drafts.items()):
            return 400, {"error": "Use a distinct address for each sensor."}
        drafts[str(slot)] = draft
        self.store_room_sensor_drafts(drafts)
        return 202, {"result": "saved on relay"}

    def save_ble_receiver(self, body):
        enabled = body.get("enabled")
        if type(enabled) is not bool:
            return 400, {"error": "Choose whether to receive BLE advertisements."}
        self.store_room_sensor_drafts({**self.room_sensor_drafts, "ble_enabled": {"enabled": enabled}})
        return 202, {"result": "saved on relay"}

    def save_ble_sensor(self, body, now):
        address, slot = body.get("address"), body.get("slot")
        status = self.room_sensor_status(now)
        config = status["draft_config"]
        if type(address) is not str or not re.fullmatch(r"[0-9a-f]{12}", address):
            return 400, {"error": "Choose a discovered BLE sensor."}
        if type(slot) is not int or not 1 <= slot <= ROOM_SENSOR_COUNT:
            return 400, {"error": "Choose a sensor slot."}
        host = "ble:" + address
        current = config["hosts"][slot - 1]
        if current != host:
            if current or host in config["hosts"]:
                return 409, {"error": "Choose an empty slot and a sensor that has not already been added."}
            if not config.get("ble_enabled") or not any(row[0] == address for row in status["discovered"]):
                return 409, {"error": "The controller must receive a recent advertisement before adding this sensor."}
        return self.save_room_sensor_slot(dict(body, host=host), allow_ble=True)

    def save_room_reference(self, body, now):
        reference = body.get("reference")
        config = self.room_sensor_status(now)["draft_config"]
        if (type(reference) is not int or not 0 <= reference <= ROOM_SENSOR_COUNT
                or (reference and not config["hosts"][reference - 1])):
            return 400, {"error": "Choose a configured sensor or None."}
        drafts = {key: {field: value for field, value in draft.items() if field != "reference"}
                  for key, draft in self.room_sensor_drafts.items() if key != "reference"}
        drafts["reference"] = {"reference": reference}
        self.store_room_sensor_drafts(drafts)
        return 202, {"result": "saved on relay"}

    def room_sensor_status(self, now):
        self.expire(now)
        change = self.room_sensor_change
        config = self.room_sensor_config
        draft_config = config or dict(hosts=[""] * ROOM_SENSOR_COUNT, names=[""] * ROOM_SENSOR_COUNT, reference=0)
        if "names" not in draft_config:
            draft_config = dict(draft_config, names=[""] * ROOM_SENSOR_COUNT)
        if self.room_sensor_drafts:
            draft_config = self.merge_room_sensor_drafts(draft_config)
        try:
            room_sensor_config(dict(draft_config, revision=draft_config.get("revision", 0)))
            conflict = False
        except ValueError:
            conflict = True
        discovered = self.ble_discovered if self.online(now) and now - self.seen < 45 and draft_config.get("ble_enabled") else []
        return dict(config=config, draft_config=draft_config, discovered=discovered, pending=bool(self.room_sensor_drafts), conflict=conflict, editable=self.online(now) and self.room_sensor_config is not None,
                    update={key: change[key] for key in ("id", "result")} if change else None)

    def queue_room_sensors(self, body, now):
        status = self.room_sensor_status(now)
        try:
            proposal = room_sensor_config(body)
        except ValueError:
            return 400, {"error": "Use distinct addresses and choose a configured sensor or None."}
        if not status["editable"]:
            return 409, {"error": "An online ESP32 running compatible firmware is required."}
        if status["update"] and status["update"]["result"] in ("queued", "delivered"):
            return 409, {"error": "A room sensor edit is pending."}
        if proposal["revision"] != self.room_sensor_config["revision"]:
            return 409, {"error": "Sensor settings changed on the ESP32. Reload before editing."}
        if ("names" in proposal) != ("names" in self.room_sensor_config):
            return 409, {"error": "Reload the sensor editor or update the ESP32 firmware to configure names."}
        if proposal == self.room_sensor_config:
            return 200, {"result": "confirmed"}
        timeout = self.operation_timeout()
        self.room_sensor_change = dict(id=secrets.token_hex(16), settings=proposal, result="queued", expires=now + timeout)
        return 202, {"id": self.room_sensor_change["id"], "confirm_within_s": timeout}

    def queue_schedule(self, body, now):
        settings = body.get("settings")
        if not isinstance(settings, dict) or not valid_id(body.get("revision")):
            raise ValueError("Missing schedule settings or revision")
        proposal = validate_settings(settings)
        if not self.schedule or not self.online(now):
            return 503, {"error": "ESP32 schedule unavailable"}
        if not self.writable:
            return 409, {"error": "Controller is in read-only commissioning"}
        if body["revision"] != self.schedule["revision"]:
            return 409, {"error": "Schedule changed on the ESP32. Reload before editing."}
        current = self.schedule["settings"]
        if "minimum_sensors" not in proposal and "minimum_sensors" in current:
            proposal["minimum_sensors"] = current["minimum_sensors"]
        if "timezone" in current:
            proposal.setdefault("timezone", current["timezone"])
        elif proposal.pop("timezone", DEFAULT_TIMEZONE) != DEFAULT_TIMEZONE:
            return 409, {"error": "Update the ESP32 firmware to change the weekly timer time zone."}
        if "price_limit" in current:
            proposal.setdefault("price_limit", current["price_limit"])
        elif proposal.pop("price_limit", None) is not None:
            return 409, {"error": "Update the ESP32 firmware to use the price threshold."}
        chosen = proposal.get("minimum_sensors", [INDOOR_SENSOR])
        if "minimum_sensors" not in current:
            if chosen and chosen != [INDOOR_SENSOR]:
                return 409, {"error": "Update the ESP32 firmware to use external temperature sensors."}
            proposal.pop("minimum_sensors", None)
        else:
            if proposal["minimum_c"] is not None and not chosen:
                raise ValueError("Select a minimum-temperature sensor or disable the minimum.")
            known = set(current["minimum_sensors"]) | set(self.sensor_catalog())
            if any(sensor not in known for sensor in chosen):
                raise ValueError("Choose temperature sensors from the available list.")
        if self.schedule_change and self.schedule_change["result"] in ("queued", "delivered"):
            return 409, {"error": "A schedule edit is pending"}
        identifier = secrets.token_hex(16)
        timeout = self.operation_timeout()
        self.schedule_change = dict(id=identifier, revision=body["revision"], settings=proposal,
                                    expires=now + timeout, result="queued")
        return 202, {"id": identifier, "confirm_within_s": timeout}

    def take_schedule(self):
        change = self.schedule_change
        if not (self.schedule and self.writable and change and change["result"] == "queued"):
            return None
        if self.schedule["revision"] != change["revision"]:
            change["result"] = "conflict"
            return None
        change["result"] = "delivered"
        return {key: change[key] for key in ("id", "revision", "settings")}

    def schedule_status(self, now):
        live = self.schedule is not None and self.online(now)
        cached = self.saved_schedule or {}
        view = ({key: value for key, value in self.schedule.items() if key != "ack"}
                if live else {"settings": cached.get("settings"), "revision": cached.get("revision"),
                              "desired": None, "minimum_active": None})
        if view["settings"] is None:
            view["defaults"] = {**DEFAULT, "minimum_sensors": []}
        change = self.schedule_change
        labels = cached.get("sensor_labels", {})
        catalog = self.sensor_catalog(self.online(now))
        view.update(online=self.online(now), live=live, writable=live and self.writable,
                    passive=bool(live and self.timing and self.timing.get("passive")),
                    cached_at=cached.get("cached_at"), sensor_labels=labels,
                    sensors=[{"id": identifier, **reading} for identifier, reading in catalog.items()],
                    room_c=self.room_c if live else None,
                    update={k: change[k] for k in ("id", "result")} if change else None)
        forecast_market = self.market["zone"] if self.market else self.access.price_market() if self.access else "FI"
        zone = market_zone(forecast_market)
        settings = view["settings"] or {}
        view.update(timezone=settings.get("timezone", DEFAULT_TIMEZONE),
                    timezones=SCHEDULE_TIMEZONES)
        view.update(forecast_market=forecast_market, forecast_timezone=zone.key)
        local = datetime.now(zone).date()
        for offset, key in enumerate(("today", "tomorrow")):
            rows = view.get(key)
            if forecast_market == "none" or (rows and (datetime.fromisoformat(rows[0]["start"]).astimezone(zone).date() - local).days != offset):
                view[key] = None
        return 200, view


def valid_id(value):
    return isinstance(value, str) and len(value) == 32 and all(c in "0123456789abcdef" for c in value)


def decode_device_schedule(body):
    report = body["schedule"]
    if not isinstance(report, dict) or not valid_id(report.get("revision")):
        raise ValueError
    settings = report.get("settings")
    desired, active, ack = report.get("desired"), report.get("minimum_active"), report.get("ack")
    if not isinstance(settings, dict) or desired is not None and type(desired) is not bool or type(active) is not bool:
        raise ValueError
    if ack is not None and (not isinstance(ack, dict) or not valid_id(ack.get("id")) or
                            ack.get("result") not in ("saved", "conflict", "rejected", "error")):
        raise ValueError
    value = dict(settings=validate_settings(settings), revision=report["revision"],
                 desired=desired, minimum_active=active, ack=ack)
    for flag in ("price_active", "price_fallback", "minimum_reading", "minimum_fallback", "automatic_failed"):
        if flag in report:
            if type(report[flag]) is not bool:
                raise ValueError
            value[flag] = report[flag]
    if "automatic_result" in report:
        if report["automatic_result"] not in ("idle", "pending", "confirmed", "rejected", "unconfirmed"):
            raise ValueError
        value["automatic_result"] = report["automatic_result"]
    for key in ("today", "tomorrow"):
        if key not in body:
            continue
        rows = body[key]
        if rows is None:
            value[key] = None
            continue
        if not isinstance(rows, list) or len(rows) != value["settings"]["hours"] * 4:
            raise ValueError
        converted = []
        last = 0
        for row in rows:
            if (not isinstance(row, list) or len(row) != 2 or any(type(x) is not int for x in row)
                    or not max(last+1,1700000000) <= row[0] <= 4102444800 or row[0] % 900
                    or abs(row[1]) > 10000000):
                raise ValueError
            last = row[0]
            converted.append({"start": datetime.fromtimestamp(last, timezone.utc).isoformat(), "price": row[1] / 1000})
        value[key] = converted
    return value
