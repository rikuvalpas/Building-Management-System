"""RVD125 relay protocol from the district heating project."""
import re
import secrets
import time
from ipaddress import IPv4Address, IPv4Network

CLOUD_PROTOCOL = 3
LEGACY_CLOUD_PROTOCOL = 2
REPORT_FIELDS = """firmware_version room_c nominal_c outside_c revision offset feedback writable reduced ble_enabled ble_sensors source stale_s room_age_s room_active lan_sensor_support lan_sensors ack result""".split()
REPORT_ALL = (1 << len(REPORT_FIELDS)) - 1


class GatewayBaselineRequired(ValueError):
    pass


class GatewayProtocolError(ValueError):
    pass


ADMIN_PAGES = {"/users", "/smtp", "/sign-in-access", "/integrations", "/esp32", "/display", "/experimental"}


def in_range(value, minimum, maximum):
    return type(value) in (int, float) and minimum <= value <= maximum


LAN_NETWORKS = tuple(IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def lan_host_valid(host):
    if not isinstance(host, str) or len(host) > 15:
        return False
    if not host:
        return True
    try:
        address = IPv4Address(host)
    except ValueError:
        return False
    return str(address) == host and any(address in network for network in LAN_NETWORKS)


def lan_sensors(raw):
    if not isinstance(raw, list) or len(raw) > 4:
        return []
    sensors = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        slot, host = entry.get("slot"), entry.get("host")
        if type(slot) is not int or not 1 <= slot <= 4 or not lan_host_valid(host):
            continue
        inputs = {"temperature_c": (0, 45), "humidity_pct": (0, 100), "age_s": (0, 86400)}
        sensors[slot] = {key: entry[key] if in_range(entry.get(key), *limits) else None
                         for key, limits in inputs.items()}
        sensors[slot].update(slot=slot, host=host, reachable=entry.get("reachable") is True)
    return [sensors[slot] for slot in sorted(sensors)]


class Relay:
    def __init__(self, web, access):
        self.web = web
        self.access = access
        self.reset_device()

    def reset_device(self):
        self.seen = float("-inf")
        self.telemetry = {}
        self.command = None
        self.protocol_error = None
        self.report_baseline = None

    def online(self, now):
        return now - self.seen < 20

    def status(self, now):
        command = self.command
        if command and command["result"] == "queued" and now >= command["expires"]:
            command["result"] = "expired"
        return {**(self.telemetry if self.online(now) else {}), "online": self.online(now),
                "protocol_error": self.protocol_error,
                "command": {key: command[key] for key in ("id", "result")} if command else None}

    def recent_ble(self, now):
        if not self.online(now) or not self.telemetry.get("ble_enabled"):
            return []
        elapsed = max(0, int(now - self.seen))
        return [{**sensor, "age_s": sensor["age_s"] + elapsed}
                for sensor in self.telemetry.get("ble_sensors", [])
                if sensor["age_s"] + elapsed < 600]

    def enqueue(self, body, now):
        if self.protocol_error:
            return 409, {"error": self.protocol_error}
        revision = body.get("revision")
        if type(revision) is not int or not 0 <= revision <= 0xffffffff:
            return 400, {"error": "A valid gateway settings revision is required."}
        body = {key: value for key, value in body.items() if key != "revision"}
        absolute = set(body) == {"target_c", "nominal_c"}
        experimental = set(body) == {"reduced", "ble_enabled"}
        if experimental:
            if any(type(body[key]) is not bool for key in body):
                return 400, {"error": "Both experimental settings must be on or off."}
            if "reduced" not in self.telemetry:
                return 409, {"error": "Connect a BSB-LAN Gateway running v1.5.0 to change experimental settings."}
            change = body
        elif self.telemetry.get("reduced") and (absolute or set(body) in ({"offset"}, {"feedback"})):
            return 409, {"error": "The administrator enabled reduced room setpoint. Normal heating controls are disabled."}
        elif set(body) == {"feedback"} and type(body["feedback"]) is bool:
            if type(self.telemetry.get("feedback")) is not bool:
                return 409, {"error": "The gateway does not report room feedback mode."}
            change = {"feedback": body["feedback"]}
        elif set(body) == {"sensor_slot", "sensor_host"}:
            if "lan_sensors" not in self.telemetry:
                return 409, {"error": "Upgrade the BSB-LAN Gateway to v1.4.0 to configure LAN sensors."}
            slot, host = body["sensor_slot"], body["sensor_host"]
            if type(slot) is not int or not 1 <= slot <= 4 or not lan_host_valid(host):
                return 400, {"error": "Choose a slot from 1 to 4 and enter a private IPv4 address, or leave the address blank."}
            if not host and self.telemetry.get("source") == f"lan{slot}":
                return 409, {"error": "Choose another room feedback source before removing this sensor."}
            change = body
        elif set(body) == {"source", "stale_s"}:
            source, stale = body["source"], body["stale_s"]
            if "source" not in self.telemetry:
                return 409, {"error": "Upgrade the BSB-LAN Gateway to v1.3.0 to change the room source."}
            if (not isinstance(source, str) or
                source not in ("local", "indoor", "outdoor") and
                source != self.telemetry["source"] and
                not any(source == f"lan{sensor['slot']}" and sensor["host"]
                        for sensor in self.telemetry.get("lan_sensors", [])) and
                (self.access is None or source not in self.access.temperature_sensors())):
                return 400, {"error": "Choose a room temperature sensor from the list."}
            if type(stale) is not int or not 30 <= stale <= 1800:
                return 400, {"error": "Enter a stale timeout from 30 to 1,800 seconds."}
            change = body
        elif absolute:
            nominal = self.telemetry.get("nominal_c")
            target = body["target_c"]
            if not in_range(body["nominal_c"], 8, 35) or not in_range(target, 5, 38):
                return 400, {"error": "Choose a room target from the available temperatures."}
            if nominal is None or body["nominal_c"] != nominal:
                return 409, {"error": "The Siemens comfort temperature changed or is unavailable. Select the target again."}
            steps = (target - nominal) * 2
            if not -6 <= steps <= 6 or abs(steps - round(steps)) > 1e-6:
                return 400, {"error": "Choose a target within 3 °C of the Siemens comfort temperature in 0.5 °C steps."}
            change = {"offset": round(steps), "expected_nominal": nominal}
        elif set(body) == {"offset"} and type(body["offset"]) is int and -6 <= body["offset"] <= 6:
            change = {"offset": body["offset"]}
        else:
            return 400, {"error": "Choose an available room target or change the room feedback mode."}
        self.status(now)
        if not self.online(now) or (not experimental and self.telemetry.get("writable") is not True):
            return 409, {"error": "The room controller is unavailable for adjustments."}
        if revision != self.telemetry.get("revision"):
            return 409, {"error": "Settings changed on the Olimex. Review the current values and try again."}
        if self.command and self.command["result"] == "queued":
            return 409, {"error": "A heating change is pending."}
        identifier = secrets.token_hex(16)
        self.command = dict(id=identifier, expires=now + 20, result="queued", revision=revision, **change)
        return 202, {"id": identifier}

    def exchange(self, body, now):
        service = body.get("service")
        protocol = body.get("protocol_version", LEGACY_CLOUD_PROTOCOL)
        if (type(protocol) is not int
                or (service, protocol) not in (("rvd125-gateway-v2", LEGACY_CLOUD_PROTOCOL),
                                               ("rvd125-gateway-v3", CLOUD_PROTOCOL))):
            reported = "an unrecognized service or protocol"
            if type(protocol) is int and 1 <= protocol <= 65535:
                reported = f"protocol {protocol}"
            self.reset_device()
            self.protocol_error = (
                f"BSB-LAN Gateway reported {reported}. This server supports cloud protocols 2 and 3. "
                "Install compatible gateway and server software to restore remote heating control."
            )
            raise GatewayProtocolError(self.protocol_error)
        baseline = None
        if protocol == CLOUD_PROTOCOL:
            boot, sequence, mask = (body.get(key) for key in ("boot_id", "sequence", "change_mask"))
            if (type(boot) is not int or not 0 <= boot <= 0xffffffff
                    or type(sequence) is not int or not 1 <= sequence <= 0xffffffff
                    or type(mask) is not int or not 0 <= mask <= REPORT_ALL):
                raise ValueError("Invalid gateway change-mask envelope.")
            fields = {key for i, key in enumerate(REPORT_FIELDS) if mask & (1 << i)}
            if set(body) != fields | {"boot_id", "sequence", "change_mask", "service", "protocol_version"}:
                raise ValueError("Gateway fields do not match the change mask.")
            if mask != REPORT_ALL:
                previous = self.report_baseline
                if not previous or previous[:2] != (boot, sequence - 1) or not self.online(now):
                    raise GatewayBaselineRequired("Send a full gateway report to restore synchronization.")
                report = previous[2].copy()
            else:
                report = {}
            report.update((key, body[key]) for key in fields)
            baseline = boot, sequence, report
            body = report
        revision = body.get("revision")
        if type(revision) is not int or not 0 <= revision <= 0xffffffff:
            raise ValueError("Gateway sent an invalid settings revision. Check the BSB-LAN Gateway firmware.")
        self.protocol_error = None
        self.report_baseline = baseline
        limits = {"room_c": (0, 45), "outside_c": (-60, 70), "nominal_c": (8, 35)}
        self.telemetry = {key: body[key] if in_range(body.get(key), *bounds) else None
                          for key, bounds in limits.items()}
        for key in ("reduced", "ble_enabled"):
            if type(body.get(key)) is bool:
                self.telemetry[key] = body[key]
        if self.telemetry.get("ble_enabled") and isinstance(body.get("ble_sensors"), list):
            self.telemetry["ble_sensors"] = [
                {key: entry[key] for key in ("address", "temperature_c", "humidity_pct", "age_s")}
                for entry in body["ble_sensors"][:8]
                if isinstance(entry, dict)
                and isinstance(entry.get("address"), str)
                and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", entry["address"])
                and in_range(entry.get("temperature_c"), -40, 85)
                and in_range(entry.get("humidity_pct"), 0, 100)
                and in_range(entry.get("age_s"), 0, 599)
            ]
        self.telemetry.update(revision=revision, cloud_protocol=protocol)
        offset = body.get("offset")
        self.telemetry["offset"] = offset if type(offset) is int and -6 <= offset <= 6 else None
        if type(body.get("feedback")) is bool:
            self.telemetry["feedback"] = body["feedback"]
        source, stale = body.get("source"), body.get("stale_s")
        if (isinstance(source, str) and
                (source in ("local", "indoor", "outdoor") or re.fullmatch(r"[0-9a-f]{16}|lan[1-4]", source)) and
                type(stale) is int and 30 <= stale <= 1800):
            age = body.get("room_age_s")
            self.telemetry.update(source=source, stale_s=stale, room_active=body.get("room_active") is True,
                                  room_age_s=int(age) if in_range(age, 0, 86400) else None)
        if body.get("lan_sensor_support") is True:
            self.telemetry["lan_sensors"] = lan_sensors(body.get("lan_sensors"))
        self.telemetry["writable"] = body.get("writable") is True
        self.seen = now
        self.status(now)
        command = self.command
        if command and command["result"] in ("queued", "expired"):
            if body.get("ack") == command["id"] and body.get("result") in ("gateway accepted", "rejected"):
                command["result"] = body["result"]
            elif command["result"] == "queued":
                if "expected_nominal" in command:
                    if command["expected_nominal"] != self.telemetry["nominal_c"]:
                        if not command.get("dispatched"):
                            command["result"] = "rejected"
                        return {"command": None}
                    command["dispatched"] = True
                pending = {key: command[key] for key in ("id", "revision", "offset", "feedback", "source", "stale_s", "sensor_slot", "sensor_host", "reduced", "ble_enabled") if key in command}
                return {"command": pending}
        return {"command": None}

    def selected_reading(self):
        source = self.telemetry.get("source", "")
        if len(source) != 16 or self.access is None:
            return None
        sample = self.access.temperature_sensors().get(source, {})
        observed = sample.get("observed_at")
        temperature = sample.get("temperature_c")
        if (type(observed) is int and 0 <= time.time() - observed < self.telemetry["stale_s"]
                and in_range(temperature, 0, 45)):
            return {"source": source, "temperature_c": temperature, "observed_at": observed}
        return None
