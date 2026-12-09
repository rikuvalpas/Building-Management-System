"""Tuya Cloud reader adapted from rikuvalpas/Tuya-weather-station-reader (4c43cbc)."""
import hashlib
import hmac
from http.client import HTTPException, HTTPSConnection
import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

ENDPOINTS = {
    "central-europe": "openapi.tuyaeu.com",
    "western-europe": "openapi-weaz.tuyaeu.com",
    "western-america": "openapi.tuyaus.com",
    "eastern-america": "openapi-ueaz.tuyaus.com",
    "india": "openapi.tuyain.com",
    "singapore": "openapi-sg.iotbing.com",
}


class TuyaError(Exception):
    pass


def connect_ipv4(address, timeout, source_address=None):
    host, port = address
    last_error = OSError(f"No IPv4 addresses found for {host}")
    for _, _, _, _, target in socket.getaddrinfo(
        host, port, socket.AF_INET, socket.SOCK_STREAM
    ):
        try:
            return socket.create_connection(target, timeout, source_address)
        except OSError as error:
            last_error = error
    raise last_error


class IPv4HTTPSConnection(HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = connect_ipv4


class IPv4HTTPSHandler(HTTPSHandler):
    def https_open(self, request):
        return self.do_open(IPv4HTTPSConnection, request)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Tuya:
    def __init__(self, region, access_id, secret, ipv4=False):
        self.url = "https://" + ENDPOINTS[region]
        self.access_id = access_id
        self.secret = secret.encode()
        handlers = [NoRedirect()]
        if ipv4:
            handlers.extend((ProxyHandler({}), IPv4HTTPSHandler()))
        self.open = build_opener(*handlers).open
        self.deadline = time.monotonic() + 45
        self.token = self.get("/v1.0/token?grant_type=1")["access_token"]

    def get(self, path):
        timestamp = str(time.time_ns() // 1_000_000)
        body_hash = hashlib.sha256(b"").hexdigest()
        token = getattr(self, "token", "")
        message = f"{self.access_id}{token}{timestamp}GET\n{body_hash}\n\n{path}"
        signature = hmac.new(self.secret, message.encode(), "sha256").hexdigest()
        headers = {
            "client_id": self.access_id,
            "t": timestamp,
            "sign_method": "HMAC-SHA256",
            "sign": signature.upper(),
        }
        if token:
            headers["access_token"] = token
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        with self.open(Request(self.url + path, headers=headers), timeout=min(8, remaining)) as response:
            raw = response.read(262145)
        if len(raw) > 262144:
            raise ValueError("Tuya response too large")
        payload = json.loads(raw)
        if not payload.get("success"):
            raise TuyaError(payload.get("code"))
        return payload["result"]

    def properties(self, device_id):
        path = "/v2.0/cloud/thing/" + quote(device_id, safe="") + "/shadow/properties"
        return self.get(path)["properties"]

    def status(self, device_id):
        return self.get("/v1.0/devices/" + quote(device_id, safe="") + "/status")

    def reports(self, device_id, codes, max_age):
        end_ms = time.time_ns() // 1_000_000
        query = urlencode({"codes": ",".join(codes), "end_time": end_ms,
                           "size": 20, "start_time": end_ms - max_age * 1000})
        path = "/v1.0/iot-03/devices/" + quote(device_id, safe="") + "/report-logs?" + query
        result = self.get(path)
        return result["logs"] if "logs" in result else result["list"]

    def online(self, device_id):
        path = "/v1.0/devices/" + quote(device_id, safe="")
        return self.get(path)["online"] is True

    def children(self, device_id):
        path = "/v1.0/iot-03/devices/" + quote(device_id, safe="") + "/sub-devices"
        return self.get(path)


DEFAULT_POLL_MINUTES = 1
MAX_POLL_MINUTES = 60
CHECK_GRACE_SECONDS = 90
MIN_FRESHNESS_MINUTES = 15
DEFAULT_FRESHNESS_MINUTES = 30
MAX_FRESHNESS_MINUTES = 120
WORKERS = 2
MAX_SENSORS = 32
CLOUD_ERRORS = (TuyaError, OSError, HTTPException, KeyError, ValueError, TypeError, AttributeError, RecursionError)


def cloud_error(error):
    if isinstance(error, TuyaError):
        code = str(error)
        if code == "1114":
            return "Tuya rejected the server IP. Check the project IP allowlist and IPv4 setting."
        if code.isascii() and code.isdecimal() and len(code) <= 8:
            return f"Tuya rejected the request (code {code}). Check credentials, region and project permissions."
        return "Tuya rejected the request."
    if isinstance(error, (OSError, HTTPException)):
        return "Could not reach Tuya Cloud or the request timed out."
    return "Tuya returned an unexpected response."


def measurement(status, key, divisor, low, high):
    raw = status.get(key)
    if type(raw) not in (str, int, float):
        return None
    try:
        value = float(raw) / divisor
    except (ValueError, OverflowError):
        return None
    return value if low <= value <= high else None


METRICS = {
    "va_temperature": (10, -100, 150),
    "va_humidity": (1, 0, 100),
}


def property_reading(entry, code, max_age):
    value = measurement({code: entry.get("value")}, code, *METRICS[code])
    timestamp = entry.get("time")
    if value is None or type(timestamp) is not int or not 0 < timestamp < 10**14:
        return None, 0
    reported = timestamp / 1000 if timestamp >= 10**11 else timestamp
    age = time.time() - reported
    if not -5 <= age < max_age:
        return None, 0
    return value, time.monotonic() + max_age - max(0, age)


def sensor_readings(client, device_id, max_age, *, gateway):
    error = None
    try:
        properties = {item["code"]: item for item in client.properties(device_id)}
    except CLOUD_ERRORS as exc:
        properties = {}
        error = exc
    readings = {code: property_reading(properties.get(code, {}), code, max_age) for code in METRICS}
    missing = [code for code, (value, _) in readings.items() if value is None]
    known_temperature = "va_temperature" in properties
    # A gateway with no weather properties may only relay its paired sensors.
    if missing and (not gateway or error is not None or any(code in properties for code in missing)):
        try:
            logs = client.reports(device_id, missing, max_age)
            if not isinstance(logs, list):
                raise ValueError
            for report in logs:
                code = report.get("code")
                if code in missing:
                    known_temperature |= code == "va_temperature"
                    reading = property_reading({"value": report.get("value"), "time": report.get("event_time")}, code, max_age)
                    if reading[1] > readings[code][1]:
                        readings[code] = reading
            error = None
        except CLOUD_ERRORS as exc:
            error = exc
    legacy = {}
    if any(value is None for value, _ in readings.values()):
        try:
            status = {item["code"]: item["value"] for item in client.status(device_id)}
            legacy = {code: value for code, limits in METRICS.items()
                      if (value := measurement(status, code, *limits)) is not None}
            known_temperature |= "va_temperature" in legacy
        except CLOUD_ERRORS as exc:
            error = error or exc
    return readings, known_temperature, error, legacy


def collect(config):
    """Return a snapshot. A failed gateway or device does not erase other readings."""
    try:
        client = Tuya(config["region"], config["access_id"], config["secret"], config["ipv4"])
    except CLOUD_ERRORS as error:
        return {"stations": [], "error": cloud_error(error)}
    stations = []
    max_age = freshness_seconds(config)
    status_cache = {}
    for gateway in config["gateways"]:
        station = {"id": gateway["id"], "name": gateway["name"], "sensors": [], "errors": [], "online": False}
        stations.append(station)
        gateway_id = gateway["id"]
        try:
            station["online"] = client.online(gateway_id) is True
        except CLOUD_ERRORS as error:
            station["errors"].append("Gateway: " + cloud_error(error))
        devices = {gateway_id: ("Station reading", station["online"])}
        try:
            children = client.children(gateway_id)
            if not isinstance(children, list):
                raise ValueError
            if len(children) > MAX_SENSORS:
                station["errors"].append(f"Only the first {MAX_SENSORS} paired sensors are read.")
            for child in children[:MAX_SENSORS]:
                device_id = child.get("id")
                if isinstance(device_id, str) and 0 < len(device_id) <= 128:
                    name = child.get("name")
                    devices.setdefault(device_id, (name[:100] if isinstance(name, str) and name else "Paired sensor",
                                                   child.get("online") is not False))
        except CLOUD_ERRORS as error:
            station["errors"].append("Discovery: " + cloud_error(error))
        for device_id, (name, online) in devices.items():
            temperature = humidity = None
            temperature_until = humidity_until = 0
            has_temperature = False
            unverified = False
            legacy = {}
            if online:
                if device_id not in status_cache:
                    status_cache[device_id] = sensor_readings(client, device_id, max_age, gateway=device_id == gateway_id)
                readings, has_temperature, error, legacy = status_cache[device_id]
                (temperature, temperature_until) = readings["va_temperature"]
                (humidity, humidity_until) = readings["va_humidity"]
                online = temperature is not None or humidity is not None
                if error is not None:
                    station["errors"].append(f"{name}: {cloud_error(error)}")
                unverified = not online and (error is not None or bool(legacy))
            if device_id != gateway_id or has_temperature or humidity is not None or legacy:
                station["sensors"].append({"id": device_id, "name": name, "online": online, "unverified": unverified,
                                           "temperature_c": temperature, "humidity": humidity,
                                           "has_temperature": has_temperature, "legacy": legacy,
                                           "temperature_until": temperature_until, "humidity_until": humidity_until})
        if not any(has_reading(sensor) for sensor in station["sensors"]) and not station["errors"]:
            station["errors"].append("No temperature or humidity readings were reported.")
    return {"stations": stations, "error": None}


def has_reading(sensor):
    return sensor["temperature_c"] is not None or sensor["humidity"] is not None


def offline_sensor(sensor):
    return {**sensor, "online": False, "unverified": False, "temperature_c": None, "humidity": None,
            "temperature_until": 0, "humidity_until": 0, "legacy": {}, "observed_until": 0}


def reconcile_sensor(sensor, earlier, previous_check, max_age):
    legacy = sensor["legacy"]
    prior = earlier.get("legacy", {})
    # A change confirms the current status response for this sensor. Identical responses never renew it.
    changed = any(code in prior and prior[code] != value for code, value in legacy.items())
    expiry = previous_check + max_age if changed else earlier.get("observed_until", 0)
    if not legacy or expiry <= time.monotonic():
        expiry = 0
    result = {**sensor, "has_temperature": sensor["has_temperature"] or earlier.get("has_temperature", False),
              "observed_until": expiry}
    if expiry:
        for code, field, until in (("va_temperature", "temperature_c", "temperature_until"),
                                   ("va_humidity", "humidity", "humidity_until")):
            if code in legacy and result[field] is None:
                result.update({field: legacy[code], until: expiry, "online": True, "unverified": False})
    return result


def retain_sensor_names(config, reading, previous, previous_check=0):
    """Keep discovered names and reconcile readings from the legacy status API."""
    current = {station["id"]: station for station in reading["stations"]}
    known = {station["id"]: station["sensors"] for station in previous.get("stations", [])}
    max_age = freshness_seconds(config)
    stations = []
    for gateway in config["gateways"]:
        identifier = gateway["id"]
        station = current.get(identifier, {"id": identifier, "name": gateway["name"],
                                           "online": False, "sensors": [], "errors": []})
        earlier = {sensor["id"]: sensor for sensor in known.get(identifier, [])}
        sensors = {sensor["id"]: reconcile_sensor(sensor, earlier.get(sensor["id"], {}), previous_check, max_age)
                   for sensor in station["sensors"]}
        for sensor in earlier.values():
            if len(sensors) >= MAX_SENSORS + 1:
                break
            sensors.setdefault(sensor["id"], offline_sensor(sensor))
        stations.append({**station, "sensors": list(sensors.values())})
    return {**reading, "stations": stations}


def freshness_seconds(config):
    return 60 * config.get("freshness_minutes", DEFAULT_FRESHNESS_MINUTES)


def check_interval(config):
    return 60 * config.get("poll_minutes", DEFAULT_POLL_MINUTES)


def same_source(first, second):
    if first is None or second is None:
        return False
    # A cadence edit can reuse the current check without extending measurement timestamps.
    def reading_config(config):
        return {"freshness_minutes": DEFAULT_FRESHNESS_MINUTES,
                **{key: value for key, value in config.items() if key != "poll_minutes"}}

    return reading_config(first) == reading_config(second)


class WeatherMonitor:
    """Runs network requests outside the relay HTTP thread. Cache is memory-only."""

    def __init__(self):
        self.executor = ThreadPoolExecutor(max_workers=WORKERS)
        self.jobs = {}
        self.results = {}
        self.requested = set()

    def tick(self, configs):
        for identifier, (config, future) in list(self.jobs.items()):
            if future.done():
                del self.jobs[identifier]
                if same_source(configs.get(identifier), config):
                    try:
                        reading = future.result()
                    except Exception:
                        reading = {"stations": [], "error": "Could not complete the weather check."}
                    previous = self.results.get(identifier)
                    known = previous[1] if previous and same_source(previous[0], config) else {}
                    reading = retain_sensor_names(config, reading, known, previous[3] if known else 0)
                    self.results[identifier] = (config, reading, time.time(), time.monotonic())
        for identifier, result in list(self.results.items()):
            if not same_source(configs.get(identifier), result[0]):
                del self.results[identifier]
        now = time.monotonic()
        self.requested.intersection_update(configs)
        # Explicit tests run before routine refreshes.
        ordered = sorted(configs, key=lambda key: (
            key not in self.requested, self.results[key][3] if key in self.results else 0))
        for identifier in ordered:
            if len(self.jobs) >= WORKERS:
                break
            if identifier in self.jobs:
                continue
            result = self.results.get(identifier)
            if identifier in self.requested or result is None or now - result[3] >= check_interval(configs[identifier]):
                config = configs[identifier]
                self.jobs[identifier] = (config, self.executor.submit(collect, config))
                self.requested.discard(identifier)

    def test(self, identifier):
        if identifier not in self.jobs:
            self.requested.add(identifier)

    def snapshot(self, identifier, config):
        result = self.results.get(identifier)
        if result is None or not same_source(result[0], config):
            return {"checked_at": None, "stations": [], "error": None, "fresh_for_s": 0}
        now = time.monotonic()
        remaining = max(0, int(check_interval(config) + CHECK_GRACE_SECONDS - (now - result[3])))
        reading = result[1]
        stations = []
        for station in reading["stations"]:
            sensors = []
            for sensor in station["sensors"]:
                if not remaining:
                    sensors.append(offline_sensor(sensor))
                    continue
                if not sensor["online"]:
                    sensors.append(sensor)
                    continue
                temperature_lease = max(0, min(remaining, int(sensor["temperature_until"] - now)))
                humidity_valid = sensor["humidity_until"] > now
                sensors.append({**sensor, "online": bool(temperature_lease or humidity_valid),
                                "temperature_c": sensor["temperature_c"] if temperature_lease else None,
                                "humidity": sensor["humidity"] if humidity_valid else None,
                                "fresh_for_s": temperature_lease})
            paired_sensor_online = any(sensor["id"] != station["id"] and sensor["online"] for sensor in sensors)
            online = bool(remaining and (station["online"] or paired_sensor_online))
            if not online:
                sensors = [offline_sensor(sensor) for sensor in sensors]
            stations.append({**station, "online": online, "sensors": sensors})
        return {**reading, "stations": stations, "checked_at": result[2], "fresh_for_s": remaining}
