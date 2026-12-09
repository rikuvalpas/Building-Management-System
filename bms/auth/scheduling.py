"""Schema validation for ESP32 schedule reports and browser edits."""
import re
from zoneinfo import ZoneInfo

FINLAND = ZoneInfo("Europe/Helsinki")
DEFAULT = {"mode": "off", "hours": 8, "start": "06:00", "stop": "22:00",
           "weekdays": list(range(7)), "minimum_c": None}
INDOOR_SENSOR = "indoor"
SCHEDULE_TIMEZONES = (
    "Europe/Helsinki",
    "UTC",
    "Europe/Athens",
    "Europe/Bucharest",
    "Europe/Riga",
    "Europe/Sofia",
    "Europe/Tallinn",
    "Europe/Vilnius",
    "Europe/Amsterdam",
    "Europe/Berlin",
    "Europe/Brussels",
    "Europe/Budapest",
    "Europe/Copenhagen",
    "Europe/Oslo",
    "Europe/Paris",
    "Europe/Prague",
    "Europe/Rome",
    "Europe/Stockholm",
    "Europe/Vienna",
    "Europe/Warsaw",
    "Europe/Zurich",
    "Europe/Dublin",
    "Europe/Lisbon",
    "Europe/London",
)
DEFAULT_TIMEZONE = SCHEDULE_TIMEZONES[0]


def validate_settings(obj):
    if obj.get("mode") not in ("off", "cheapest", "timer"):
        raise ValueError("Choose a schedule mode")
    hours = obj.get("hours")
    if type(hours) is not int or not 4 <= hours <= 20:
        raise ValueError("Choose 4 to 20 whole hours")
    start, stop = obj.get("start"), obj.get("stop")
    for clock in (start, stop):
        if not isinstance(clock, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock):
            raise ValueError("Enter start and stop as HH:MM")
    days = obj.get("weekdays")
    if not isinstance(days, list) or any(type(d) is not int or not 0 <= d <= 6 for d in days):
        raise ValueError("Select valid weekdays")
    if obj["mode"] == "timer" and (start == stop or not days):
        raise ValueError("The timer needs distinct times and at least one weekday")
    minimum = obj.get("minimum_c")
    if minimum is not None and (type(minimum) not in (int, float) or not 4 <= minimum <= 29 or minimum * 2 % 1):
        raise ValueError("Choose a minimum from 4 to 29°C in 0.5°C steps")
    result = dict(mode=obj["mode"], hours=hours, start=start, stop=stop,
                  weekdays=sorted(set(days)), minimum_c=minimum)
    if "timezone" in obj:
        zone = obj["timezone"]
        if not isinstance(zone, str) or zone not in SCHEDULE_TIMEZONES:
            raise ValueError("Choose a supported weekly timer time zone.")
        result["timezone"] = zone
    if "price_limit" in obj:
        price = obj["price_limit"]
        if price is not None and (type(price) is not int or not -20 <= price <= 60):
            raise ValueError("Choose a whole price from -20 to 60 cents/kWh.")
        result["price_limit"] = price
    if "minimum_sensors" in obj:
        sensors = obj["minimum_sensors"]
        if (not isinstance(sensors, list) or not 1 <= len(sensors) <= 8
                or any(not isinstance(sensor, str) or
                       (sensor != INDOOR_SENSOR and not re.fullmatch(r"(?:[0-9a-f]{16}|lan[1-4])", sensor))
                       for sensor in sensors) or len(set(sensors)) != len(sensors)):
            raise ValueError("Select one to eight distinct temperature sensors.")
        result["minimum_sensors"] = sorted(sensors)
    return result
