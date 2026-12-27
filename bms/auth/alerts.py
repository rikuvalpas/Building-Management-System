"""Per-account alert thresholds and telemetry conditions."""

from .scheduling import INDOOR_SENSOR

DEFAULTS = {
    "temperature": False, "heat_low": 10, "heat_high": 23,
    "cool_low": 18, "cool_high": 28, "other_low": 5, "other_high": 30,
    "pump_offline": False, "esp_offline": False, "sensors": [INDOOR_SENSOR],
}
SWITCHES = ("temperature", "pump_offline", "esp_offline")
MODES = {"heat": "Heating", "cool": "Cooling", "other": "Other operation"}
TEMPERATURE_RULES = tuple(f"{mode}_{side}" for mode in MODES for side in ("low", "high"))
INDOOR_NAME = "Heat pump inlet"
DELAY = 60


def validate(body, known_sensors, *, allow_empty=False):
    settings = {key: body.get(key) for key in DEFAULTS}
    for key in SWITCHES:
        if type(settings[key]) is not bool:
            raise ValueError("Choose which alerts to enable.")
    for mode in MODES:
        low, high = (settings[mode + suffix] for suffix in ("_low", "_high"))
        if any(type(value) is not int or not -40 <= value <= 60 for value in (low, high)) or low >= high:
            raise ValueError("Enter whole temperatures from −40 to 60°C with the low limit below the high limit.")
    sensors = settings["sensors"]
    if (not isinstance(sensors, list) or not (0 if allow_empty and not settings["temperature"] else 1) <= len(sensors) <= 8
            or any(type(sensor) is not str or sensor not in known_sensors for sensor in sensors)
            or len(set(sensors)) != len(sensors)):
        raise ValueError("Select one to eight available or previously saved temperature sensors.")
    settings["sensors"] = sorted(sensors)
    return settings


def conditions(settings, telemetry, active, readings):
    """Return alert messages, False for recovered, or None when unknown."""
    esp, pump, state, room = telemetry
    result = {
        "esp_offline": "The relay has stopped receiving ESP32 check-ins."
        if settings["esp_offline"] and esp is False else
        None if settings["esp_offline"] and esp is None else False,
        "pump_offline": ("The ESP32 is connected but has stopped receiving heat pump status."
                         if pump is False else False)
        if settings["pump_offline"] and esp is True else
        None if settings["pump_offline"] else False,
    }
    mode = "other"
    if state is not None and state[0] & 15:
        mode = {4: "heat", 3: "cool"}.get(state[0] >> 4, "other")
    elif state is None and pump is True:
        mode = None  # A command can temporarily suppress status even with the pump online.

    for sensor in settings["sensors"]:
        reading = ({"name": INDOOR_NAME, "temperature_c": room} if sensor == INDOOR_SENSOR
                   else readings.get(sensor, {}))
        value = reading.get("temperature_c")
        for rule in TEMPERATURE_RULES:
            key = rule if sensor == INDOOR_SENSOR else f"{rule}:{sensor}"
            group, side = rule.split("_")
            limit = settings[rule]
            if not settings["temperature"] or (mode is not None and group != mode):
                result[key] = False
            elif mode is None or value is None:
                result[key] = None
            else:
                low = side == "low"
                boundary = limit + (1 if low else -1) if key in active else limit
                outside = value < boundary if low else value > boundary
                direction = "below" if low else "above"
                result[key] = (f"{MODES[mode]} {side} temperature at {reading['name']}: {value:g}°C "
                               f"({direction} {limit}°C)." if outside else False)
    return result
