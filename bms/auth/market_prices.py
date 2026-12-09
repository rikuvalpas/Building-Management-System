"""Day-ahead market data for the user portal."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, time as midnight, timedelta
import json
import math
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo


# Energy-Charts zones with an explicitly open license for current prices.
MARKETS = {
    "FI": ("Finland", "Helsinki"),
    "AT": ("Austria", "Vienna"),
    "BE": ("Belgium", "Brussels"),
    "CZ": ("Czechia", "Prague"),
    "DK1": ("Denmark West", "Copenhagen"),
    "DK2": ("Denmark East", "Copenhagen"),
    "FR": ("France", "Paris"),
    "DE-LU": ("Germany–Luxembourg", "Berlin"),
    "HU": ("Hungary", "Budapest"),
    "IT-North": ("Italy North", "Rome"),
    "NL": ("Netherlands", "Amsterdam"),
    "NO2": ("Norway South", "Oslo"),
    "PL": ("Poland", "Warsaw"),
    "SI": ("Slovenia", "Ljubljana"),
    "SE4": ("Sweden South", "Stockholm"),
    "CH": ("Switzerland", "Zurich"),
    "none": ("None", None),
}


def market_zone(market):
    return ZoneInfo("UTC" if market == "none" else "Europe/" + MARKETS[market][1])


def bounds(day, zone):
    return [int(datetime.combine(day + timedelta(days=offset), midnight(), zone).timestamp())
            for offset in range(3)]


def download(url):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "CZ25-Relay/1.5.5"})
    with urlopen(request, timeout=8) as response:
        raw = response.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError("Price response is too large")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Invalid price response")
    return data


def collect(market, day):
    first, _, end = bounds(day, market_zone(market))
    if market == "FI":
        data = download("https://api.porssisahko.net/v2/latest-prices.json")
        resolution = 15
        factor = 1
        source = ((row["startDate"], row["price"]) for row in data["prices"])
    else:
        query = urlencode({"bzn": market, "start": first, "end": end - 1})
        data = download("https://api.energy-charts.info/v2/price?" + query)
        resolution = data["interval_minutes"]
        if (resolution not in (15, 60) or data["bidding_zone"] != market
                or data["unit"].replace(" ", "") != "EUR/MWh"):
            raise ValueError("Unexpected market price format")
        factor = 0.1  # EUR/MWh to euro cents/kWh.
        source = ((row["timestamp"], row["values"]["day_ahead_price"]) for row in data["data"])
    prices = {}
    for stamp, price in source:
        instant = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if instant.tzinfo is None:
            raise ValueError("Missing price timestamp offset")
        start = int(instant.timestamp())
        if (first <= start < end and start % (resolution * 60) == 0
                and type(price) in (int, float) and math.isfinite(price)):
            prices[start] = round(price * factor, 4)
    return resolution, prices


def intervals(first, end, resolution, prices, minutes):
    for start in range(first, end, minutes * 60):
        if resolution > minutes:
            yield start, None
            continue
        samples = [prices.get(stamp) for stamp in range(start, start + minutes * 60, resolution * 60)]
        yield start, round(sum(samples) / len(samples), 4) if None not in samples else None


PRICE_REFRESH_SECONDS = 30 * 60


class MarketPrices:
    def __init__(self, executor=None):
        self.executor = executor if executor is not None else ThreadPoolExecutor(max_workers=1)
        self.job = None
        self.key = None
        self.refresh_at = 0
        self.result = None
        self.error = False

    def tick(self, market, now):
        day = datetime.now(market_zone(market)).date()
        key = (market, day)
        if key != self.key:
            self.key = key
            self.result = None
            self.error = False
            self.refresh_at = 0
        if self.job:
            requested, job = self.job
            if not job.done():
                return
            self.job = None
            if requested == key:
                try:
                    self.result = job.result()
                    self.error = False
                except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    self.error = True
        if market != "none" and now >= self.refresh_at:
            self.refresh_at = now + PRICE_REFRESH_SECONDS
            self.job = key, self.executor.submit(collect, *key)

    def current(self, market, timestamp):
        zone = market_zone(market)
        day = datetime.fromtimestamp(timestamp, zone).date()
        current = self.key == (market, day)
        result = self.result if current else None
        amount = None
        if result:
            resolution, prices = result
            seconds = resolution * 60
            amount = prices.get(int(timestamp) // seconds * seconds)
        if amount is not None:
            status = "stale" if self.error else "ready"
        else:
            status = "unavailable" if result or (current and self.error) else "loading"
        return {"amount": amount, "status": status, "includes_vat": market == "FI",
                "source": "Pörssisähkö.net" if market == "FI" else "Energy-Charts"}

    def view(self, market, *, native_only=False):
        if market == "none":
            return {"market": market, "name": MARKETS[market][0], "status": "disabled", "days": []}
        zone = market_zone(market)
        day = datetime.now(zone).date()
        first, next_day, end = bounds(day, zone)
        current = self.key == (market, day)
        result = self.result if current else None
        resolution, prices = result or (15, {})
        display_intervals = (resolution,) if native_only else (15, 60)
        return {
            "market": market, "name": MARKETS[market][0], "timezone": zone.key,
            "source": "Pörssisähkö.net" if market == "FI" else "SMARD.de via Fraunhofer Energy-Charts",
            "source_url": "https://porssisahko.net/api" if market == "FI" else "https://api.energy-charts.info/",
            "includes_vat": market == "FI", "resolution": resolution,
            "status": ("stale" if result else "error") if current and self.error else "ready" if result else "loading",
            "days": [
                {"date": str(day + timedelta(days=index)),
                 "intervals": {str(minutes): list(intervals(start, stop, resolution, prices, minutes))
                               for minutes in display_intervals}}
                for index, (start, stop) in enumerate(((first, next_day), (next_day, end)))
            ],
        }
