"""Read the data of endoflife.date: pure functions.

The text is untrusted. A wrong envelope refuses everything; a wrong product is reported alone, so
that its former dates are kept. Links, commands and free texts are ignored.
"""

import json
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta

HOST = "endoflife.date"
# Every product at once: asking for one of them would tell which software is used here.
PATH = "/api/v1/products/full"

MAX_PRODUCTS = 5000
MAX_CYCLES = 1000
MAX_NAMES = 1000
PHASES = ("eoas", "eol", "eoes")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,99}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class FeedError(ValueError):
    """Nothing can be used. The message can be displayed."""


@dataclass(frozen=True)
class CycleData:
    name: str
    release_date: date | None
    is_eol: bool  # when the data was published, not today
    eol_date: date | None
    # Standard (or active) support, and extended support. None: not published.
    is_eoas: bool | None
    eoas_date: date | None
    is_eoes: bool | None
    eoes_date: date | None
    # Last version published in the cycle. Empty: not published, or not readable.
    latest: str = ""
    latest_date: date | None = None


@dataclass(frozen=True)
class ProductData:
    name: str
    label: str
    aliases: list
    identifiers: list
    cycles: list
    labels: dict  # names of the supports: {"eoas": "Debian Security Support"}


@dataclass(frozen=True)
class Feed:
    generated_at: datetime
    products: list
    invalid: dict  # {product name: reason}


def parse(body, now):
    try:
        data = json.loads(body, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        raise FeedError("The answer is not valid JSON.") from None
    if not isinstance(data, dict):
        raise FeedError("The answer does not have the expected format.")
    if not str(data.get("schema_version")).startswith("1."):
        raise FeedError("The version of the format is not supported.")
    generated_at = _moment(data.get("generated_at"))
    if generated_at is None or generated_at > now + timedelta(days=1):
        raise FeedError("The publication date is not valid.")
    rows, total = data.get("result"), data.get("total")
    if not isinstance(rows, list) or not 0 < len(rows) <= MAX_PRODUCTS:
        raise FeedError("The list of products is not valid.")
    if type(total) is not int or total != len(rows):
        raise FeedError("The list of products is incomplete.")
    names = [row.get("name") if isinstance(row, dict) else None for row in rows]
    if not all(isinstance(name, str) and _NAME.fullmatch(name) for name in names):
        raise FeedError("A product has no valid name.")
    if len(set(names)) != len(names):
        raise FeedError("A product is present twice.")
    products, invalid = [], {}
    for name, row in zip(names, rows, strict=True):
        try:
            products.append(_product(name, row))
        except ValueError as error:
            invalid[name] = str(error)
    return Feed(generated_at, products, invalid)


def _refuse_constant(name):
    raise ValueError(name)


def _moment(value):
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else None


def _product(name, row):
    aliases = _list(row.get("aliases"), "aliases", MAX_NAMES)
    if not all(isinstance(alias, str) and _NAME.fullmatch(alias) for alias in aliases):
        raise ValueError("unexpected aliases")
    identifiers = []
    for item in _list(row.get("identifiers"), "identifiers", MAX_NAMES):
        if not isinstance(item, dict):
            raise ValueError("unexpected identifiers")
        identifiers.append(_text(item.get("id"), "identifiers", 300))
    cycles = [_cycle(item) for item in _list(row.get("releases"), "cycles", MAX_CYCLES)]
    if len({cycle.name for cycle in cycles}) != len(cycles):
        raise ValueError("a cycle is present twice")
    label = _text(row.get("label"), "label", 200)
    return ProductData(name, label, aliases, identifiers, cycles, _labels(row.get("labels")))


def _labels(value):
    if not isinstance(value, dict):
        raise ValueError("unexpected names of the supports")
    names = {phase: value.get(phase) for phase in PHASES}
    return {
        phase: _text(name, "names of the supports", 100)
        for phase, name in names.items()
        if name is not None
    }


def _cycle(row):
    if not isinstance(row, dict):
        raise ValueError("unexpected cycles")
    name = _text(row.get("name"), "name of a cycle", 100)
    if type(row.get("isEol")) is not bool:
        raise ValueError("unexpected end-of-life status")
    # A missing field is a change of format. A null date is a date that is not published.
    if "eolFrom" not in row:
        raise ValueError("no end-of-life date")
    return CycleData(
        name,
        _date(row.get("releaseDate")),
        row["isEol"],
        _date(row["eolFrom"]),
        _optional_flag(row.get("isEoas")),
        _date(row.get("eoasFrom")),
        _optional_flag(row.get("isEoes")),
        _date(row.get("eoesFrom")),
        *_latest(row.get("latest")),
    )


def _latest(value):
    """Only displayed: a wrong value is not known, and never refuses the dates of the product."""
    try:
        name = _text(value["name"], "last version", 100)
    except (ValueError, KeyError, TypeError):
        return "", None
    try:
        return name, _date(value.get("date"))
    except (ValueError, TypeError):
        return name, None


def _optional_flag(value):
    if value is not None and type(value) is not bool:
        raise ValueError("unexpected end of support")
    return value


def _list(value, name, limit):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"unexpected {name}")
    return value


def _text(value, name, limit):
    if not isinstance(value, str) or not value.isprintable() or not 0 < len(value) <= limit:
        raise ValueError(f"unexpected {name}")
    return value


def _date(value):
    if value is None:
        return None
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise ValueError("unexpected date")
    return date.fromisoformat(value)
