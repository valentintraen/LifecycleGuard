"""What a site accepts, and how a message is written: pure functions."""

import json
import re
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from jobs.times import at_time

MAX_URL = 2000
MAX_HEADERS = 20
MAX_MESSAGE = 100_000
# After a try, when it is certain that the message was not taken.
DELAYS = [timedelta(minutes=minutes) for minutes in (1, 5, 30, 120, 360)]
# A message that waited longer, for a worker or a contact point that was stopped, is no longer news.
MAX_AGE = timedelta(days=1)

JSON, TEXT = "json", "text"
CONTENT_TYPES = {JSON: "application/json", TEXT: "text/plain; charset=utf-8"}
VARIABLES = ["title", "text", "event", "count", "url", "secret"]
_VARIABLE = re.compile(r"\{\{([^{}]{0,50})\}\}")

_NEUTRAL = str.maketrans("<>@[]", "‹›＠［］")
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?")
_HEADER = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
# Written by the application, or able to change where the request ends.
_FORBIDDEN = {"host", "content-length", "content-type", "transfer-encoding", "connection"}
_FORBIDDEN |= {"te", "trailer", "upgrade", "expect", "proxy-authorization", "proxy-connection"}


@dataclass(frozen=True)
class Address:
    host: str
    port: int
    path: str

    @property
    def place(self):
        """Without the path, which often contains a token."""
        return self.host if self.port == 443 else f"{self.host}:{self.port}"


def parse_url(text):
    """Return an Address, or raise ValueError."""
    text = text.strip()
    if len(text) > MAX_URL or not text.isascii() or not text.isprintable() or " " in text:
        raise ValueError("unexpected character, or too long")
    parts = urlsplit(text)
    host, port = parts.hostname or "", parts.port  # `port` raises ValueError too
    if parts.scheme != "https" or "@" in parts.netloc or parts.fragment or port == 0:
        raise ValueError("not an address such as https://chat.example.com/hook")
    if not _HOST.fullmatch(host):
        raise ValueError("not a host name")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return Address(host, port or 443, path)


def parse_headers(text):
    """{name: value} from one header per line. The messages of ValueError never show a value."""
    headers = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        name, colon, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not colon or not _HEADER.fullmatch(name) or not value:
            raise ValueError(f"Line {number}: write it as Name: value.")
        if not value.isascii() or not value.isprintable():
            raise ValueError(f"Line {number}: the value has a character that is not accepted.")
        if name.lower() in _FORBIDDEN:
            raise ValueError(f"Line {number}: this header is written by the application.")
        if name.lower() in map(str.lower, headers):
            raise ValueError(f"Line {number}: this header is already in the list.")
        headers[name] = value
    if len(headers) > MAX_HEADERS:
        raise ValueError(f"No more than {MAX_HEADERS} headers.")
    return headers


# Message


def plain(text):
    """A value that comes from elsewhere, without what a chat reads as a mention or a link."""
    text = "".join(char if char.isprintable() else " " for char in str(text))
    return text.replace("://", ": //").translate(_NEUTRAL)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _read(template, content_type):
    """The template as it is filled: a JSON document, or a text."""
    if content_type != JSON:
        return template
    try:
        return json.loads(template, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise ValueError("This is not valid JSON.") from None


def _texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, dict)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _texts(item)


def variables_of(template, content_type):
    """Read after JSON, where a brace can be written as an escape. Raise ValueError."""
    try:
        texts = list(_texts(_read(template, content_type)))
    except RecursionError:
        raise ValueError("This is not valid JSON.") from None
    return [name.strip() for text in texts for name in _VARIABLE.findall(text)]


def fill(text, values):
    return _VARIABLE.sub(lambda match: str(values[match[1].strip()]), text)


def _fill_json(value, values):
    if isinstance(value, str):
        return fill(value, values)
    if isinstance(value, list):
        return [_fill_json(item, values) for item in value]
    if isinstance(value, dict):
        return {key: _fill_json(item, values) for key, item in value.items()}
    return value


def _keys(value):
    if isinstance(value, dict):
        yield from value
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from _keys(item)


def check_template(template, content_type):
    """Raise ValueError when no message could be written with it."""
    if unknown := [name for name in variables_of(template, content_type) if name not in VARIABLES]:
        raise ValueError(f"This variable does not exist: {unknown[0]}.")
    body = render(template, content_type, dict.fromkeys(VARIABLES, "x")).decode()
    if content_type == JSON and any("{{" in key for key in _keys(json.loads(body))):
        raise ValueError("A variable cannot be the name of a field: only a text is replaced.")
    if "{{" in body:
        raise ValueError("A variable is not complete: write it as {{ title }}.")


def check_text(text, variables):
    """The title or the text of a notification. Raise ValueError as check_template."""
    names = variables_of(text, TEXT)
    if unknown := [name for name in names if name not in variables]:
        raise ValueError(f"This variable does not exist: {unknown[0]}.")
    if names.count("list") > 1:  # the message would be too long to be sent
        raise ValueError("Write {{ list }} only once.")
    if "{{" in fill(text, dict.fromkeys(variables, "x")):
        raise ValueError("A variable is not complete: write it as {{ title }}.")


def render(template, content_type, values):
    """The body of the request. In JSON, a value can only fill a text: it never adds a field."""
    content = _read(template, content_type)
    if content_type == JSON:
        try:
            body = json.dumps(_fill_json(content, values), ensure_ascii=False, allow_nan=False)
        except (ValueError, RecursionError):
            raise ValueError("This is not valid JSON.") from None
    else:
        body = fill(content, values)
    body = body.encode()
    if not body.strip():
        raise ValueError("The message is empty.")
    if len(body) > MAX_MESSAGE:
        raise ValueError("The message is too long.")
    return body


# Frequency

NOW, HOUR, DAY, WEEK = "now", "hour", "day", "week"
FREQUENCIES = {
    NOW: "A few minutes after a collection or an import",
    HOUR: "Every hour",
    DAY: "Every day",
    WEEK: "Every week",
}
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def next_time(now, frequency, at, weekday, zone):
    """The next time of a notification, None when it waits for no time."""
    if frequency == NOW:
        return None
    if frequency == HOUR:
        return now + timedelta(hours=1)
    today = now.astimezone(ZoneInfo(zone)).date()
    days = (today + timedelta(days=number) for number in range(9))
    times = (at_time(day, at, zone) for day in days if frequency == DAY or day.weekday() == weekday)
    return next(found for found in times if found > now)


def parse_site(text):
    """`https://name` or `https://name:port`, for the links of the messages. Raise ValueError."""
    address = parse_url(text)
    if address.path != "/":
        raise ValueError("not a host name")
    return f"https://{address.place}"


def next_delay(tries):
    """None when it was tried enough."""
    return DELAYS[tries - 1] if tries <= len(DELAYS) else None
