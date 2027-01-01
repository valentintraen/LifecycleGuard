"""Daily file of EPSS: pure functions. The text is untrusted: an error never repeats it."""

import csv
import io
import re
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

HOST = "epss.empiricalsecurity.com"
MAX_BYTES = 20_000_000
MAX_UNPACKED = 100_000_000
# Every published CVE has a score: a shorter file is not complete.
MIN_ENTRIES = 100_000

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
_COMMENT = re.compile(r"#model_version:([\w.+-]{1,40}),score_date:([0-9T:.+Z-]{10,35})", re.ASCII)
_NUMBER = re.compile(r"[0-9](\.[0-9]{1,20})?(e-[0-9]{1,2})?", re.ASCII | re.IGNORECASE)


class FeedError(Exception):
    """The message can be displayed."""


@dataclass(frozen=True)
class Feed:
    model: str
    published_at: datetime
    scores: dict  # {CVE: (score, percentile)}


def path(day):
    """The address without a date answers with a redirect, which is never followed."""
    return f"/epss_scores-{day:%Y-%m-%d}.csv.gz"


def why_not_used(day, status, reason):
    """Why the file of a recent day was skipped for a former one. The site answers 403 or 404 for a
    file that it has not published yet."""
    if status in (403, 404):
        return f"The file of {day} is not available yet (status {status})."
    return f"{day}: {reason}"


def days(now):
    """The file of the day is not published yet in the first hours."""
    return [(now - timedelta(days=age)).date() for age in range(3)]


def unpacked(body):
    """The site can announce the compression, which is then removed by the client, or not."""
    if not body.startswith(b"\x1f\x8b"):
        return body
    unpacker = zlib.decompressobj(zlib.MAX_WBITS | 16)
    try:
        text = unpacker.decompress(body, MAX_UNPACKED + 1)
    except zlib.error:
        raise FeedError("The file is damaged.") from None
    if len(text) > MAX_UNPACKED:  # a few bytes can unpack to gigabytes
        raise FeedError("The file is too large.")
    if not unpacker.eof or unpacker.unused_data:
        raise FeedError("The file is damaged.")
    return text


def _number(text):
    if not _NUMBER.fullmatch(text) or not 0 <= (value := float(text)) <= 1:
        raise ValueError
    return value


def parse(body, now):
    """Everything or nothing: a file that is not understood changes no priority."""
    try:
        comment, _, table = body.decode("ascii").partition("\n")
        model, date = _COMMENT.fullmatch(comment.strip()).groups()
        published_at = datetime.fromisoformat(date)
        published_at = published_at.replace(tzinfo=published_at.tzinfo or UTC).astimezone(UTC)
        rows = csv.reader(io.StringIO(table), strict=True)
        if next(rows) != ["cve", "epss", "percentile"]:
            raise ValueError
        scores = {}
        for cve, score, percentile in rows:
            if not _CVE.fullmatch(cve) or cve in scores:
                raise ValueError
            scores[cve] = _number(score), _number(percentile)
    except (ValueError, AttributeError, StopIteration, OverflowError, csv.Error):
        raise FeedError("The file does not have the expected format.") from None
    if published_at > now + timedelta(days=1):
        raise FeedError("The publication date is not valid.")
    return Feed(model, published_at, scores)


def refusal(former, size):
    """Why a file cannot replace the former one, or ""."""
    if size < MIN_ENTRIES or size < former * 0.9:
        return f"The file only has {size} scores: it is not complete."
    return ""
