"""Files of the National Vulnerability Database, JSON 2.0: pure functions, without network access.

A file unpacks to hundreds of megabytes: it is read one CVE at a time. Everything is untrusted.
"""

import gzip
import hashlib
import json
import re
import zlib
from codecs import getincrementaldecoder
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

HOST = "nvd.nist.gov"
MAX_META = 2000
MAX_BYTES = 300_000_000
MAX_UNPACKED = 4_000_000_000
MAX_ENTRY = 30_000_000  # characters; the largest one had a million in 2026
MAX_UNREADABLE = 0.05
MAX_DESCRIPTION = 1000
REJECTED = "Rejected"
CHUNK = 256 * 1024

_CVE = re.compile(r"CVE-(\d{4})-\d{4,12}", re.ASCII)
_LIST = re.compile(r'"vulnerabilities"\s*:\s*\[')
_SPACES = re.compile(r"[\s,]*")


class FeedError(Exception):
    """The file cannot be used. The message can be displayed."""


class Mismatch(FeedError):
    """Damaged, or replaced between the download of its description and its own."""


def path(name, extension):
    return f"/feeds/json/cve/2.0/nvdcve-2.0-{name}.{extension}"


@dataclass(frozen=True)
class Meta:
    """Small file published beside each one.

    Its SHA-256 detects a damaged file. It does not prove where the file comes from: whoever
    controls the site can change both.
    """

    published_at: datetime
    size: int  # unpacked
    sha256: str  # of the unpacked file


def parse_meta(body, now):
    try:
        lines = body.decode("ascii").split()
        values = dict(line.split(":", 1) for line in lines)
        published_at = datetime.fromisoformat(values["lastModifiedDate"])
        meta = Meta(published_at.astimezone(UTC), int(values["size"]), values["sha256"].lower())
    except (ValueError, KeyError, OverflowError):
        raise FeedError("The description of the file does not have the expected format.") from None
    is_hash = re.fullmatch(r"[0-9a-f]{64}", meta.sha256)
    if published_at.tzinfo is None or not is_hash or not 0 < meta.size <= MAX_UNPACKED:
        raise FeedError("The description of the file does not have the expected format.")
    if meta.published_at > now + timedelta(days=1):
        raise FeedError("The publication date is not valid.")
    return meta


def _blocks(file):
    file.seek(0)
    try:
        with gzip.GzipFile(fileobj=file) as unpacked:
            while block := unpacked.read(CHUNK):
                yield block
    except (EOFError, OSError, zlib.error):
        raise Mismatch("The file is damaged.") from None


def check(file, meta):
    """First reading: nothing is decoded before the whole file is known to be intact."""
    digest, size = hashlib.sha256(), 0
    for block in _blocks(file):
        size += len(block)
        if size > meta.size:  # a few bytes can unpack to gigabytes
            break
        digest.update(block)
    if size != meta.size or digest.hexdigest() != meta.sha256:
        raise Mismatch("The file does not match its SHA-256: it is damaged, or was just replaced.")


def _texts(file):
    decoder = getincrementaldecoder("utf-8")()
    try:
        for block in _blocks(file):
            yield decoder.decode(block)
        yield decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        raise FeedError("The file is not valid text.") from None


def read(file):
    """Second reading: yield each CVE as it is written in the file."""
    texts, decoder = _texts(file), json.JSONDecoder()
    buffer = ""
    while not (start := _LIST.search(buffer)):
        block = next(texts, None)
        if block is None or len(buffer) > CHUNK:
            raise FeedError("The file does not have the expected format.")
        buffer += block
    expected = _header(buffer[: start.end()])
    position, count = start.end(), 0
    while True:
        position = _SPACES.match(buffer, position).end()
        if buffer.startswith("]", position):
            break
        try:
            item, position = decoder.raw_decode(buffer, position)
        except RecursionError:
            raise FeedError("The file does not have the expected format.") from None
        except ValueError:
            # Not complete yet. Each time, twice as much: a long entry is not read again too often.
            buffer, position = buffer[position:], 0
            if len(buffer) > MAX_ENTRY:
                raise FeedError("An entry of the file is too large.") from None
            if not (more := _take(texts, len(buffer))):
                raise FeedError("The file is not valid JSON.") from None
            buffer += more
            continue
        count += 1
        if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
            raise FeedError("The file does not have the expected format.")
        yield item["cve"]
    if count != expected:
        raise FeedError("The file does not contain the number of CVEs that it announces.")


def _take(texts, length):
    """At least `length` characters, or what is left."""
    taken, size = [], 0
    for text in texts:
        taken.append(text)
        size += len(text)
        if size and size >= length:
            break
    return "".join(taken)


def _header(text):
    try:
        header = json.loads(text + "]}")
        if (header["format"], header["version"]) == ("NVD_CVE", "2.0"):
            return int(header["totalResults"])
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    raise FeedError("The file does not have the expected format.")


@dataclass(frozen=True)
class Entry:
    cve: str
    status: str
    modified_at: datetime
    published_at: datetime
    # The reason, when the CVE is rejected.
    description: str
    # Products, versions and scores, for the comparison. None when they could not be read.
    content: dict | None
    # Without content, it can still be known to be exploited. False is then "not known".
    is_exploited_apart: bool = False


def parse(cve):
    """A CVE whose content cannot be read is kept: it must not look like one that is harmless."""
    try:
        if not _CVE.fullmatch(cve["id"]):
            raise ValueError
        status = _clean(cve["vulnStatus"])
        if not status or len(status) > 40:
            raise ValueError
        dates = [_date(cve[key]) for key in ("lastModified", "published")]
        texts = [item["value"] for item in cve["descriptions"] if item["lang"] == "en"]
        description = _clean(texts[0] if texts else "")[:MAX_DESCRIPTION]
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        raise FeedError("A CVE of the file does not have the expected format.") from None
    try:
        content = _clean(_content(cve))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        content = None
    is_exploited = content is None and bool(_exploited(cve))
    return Entry(cve["id"], status, *dates, description, content, is_exploited)


def _exploited(cve):
    """Date in the list of the CISA, or an empty text."""
    date = cve.get("cisaExploitAdd")
    return date if isinstance(date, str) else ""


def _date(text):
    moment = datetime.fromisoformat(text)
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def _clean(value):
    """Characters that PostgreSQL refuses are replaced."""
    if isinstance(value, str):
        return value.replace("\0", "\N{REPLACEMENT CHARACTER}").encode("utf-8", "replace").decode()
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    return value


def _pick(item, types):
    """The known fields, each with the right type. Another type makes the content unreadable."""
    if not isinstance(item, dict):
        raise TypeError
    picked = {key: item[key] for key in types if item.get(key) is not None}
    if any(not isinstance(value, types[key]) for key, value in picked.items()):
        raise TypeError
    return picked


_MATCH = {"vulnerable": bool, "criteria": str}
_MATCH |= dict.fromkeys(("versionStartIncluding", "versionStartExcluding"), str)
_MATCH |= dict.fromkeys(("versionEndIncluding", "versionEndExcluding"), str)
_NODE = {"operator": str, "negate": bool}
_AFFECTED = dict.fromkeys(("vendor", "product", "defaultStatus", "packageName"), str)
_AFFECTED |= {"collectionURL": str, "platforms": list, "cpes": list, "versions": list}
_VERSION = dict.fromkeys(("version", "status", "versionType", "lessThan", "lessThanOrEqual"), str)
_VERSION |= {"changes": list}


# Increase it when `_content` keeps more: the files are then read again.
CONTENT = 2


def _content(cve):
    configurations = [
        _pick(configuration, _NODE)
        | {
            "nodes": [
                _pick(node, _NODE)
                | {"matches": [_required(_pick(match, _MATCH)) for match in node["cpeMatch"]]}
                for node in configuration["nodes"]
            ]
        }
        for configuration in cve.get("configurations", [])
    ]
    affected = []
    for group in cve.get("affected", []):
        for item in group["affectedData"]:
            product = _pick(item, _AFFECTED)
            # Other organizations add their own tables.
            source, author = group.get("source"), cve.get("sourceIdentifier")
            if source and author:
                product["is_author"] = source == author
            if "versions" in product:
                product["versions"] = [_pick(row, _VERSION) for row in product["versions"]]
            affected.append(product)
    scores = [
        {
            "source": str(metric["source"]),
            "type": str(metric["type"]),
            "version": str(metric["cvssData"]["version"]),
            "score": _score(metric["cvssData"]["baseScore"]),
            "vector": str(metric["cvssData"]["vectorString"]),
        }
        for key, metrics in cve.get("metrics", {}).items()
        if key.startswith("cvssMetric")
        for metric in metrics
    ]
    exploited = _pick(cve, {"cisaExploitAdd": str}).get("cisaExploitAdd", "")
    return {
        "configurations": configurations,
        "affected": affected,
        "scores": scores,
        "exploited": exploited,
    }


def _required(match):
    if not {"vulnerable", "criteria"} <= match.keys():
        raise ValueError
    return match


def _score(value):
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 10:
        raise ValueError
    return value
