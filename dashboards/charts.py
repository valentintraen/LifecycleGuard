"""Geometry of the charts: pure functions. The templates draw them in SVG, without any script.

Positions are texts in percent, so a chart follows the width of its panel. `tone` is a class of
style.css: the color of a thing is the same everywhere, and its name is always written beside it.
"""

import datetime as dt
from dataclasses import dataclass, field

from lifecycle.state import add_months

SMALLEST = 1.0  # percent: a part that exists is always visible
HEIGHT = 120


def percent(value):
    return f"{value:.3f}%"


@dataclass(frozen=True)
class Part:
    label: str
    value: int
    tone: str
    url: str = ""
    x: str = ""
    width: str = ""
    share: str = ""


def _widths(values, scale=100):
    """Widths that fill `scale`. A small part takes a little from the other ones."""
    total = sum(values)
    raw = [max(SMALLEST, 100 * value / total) if value else 0 for value in values]
    return [scale * width / sum(raw) for width in raw]


def share(parts):
    """One whole split into [Part]. Those at zero stay in the legend. None without anything."""
    total = sum(part.value for part in parts)
    if not total:
        return None
    x, found = 0, []
    for part, width in zip(parts, _widths([part.value for part in parts]), strict=True):
        found.append(
            Part(
                part.label,
                part.value,
                part.tone,
                part.url,
                percent(x),
                percent(width),
                share_text(part.value, total),
            )
        )
        x += width
    return {"total": total, "parts": found}


def share_text(value, total):
    """Never 0% or 100% for what is only close to it."""
    if not total:
        return "0%"
    rounded = round(100 * value / total)
    if value and not rounded:
        return "<1%"
    return ">99%" if rounded == 100 and value != total else f"{rounded}%"


def ranking(rows):
    """[(label, url, [Part], number counted apart)] with the same scale.

    The longest one fills the width. A total of 0 is only displayed beside a number counted apart.
    """
    largest = max((sum(part.value for part in parts) for _, _, parts, _ in rows), default=0)
    found = []
    for label, url, parts, apart in rows:
        total = sum(part.value for part in parts)
        if total or apart:
            x, own = 0, []
            values = [part.value for part in parts]
            widths = _widths(values, 100 * total / largest) if total else []
            for part, width in zip(parts, widths, strict=bool(total)):
                if part.value:
                    own.append(
                        Part(part.label, part.value, part.tone, "", percent(x), percent(width))
                    )
                x += width
            row = {"label": label, "url": url, "total": total, "parts": own, "apart": apart}
            found.append(row)
    return found


def scale_of(largest):
    """A round number at the top of the axis: 1, 2, 4, 10, 20, 40, 100…"""
    top, step = 1, 0
    while top < largest:
        top = (1, 2, 4)[step % 3] * 10 ** (step // 3)
        step += 1
    return top


def columns(points, tone):
    """[(label under the axis or "", complete label, number, url)] at regular intervals."""
    top = scale_of(max((number for _, _, number, _ in points), default=0))
    band, found = 100 / max(len(points), 1), []
    for position, (label, title, number, url) in enumerate(points):
        height = max(2, round(HEIGHT * number / top)) if number else 0
        found.append(
            {
                "label": label,
                "title": title,
                "number": number,
                "url": url,
                "x": percent(position * band + band * 0.2),
                "width": percent(band * 0.6),
                "middle": percent(position * band + band / 2),
                "hit": percent(position * band),
                "band": percent(band),
                "y": HEIGHT - height,
                "height": height,
            }
        )
    ticks = sorted({0, top // 2 if top % 2 == 0 else 0, top})
    return {
        "columns": found,
        "tone": tone,
        "is_dense": sum(bool(label) for label, *_ in points) > 6,
        "total": sum(number for _, _, number, _ in points),
        "ticks": [{"value": tick, "y": HEIGHT - round(HEIGHT * tick / top)} for tick in ticks],
        "height": HEIGHT,
    }


# Time


@dataclass(frozen=True)
class Period:
    start: dt.date
    end: dt.date

    def position(self, day):
        """From 0 to 100."""
        days = (min(max(day, self.start), self.end) - self.start).days
        return 100 * days / max((self.end - self.start).days, 1)

    def months(self, limit=12):
        """[(position, name)] of the first days of the months: at most `limit`."""
        day = self.start.replace(day=1)
        found = []
        while (day := add_months(day, 1)) < self.end:
            found.append(day)
        if len(found) > 24:  # several years: each name has its year
            limit //= 2
        shown = found[:: -(-len(found) // limit) or 1]
        # The first one of each year has it: January is not always among those displayed.
        first = {day.year: day for day in reversed(shown)}.values()
        return [
            {
                "x": percent(self.position(day)),
                "label": f"{day:%b %Y}",
                "month": f"{day:%b}",
                "year": str(day.year) if day in first or len(found) > 24 else "",  # under it
                # On a small screen, one month in two is hidden: a year written once stays.
                "has_others": len(found) > 24,
            }
            for day in shown
        ]


@dataclass(frozen=True)
class Span:
    start: dt.date
    end: dt.date
    tone: str
    title: str
    text: str = ""
    x: str = field(default="")
    width: str = field(default="")


def spans(period, items):
    """The [Span] seen during the period, with their positions."""
    found = []
    for item in items:
        if item.end < period.start or item.start > period.end:
            continue
        x, end = period.position(item.start), period.position(item.end)
        x = min(x, 100 - SMALLEST)
        width = max(end - x, SMALLEST)
        text = item.text if width >= 12 else ""  # where it certainly fits
        found.append(
            Span(item.start, item.end, item.tone, item.title, text, percent(x), percent(width))
        )
    return found


def support(period, ends_on, name, tone="supported", since=None):
    """Before and after the end of the support. `tone`: before it, `since` its release."""
    start = min(max(period.start, since or period.start), ends_on)
    before = Span(start, ends_on, tone, f"{name}: supported until {ends_on}")
    after = Span(ends_on, period.end, "ended", f"{name}: end of life since {ends_on}")
    if ends_on <= period.start:
        return spans(period, [after])
    return spans(period, [before] if ends_on >= period.end else [before, after])
