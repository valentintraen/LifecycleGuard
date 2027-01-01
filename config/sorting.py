"""Sort a table by a column (DSH-18): on the server, on the whole list, for the page and its file.

What is not known always comes first, in both directions. Among the others, it would be read as
zero or as "without risk", and at the end nobody would see it.
"""

from collections.abc import Callable
from dataclasses import dataclass

from django import template
from django.utils.html import format_html

from .language import tr

register = template.Library()


@dataclass(frozen=True)
class Column:
    label: str
    # Of a row: something that can be compared, or None when it is not known. Without a key, this
    # list cannot be sorted by this column.
    key: Callable | None
    unknown: str = ""  # why it can be not known, for a person
    note: str = ""  # what the order means, when the name of the column does not say it
    is_descending: bool = False  # the direction of the first click
    group: Callable | None = None  # these rows stay together, in the same order both ways


class Sorting:
    """What the address asks for: `?sort=name`, or `?sort=-name` for the other direction."""

    def __init__(self, columns, text=""):
        text = text or ""
        self.columns = columns
        self.name = text.removeprefix("-")
        column = columns.get(self.name)
        self.column = column if column and column.key else None
        self.is_wrong = bool(text) and self.column is None
        self.is_descending = text.startswith("-")
        self.text = text if self.column else ""
        self.unknown = 0  # number of rows, at the top, whose value is not known

    def apply(self, rows, line=lambda row: row):
        """`line`: what the keys read of a row. Two rows with the same value keep their order."""
        if not self.column:
            return rows
        first, others = [], []
        for row in rows:
            read = line(row)
            key = self.column.key(read)
            if key is None:
                first.append(row)
            else:
                others.append((key, self.column.group and self.column.group(read), row))
        others.sort(key=lambda item: item[0], reverse=self.is_descending)
        if self.column.group:
            others.sort(key=lambda item: item[1])
        self.unknown = len(first)
        return [*first, *(row for _, _, row in others)]

    @property
    def direction(self):
        return "descending" if self.is_descending else "ascending"

    def next(self, name):
        """The value of `sort` in the link of this column."""
        if name == self.name and self.column:
            return name if self.is_descending else f"-{name}"
        return f"-{name}" if self.columns[name].is_descending else name


class Ordered:
    """A query in the order of these keys. Only the rows of a page are read."""

    def __init__(self, query, keys):
        self.query, self.keys = query.order_by(), keys

    def __len__(self):
        return len(self.keys)

    def __getitem__(self, wanted):
        if not isinstance(wanted, slice):
            return self[wanted : wanted + 1 or None][0]
        keys = self.keys[wanted]
        found = self.query.in_bulk(keys)
        return [found[key] for key in keys if key in found]  # deleted meanwhile

    def iterator(self, chunk_size):
        for start in range(0, len(self.keys), chunk_size):
            yield from self[start : start + chunk_size]


ARROWS = {"ascending": "▲", "descending": "▼", "none": "↕"}


@register.simple_tag(takes_context=True)
def sort_header(context, name):
    """The title of a column, with its link. Only its name when this list cannot be sorted by it."""
    sorting = context["sorting"]
    column = sorting.columns[name]
    if column.key is None:
        return format_html('<th role="columnheader" scope="col">{}</th>', tr(column.label))
    query = context["request"].GET.copy()
    for other in ("page", "select"):
        query.pop(other, None)
    query["sort"] = sorting.next(name)
    is_used = sorting.column is column
    order = sorting.direction if is_used else "none"
    return format_html(
        '<th role="columnheader" scope="col" class="sort" aria-sort="{}">'
        '<a href="?{}">{} <span aria-hidden="true">{}</span></a></th>',
        order,
        query.urlencode(),
        tr(column.label),
        ARROWS[order],
    )
