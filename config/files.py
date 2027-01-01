"""Files that a person downloads."""

import csv
import re

import xlsxwriter
from django.http import StreamingHttpResponse

from .language import tr

# With a wide form of the same characters, that some spreadsheets read as the others.
SIGNS = "=+@\uff1d\uff0b\uff20\\-\uff0d"
# With the spaces and the quotes that a reader can drop.
FORMULA = re.compile(rf"(^|[;\t\r\n])([\s\"']*)([{SIGNS}])")


def without_formula(text):
    """A spreadsheet never calculates it: an apostrophe precedes what could start a formula.

    Also after a separator: a spreadsheet that expects semicolons cuts there, even between quotes.
    """
    text = FORMULA.sub(r"\1\2'\3", str(text))
    return f"'{text}" if text[:1] in ("\t", "\r", "\n") else text


class _Echo:
    def write(self, text):
        return text


def csv_lines(rows):
    """The mark at the start tells the spreadsheets that the accents are in UTF-8."""
    writer = csv.writer(_Echo())
    yield "\ufeff"
    for row in rows:
        yield writer.writerow(
            # A number is not a text that somebody wrote: -1 stays a number.
            [value if type(value) in (int, float) else without_formula(value) for value in row]
        )


def _groups(lines, size=500):
    """One line at a time would be slow to send."""
    group = []
    for line in lines:
        group.append(line)
        if len(group) == size:
            yield "".join(group)
            group = []
    yield "".join(group)


def download(lines, name, content_type):
    """The file is sent while it is written: it never fills the memory."""
    response = StreamingHttpResponse(_groups(lines), content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{name}"'
    response["Cache-Control"] = "no-store"
    return response


CELL = 32767  # characters: what a cell of a spreadsheet can hold
ROWS = 1_048_576


class TooManyRows(Exception):
    """A spreadsheet cannot hold them: nothing is cut in silence."""


def _cell(text):
    """The end of a longer text would be lost without a word."""
    if len(text) <= CELL:
        return text
    return tr(f"Too long for a cell: {len(text)} characters. The CSV file has it.")


def workbook(file, title, columns, rows, about_title, about):
    """Write a spreadsheet, and return its number of rows. Only numbers are not texts.

    A text is never read as a formula, a link or a number: its type is written with it.
    """
    with xlsxwriter.Workbook(file, {"constant_memory": True}) as book:
        head = book.add_format({"bold": True, "text_wrap": True, "valign": "top"})
        sheet = book.add_worksheet(_sheet_name(title))
        sheet.freeze_panes(1, 0)
        sheet.set_column(0, len(columns) - 1, 24)
        for column, name in enumerate(columns):
            sheet.write_string(0, column, name, head)
        number = 0
        for number, row in enumerate(rows, start=1):
            if number >= ROWS:
                raise TooManyRows
            for column, value in enumerate(row):
                if isinstance(value, str):
                    sheet.write_string(number, column, _cell(value))
                else:
                    sheet.write_number(number, column, value)
        sheet.autofilter(0, 0, number, len(columns) - 1)
        other = book.add_worksheet(_sheet_name(about_title))
        other.set_column(0, 3, 32)
        for number_about, row in enumerate(about):
            for column, text in enumerate(row):
                other.write_string(number_about, column, _cell(text), head if not column else None)
    return number


def _sheet_name(title):
    """31 characters at most, without those that a spreadsheet refuses."""
    return re.sub(r"[\[\]:*?/\\']", " ", title)[:31].strip()
