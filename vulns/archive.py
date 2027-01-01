"""Read a ZIP archive in memory, without trusting it.

Nothing is written on the disk, and the names of the entries are never used.
"""

import io
import struct
import zipfile
import zlib
from dataclasses import dataclass

_END = b"PK\x05\x06"
_LOCATOR_64 = b"PK\x06\x07"
_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
_BYTES_PER_ENTRY = 300  # in the directory: far more than the entries of these archives need


class ArchiveError(ValueError):
    """The message can be displayed."""


@dataclass(frozen=True)
class Limits:
    entries: int
    entry_bytes: int
    total_bytes: int


def read_entries(body, limits):
    """Yield the content of each entry. The sizes are those really read, not those announced."""
    _check_directory(body, limits)
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            entries = archive.infolist()
            if len(entries) > limits.entries:
                raise ArchiveError("The archive has too many entries.")
            for entry in entries:
                if entry.flag_bits & 1 or entry.compress_type not in _METHODS:
                    raise ArchiveError("The archive uses a format that is not accepted.")
                with archive.open(entry) as file:
                    content = file.read(limits.entry_bytes + 1)
                if len(content) > limits.entry_bytes:
                    raise ArchiveError("An entry of the archive is too large.")
                total += len(content)
                if total > limits.total_bytes:
                    raise ArchiveError("The content of the archive is too large.")
                yield content
    except ArchiveError:
        raise
    # What zipfile raises on a damaged archive is not documented.
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, ValueError):
        raise ArchiveError("The archive is damaged.") from None


def _check_directory(body, limits):
    """Before zipfile, which loads the whole directory, whatever its size."""
    end = body[-22:]
    if len(end) < 22 or end[:4] != _END or body[-42:-38] == _LOCATOR_64:
        raise ArchiveError("This is not an archive of the expected format.")
    if struct.unpack("<L", end[12:16])[0] > limits.entries * _BYTES_PER_ENTRY:
        raise ArchiveError("The archive has too many entries.")
