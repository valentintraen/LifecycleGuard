"""APT pins: pure functions. What the files contain is untrusted text, and never goes to a shell."""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

DIRECTORY = "/etc/apt/preferences.d"
# Any file that cannot be read stops the command: a missing pin must not look like no pin.
COMMAND = (
    "[ ! -e /etc/apt ] || [ -x /etc/apt ] || exit 1; "
    f"if [ -d {DIRECTORY} ]; then ls {DIRECTORY} >/dev/null && [ -x {DIRECTORY} ] || exit 1; fi; "
    f"for f in /etc/apt/preferences {DIRECTORY}/*; do "
    r"""[ -f "$f" ] || continue; printf '\036%s\n' "$f"; cat "$f" || exit 1; echo; done"""
)
MAX_PINS = 2000
_FILE = re.compile(r"[A-Za-z0-9_-]+(\.pref)?|[A-Za-z0-9_.-]+\.pref")
_FIELD = re.compile(r"([A-Za-z-]+):[ \t]*(.*)")


@dataclass(frozen=True)
class Pin:
    package: str  # one or more names, as written: they can contain * and ?
    pin: str
    priority: int | None
    file: str


def parse(text):
    """[Pin] from the output of COMMAND. ValueError when something is not understood."""
    found = []
    before, *files = text.replace("\r\n", "\n").split("\x1e")
    if before.strip():
        raise ValueError("unexpected text")
    for part in files:
        path, _, content = part.partition("\n")
        name = path.rpartition("/")[2]
        if not path.startswith("/etc/apt/preferences"):
            raise ValueError("unexpected file")
        if not _FILE.fullmatch(name):  # APT ignores it too
            continue
        for block in re.split(r"\n[ \t]*\n", content):
            if pin := _pin(block, name):
                found.append(pin)
    if len(found) > MAX_PINS:
        raise ValueError("too many pins")
    return found


def _pin(block, file):
    fields, last = {}, None
    for line in block.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line[0] in " \t" and last:
            fields[last] += " " + line.strip()
        elif match := _FIELD.fullmatch(line):
            last = match[1].lower()
            if last in fields and last != "explanation":
                raise ValueError("repeated field")
            fields[last] = match[2].strip()
        else:
            raise ValueError("unexpected line")
    fields.pop("explanation", None)
    if not fields:
        return None
    package, pin = fields.get("package", ""), fields.get("pin", "")
    priority = fields.get("pin-priority", "")
    if not package or not pin or not re.fullmatch(r"-?\d{1,6}|", priority):
        raise ValueError("incomplete pin")
    if not all(value.isprintable() and len(value) <= 500 for value in (package, pin)):
        raise ValueError("unexpected characters")
    return Pin(package, pin, int(priority) if priority else None, file)


def applies_to(package, name, source=""):
    """Is the pin of `package` about this installed one? None: a regular expression, not read."""
    answer = False
    for pattern in package.split():
        if pattern.startswith("/"):
            answer = None
            continue
        wanted = source if pattern.startswith("src:") else name
        if wanted and fnmatchcase(wanted, pattern.removeprefix("src:").partition(":")[0]):
            return True
    return answer


def follows(pin, full_version):
    """Is the installed version the one of the pin? None: it names no version, or an expression.

    As APT does: `1.2*` is not 5:1.2.3, so a pin without the epoch has no effect.
    """
    kind, *wanted = pin.split(None, 1)
    if kind.lower() != "version" or not wanted or wanted[0].startswith("/"):
        return None
    return fnmatchcase(full_version, wanted[0].strip())


def answer(pin, name, source, full_version):
    """What a pin says about an installed package. "": it is about another one."""
    applies = applies_to(pin.package, name, source)
    if not applies:
        return "expression" if applies is None else ""
    result = follows(pin.pin, full_version)
    if result is None:
        return "other"
    if pin.priority is not None and pin.priority < 0:  # APT must never install this version
        return "forbidden" if result else "followed"
    return "followed" if result else "different"
