"""Load components from a TOML file. See private/README.md for the format."""

import re
import tomllib
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase

from django.core.exceptions import ValidationError
from django.db import transaction

from audit.log import record

from .commands import image_matches
from .inclusions import parse_inclusion, product_of
from .models import Component, Detector, LoadedName

# Functions of the other applications: the products of endoflife.date that a person already chose.
CHOSEN_PRODUCTS = []
_OPTIONS = {"pattern", "container_command"}


@dataclass(frozen=True)
class Entry:
    detectors: list
    ignored_if_present: str = ""
    eol: str = ""
    cve: list = field(default_factory=list)
    includes: list = field(default_factory=list)


def parse(text):
    """Return {name: Entry}, or raise ValueError with every problem found."""
    entries, errors, seen = {}, [], set()
    for name, fields in tomllib.loads(text).items():
        try:
            if name.lower() in seen:
                raise ValueError("the name is used twice")
            seen.add(name.lower())
            entries[name] = _parse_component(name, fields)
        except ValidationError as error:
            errors.append(f"{name}: {' '.join(error.messages)}")
        except ValueError as error:
            errors.append(f"{name}: {error}")
    if errors:
        raise ValueError("\n".join(errors))
    return entries


def _parse_component(name, fields):
    # `eol` is the product on endoflife.date, `cve` the names of the software in the CVEs.
    if not isinstance(fields, dict) or not set(fields) <= {
        "detectors",
        "eol",
        "cve",
        "includes",
        "ignored_if_present",
    }:
        raise ValueError(
            "only `detectors`, `eol`, `cve`, `includes` and `ignored_if_present` are expected"
        )
    if not all(isinstance(fields.get(key, ""), str) for key in ("eol", "ignored_if_present")):
        raise ValueError("`eol` and `ignored_if_present` must be texts")
    Component(name=name, eol_hint=fields.get("eol", "")).clean_fields()
    rows = fields.get("detectors")
    if not isinstance(rows, list) or not rows:
        raise ValueError("at least one detector is required")
    detectors = [_parse_detector(row) for row in rows]
    if len({(d.type, d.target) for d in detectors}) != len(detectors):
        raise ValueError("a detector is present twice")
    names = _parse_names(fields.get("cve", []))
    includes = _parse_includes(fields.get("includes", []))
    other, eol = fields.get("ignored_if_present", ""), fields.get("eol", "")
    return Entry(detectors, other, eol, names, includes)


def _parse_includes(texts):
    if not isinstance(texts, list) or not all(isinstance(text, str) for text in texts):
        raise ValueError('`includes` must be a list such as ["component: word"]')
    return [parse_inclusion(text) for text in texts]


def _parse_names(texts):
    """`oracle / mysql_shell`, as the page of the CVE products displays it."""
    if not isinstance(texts, list) or not all(isinstance(text, str) for text in texts):
        raise ValueError('`cve` must be a list such as ["vendor / product"]')
    names = []
    for text in texts:
        vendor, _, product = (part.strip() for part in text.lower().partition(" / "))
        if not vendor or not product or max(len(vendor), len(product)) > 200:
            raise ValueError(f"`cve` expects `vendor / product`, not {text!r}")
        names.append([vendor, "" if product == "*" else product])  # "": all its products
    return names


def _parse_detector(row):
    types = [key for key in row if key in Detector.Type.values] if isinstance(row, dict) else []
    if len(types) != 1 or not set(row) <= {types[0], *_OPTIONS}:
        raise ValueError(f"a detector needs one of {', '.join(Detector.Type.values)}")
    if not all(isinstance(value, str) for value in row.values()):
        raise ValueError("the fields of a detector must be texts")
    options = {key: row[key] for key in _OPTIONS & set(row)}
    detector = Detector(type=types[0], target=row[types[0]], **options)
    detector.full_clean(exclude=["component"], validate_unique=False, validate_constraints=False)
    return detector


def check_references(entries):
    """Entries of every file together. Raise ValueError for a wrong `ignored_if_present`."""
    names = {name.lower() for name in entries}
    for name, entry in entries.items():
        for other, _ in entry.includes:
            if not product_of(other) and (other.lower() not in names or other == name):
                raise ValueError(f"{name}: `includes` names no other component: {other}")
        if other := entry.ignored_if_present:
            if other not in entries or other == name:
                raise ValueError(f"{name}: `ignored_if_present` names no other component")
            if entries[other].ignored_if_present:
                raise ValueError(f"{name}: {other} is itself ignored when another is present")


@transaction.atomic
def load(entries, prefix=""):
    """Add the components never loaded before. Return the names of those added.

    `prefix`: of the names that are remembered, apart from those of the other files.
    """
    known = set(LoadedName.objects.values_list("name", flat=True))
    existing = {name.lower() for name in Component.objects.values_list("name", flat=True)}
    added = []
    for name, entry in entries.items():
        key = name.lower()
        if prefix + key in known:
            continue
        LoadedName.objects.create(name=prefix + key)
        if key in existing:
            continue
        component = Component.objects.create(name=name)
        for detector in entry.detectors:
            detector.component = component
            detector.save()
        added.append(component)
    for component in added:
        other = Component.objects.filter(name__iexact=entries[component.name].ignored_if_present)
        # The other one can have been renamed, deleted or changed since it was loaded.
        component.ignored_if_present = other.filter(ignored_if_present=None).first()
        component.save()
        record(None, "component created", component, component.audit_fields())
    # Not a setting of the component: it follows the files, as long as the name is the same.
    for name, entry in entries.items():
        rows = Component.objects.filter(name=name)
        values = {"eol_hint": entry.eol, "cve_names": entry.cve}
        rows.exclude(**values).update(**values)
        rows = rows.filter(includes_by_hand=False)
        rows.exclude(includes=entry.includes).update(includes=entry.includes)
    return [component.name for component in added]


def _plain(name):
    return "".join(char for char in name.lower() if char.isalnum())


def is_searched(own, detectors):
    """Does one of these (type, target) find the same thing? A target can have `*`, `?`, `[0-9]`."""
    return any(
        own.type == type_
        and any(
            _covers(own.type, one, name)
            for one, other in ((own.target, target), (target, own.target))
            for name in ((other, _example(other)) if own.type in _PATTERNS else (other,))
        )
        for type_, target in detectors
    )


def _example(pattern):
    """A name that the pattern matches: two patterns can match it without matching each other."""
    text = re.sub(r"\[(.)[^]]*\]", r"\1", pattern)
    return text.replace("*", "").replace("?", "x")


def _covers(type_, pattern, name):
    if type_ not in _PATTERNS:
        return name == pattern
    if type_ == Detector.Type.DOCKER:
        return image_matches(name, pattern)
    return fnmatchcase(name, pattern)


_PATTERNS = {Detector.Type.PACKAGE, Detector.Type.DOCKER}
# A private file can still declare a component with the name of a default product, later.
_DEFAULT = "default: "


@transaction.atomic
def load_defaults(entries):
    """Add the default products, once. Return the names of those added, and of those left out.

    An existing component of a person is never changed, not even its hint. For those added here, the
    names of the CVEs and the included code follow the file, unless a private file uses the same
    name. One is left out when a component already has its name, is this product, or searches for
    all it would find. If only a part is searched for, the rest is added: a software found twice is
    better than one that nobody looks for.
    """
    detectors = list(Detector.objects.values_list("type", "target"))
    names = {_plain(name) for name in Component.objects.values_list("name", flat=True)}
    products = set().union(*(find() for find in CHOSEN_PRODUCTS))
    known = set(LoadedName.objects.values_list("name", flat=True))
    new, left_out = {}, []
    for name, entry in entries.items():
        if _DEFAULT + name.lower() in known:
            if name.lower() not in known:
                # Only a file gives this hint: the component of a person has none.
                own = Component.objects.filter(name=name, eol_hint=entry.eol)
                own.exclude(cve_names=entry.cve).update(cve_names=entry.cve)
                own = own.filter(includes_by_hand=False)
                own.exclude(includes=entry.includes).update(includes=entry.includes)
            continue
        others = [own for own in entry.detectors if not is_searched(own, detectors)]
        is_known = {_plain(name), _plain(entry.eol)} & names or entry.eol in products
        if is_known or not others:
            LoadedName.objects.create(name=_DEFAULT + name.lower())
            left_out.append(name)
        else:
            new[name] = replace(entry, detectors=others)
    return load(new, _DEFAULT), left_out
