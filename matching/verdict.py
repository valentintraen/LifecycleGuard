"""What a CVE says about an installed version: pure functions, on the content saved by `nvd`.

The NVD describes the products with CPE names. The author of the CVE describes them with its own
names, and is alone since the NVD no longer analyzes everything. Only the products that a person
confirmed for the component are read: `chosen` is a function that takes (vendor, product).
"""

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from urllib.parse import unquote

from .rules import is_same_product, is_vendor_only, looks_like_part, package_slugs, slug
from .versions import (
    CONDITION,
    ELSEWHERE,
    LIKELY_NO,
    NO,
    OLDER,
    OVERLAP,
    PARTIAL,
    UNCLEAR,
    UNSAID,
    YES,
    Range,
    above,
    all_of,
    any_of,
    is_and_prior,
    parse,
    published,
    read_fields,
    read_list,
    read_sentence,
    read_text,
    without_name,
)

# Add 1 when a change of the rules can change a result: everything is then compared again.
RULES = 16

# Names

MAX_NAME = 200
_PARTS = {"a", "o", "h", "*", "-"}
_EMPTY = {"", "-", "*", "n/a", "na", "none", "unknown", "unspecified", "not applicable"}


def clean_name(text):
    text = " ".join(text.lower().split())[:MAX_NAME].strip()
    return "" if text in _EMPTY else text


def _fields(criteria):
    fields = re.split(r"(?<!\\):", criteria)
    return [fields[0].lower(), *fields[1:]]


def cpe_fields(criteria):
    """part, vendor, product, version, update, edition, language, edition, target software…"""
    fields = _fields(criteria)
    if len(fields) != 13 or fields[:2] != ["cpe", "2.3"]:
        raise ValueError("not a CPE name")
    return [re.sub(r"\\(.)", r"\1", item) for item in fields[2:]]


def cpe_name(criteria):
    """(vendor, product). They come first: they are read even when the end is malformed."""
    fields = _fields(criteria)
    if len(fields) < 5 or fields[:2] != ["cpe", "2.3"] or fields[2] not in _PARTS:
        raise ValueError("no product in this CPE name")
    vendor, product = (clean_name(re.sub(r"\\(.)", r"\1", item)) for item in fields[3:5])
    return vendor, product


def _matches(content):
    for configuration in content["configurations"]:
        for node in configuration["nodes"]:
            yield from node["matches"]


def _read_cpe(criteria, product=""):
    """({name}, is it sure?). A malformed CPE is only sure with the same product beside it."""
    try:
        name = cpe_name(criteria)
    except ValueError:
        return set(), False
    is_sound = len(_fields(criteria)) == 13
    return {name}, is_sound or bool(product) and slug(name[1]) == slug(product)


def _read_old_cpe(criteria):
    """`cpe:/a:vendor:product:version`, with codes such as %2f. Red Hat still writes it."""
    fields = re.sub("^cpe:/", "", criteria, flags=re.I).split(":")
    if fields[0].lower() in ("a", "o", "h") or not fields[0] and len(fields) > 2:
        vendor, product = (*fields[1:3], "", "")[:2]
    elif len(fields) == 2:
        vendor, product = "", fields[0]  # cpe:/product:version, without its part and its vendor
    else:
        return set(), False
    name = clean_name(unquote(vendor)), clean_name(unquote(product))
    # %01 and %02 stand for any text.
    return ({name}, True) if name[1] and "".join(name).isprintable() else (set(), False)


def _read_item(item):
    product = clean_name(item.get("product", "")) or clean_name(item.get("packageName", ""))
    names, is_sure = {(clean_name(item.get("vendor", "")), product)}, True
    for criteria in item.get("cpes", []):
        if isinstance(criteria, str):
            criteria = criteria.strip()
            if criteria.lower() in _EMPTY:
                continue  # it names nothing
            is_old = criteria.lower().startswith("cpe:/")
            found, is_own_sure = _read_old_cpe(criteria) if is_old else _read_cpe(criteria, product)
            names |= found
            is_sure = is_sure and is_own_sure
    return {name for name in names if name[1]}, is_sure


def _item_names(item):
    names, is_sure = _read_item(item)
    if not names and not is_sure:
        raise ValueError("the only name of the product cannot be read")
    return names


def names_of(content):
    """({(vendor, product)} that are vulnerable, are they all known?). One never hides another."""
    found = [_read_cpe(match["criteria"]) for match in _matches(content) if match["vulnerable"]]
    found += [_read_item(item) for item in content["affected"]]
    names = {name for names, _ in found for name in names if name[1]}
    return names, all(is_sure for _, is_sure in found)


def packages_of(content):
    """{slug: "vendor / package"} of the packages whose name is not the one of their product.

    A distribution gives itself as the product: `Red Hat Enterprise Linux 9`, for the package
    `nodejs:20/nodejs`. They are not names of products: nobody chooses them.
    """
    found = {}
    for item in content["affected"]:
        package = " ".join(item.get("packageName", "").split())
        name, product = _package_name(package), clean_name(item.get("product", ""))
        if name and product:
            for own in package_slugs([name]) - package_slugs([product]):
                text = f"{item.get('vendor', '') or 'unknown vendor'} / {package}"
                found.setdefault(own, text[:150])
    return found


def _package_name(text):
    """The end of `stream:20/name` or of `group:name`. The one of a repository says too little."""
    if "://" in text:
        return ""
    # The end first: `clean_name` cuts a long text.
    return clean_name(text.rpartition(":")[2].rpartition("/")[2] if ":" in text else text)


def author_names(content):
    """{(vendor, product)} written by the author of the CVE, empty when one cannot be read."""
    try:
        items = [item for item in content["affected"] if item.get("is_author") is not False]
        pairs = [(item.get("vendor", ""), item.get("product", "")) for item in items]
        names = {(clean_name(vendor), clean_name(product)) for vendor, product in pairs}
    except (KeyError, TypeError, AttributeError):
        return set()
    return names if all(product for _, product in names) else set()


def described_by_nvd(content, chosen=()):
    """{(vendor, product)} of the vulnerable software, without the systems that contain it.

    `chosen`: {(vendor, product)} looked for. A system among them, such as a hypervisor, is the
    software itself. Empty when only other systems or devices are vulnerable. None: the NVD did not
    analyze it, or it could not be read.
    """
    try:
        matches = [match for match in _matches(content) if match["vulnerable"]]
        names = [(cpe_name(match["criteria"]), _fields(match["criteria"])[2]) for match in matches]
        found = {name for name, part in names if part == "a" or name in chosen}
        return found if matches else None
    except (ValueError, KeyError, TypeError, IndexError):
        return None


# NVD: configurations

# Microsoft and Google also publish Linux systems.
_OTHER_SYSTEMS = {
    "microsoft": re.compile("(all_)?windows(?!_subsystem)"),
    "apple": re.compile("mac|os_x|iphone_os|ipad|tvos|watchos|visionos"),
    "google": re.compile("android"),
}
_OTHER_TARGETS = {"windows", "macos", "mac_os_x", "mac_os", "iphone_os", "ipados", "android"}


def _cpe_range(match):
    """None when the CPE names no version."""
    _, _, _, version, update, *_ = cpe_fields(match["criteria"])
    start = match.get("versionStartIncluding") or match.get("versionStartExcluding") or ""
    end = match.get("versionEndIncluding") or match.get("versionEndExcluding") or ""
    if start or end or version == "*":
        return Range(
            start,
            end,
            includes_start="versionStartIncluding" in match,
            includes_end="versionEndIncluding" in match,
            is_exact=True,
        )
    if version == "-":
        return None
    return Range(only=version if update in "*-" else f"{version}-{update}", is_exact=True)


def _own_answer(match, version):
    if cpe_fields(match["criteria"])[8] in _OTHER_TARGETS:
        return NO
    found = _cpe_range(match)
    return found.contains(version) if found else UNCLEAR


def _condition(match):
    """Another product of the configuration. Only its system can be known: every server is Linux."""
    part, vendor, product, *_ = cpe_fields(match["criteria"])
    if part == "o" and vendor in _OTHER_SYSTEMS and _OTHER_SYSTEMS[vendor].match(product):
        return NO
    return YES if (vendor, product) == ("linux", "linux_kernel") else CONDITION


def _is_own(match, chosen):
    return match["vulnerable"] and chosen(cpe_name(match["criteria"]))


def _node_answer(node, version, chosen):
    own = [_own_answer(match, version) for match in node["matches"] if _is_own(match, chosen)]
    others = [_condition(match) for match in node["matches"] if not _is_own(match, chosen)]
    if node.get("negate"):
        return UNCLEAR if own else CONDITION
    if node.get("operator") == "AND":
        return all_of(own + others)
    # Products listed side by side do not depend on each other.
    return any_of(own or others)


def _nvd_answer(content, version, chosen):
    """None when the NVD does not describe these products."""
    answers = []
    for configuration in content["configurations"]:
        nodes = configuration["nodes"]
        own = [node for node in nodes if any(_is_own(match, chosen) for match in node["matches"])]
        if not own:
            continue
        if configuration.get("negate"):
            answers.append(UNCLEAR)
        elif configuration.get("operator") == "AND":
            answers.append(all_of(_node_answer(node, version, chosen) for node in nodes))
        else:
            answers.append(any_of(_node_answer(node, version, chosen) for node in own))
    return any_of(answers) if answers else None


# Author

_COMMITS = {"git", "original_commit_for_fix"}
_NOT_VERSIONS = {"rpm", "date"}
_SYSTEMS = {"windows", "macos", "macosx", "mac", "darwin", "ios", "ipados", "android"}
_SYSTEMS |= {"freebsd", "openbsd", "netbsd", "solaris", "aix"}
# Words that can stand beside the name of a system without adding another one.
_BESIDE = set("microsoft apple google and or os x server core installation version".split())
_BESIDE |= set("versions for based system systems edition mobile nt xp vista rt r2 bit".split())
_BESIDE |= set("service pack sp1 sp2 iot enterprise ltsc x86 x64 arm arm64 amd64 sparc".split())


def _is_other_system(text):
    """Every word is known, and one of them is a system. Any doubt keeps the CVE."""
    if not re.fullmatch(r"[A-Za-z0-9 .,;/()&-]+", text):
        return False
    words = re.findall(r"[a-z0-9]+", text.lower())
    known = all(
        word in _SYSTEMS | _BESIDE or re.fullmatch(r"\d+|\d\dh\d|r\d+", word) for word in words
    )
    return known and bool(_SYSTEMS & set(words))


def _is_commit(entry):
    """Commits, often given beside the versions. Some versions are announced as commits."""
    texts = [entry.get(key, "") for key in ("version", "lessThan", "lessThanOrEqual")]
    is_version = any(re.match(r"v?\d+\.\d", text.strip()) for text in texts)
    return entry.get("versionType", "").lower() in _COMMITS and not is_version


def _entry_range(entry):
    """None when the entry is not understood."""
    if _is_commit(entry) or entry.get("versionType", "").lower() in _NOT_VERSIONS:
        return None
    version = entry.get("version", "")
    if "lessThan" in entry or "lessThanOrEqual" in entry:
        return read_fields(version, entry.get("lessThan", ""), entry.get("lessThanOrEqual", ""))
    return read_text(version)


def _spelled(entry, item):
    """(entries, was a sentence read?): the same entry, with the fields that its text describes."""
    if _entry_range(entry) is not None or _is_commit(entry):
        return [entry], False
    if entry.get("versionType", "").lower() in _NOT_VERSIONS:
        return [entry], False
    product, vendor = (" ".join(str(item.get(key, "")).split()) for key in ("product", "vendor"))
    text, names = entry.get("version", ""), [product, f"{vendor} {product}"] if product else []
    own = entry | {"version": without_name(text, names)}
    if own["version"] != text and _entry_range(own) is not None:
        return [own], True
    if "lessThan" in entry or "lessThanOrEqual" in entry or entry.get("changes"):
        return [entry], False
    if singles := read_list(own["version"]):
        # As one entry for each version. It is a text: perhaps it names the fixes, so only the NVD
        # can say "no", whatever the default status is.
        return [entry | {"version": one} for one in singles], True
    found = [
        entry | {"version": start or "0", "lessThanOrEqual" if is_included else "lessThan": end}
        for start, end, is_included in read_sentence(text, names) or []
    ]
    if not found or any(_entry_range(one) is None for one in found):
        return [entry], False
    return found, True


def _entry_answers(entry, version):
    """[(answer, status)] of an entry, whose status can change after some version."""
    found = _entry_range(entry)
    status = entry.get("status", "unknown")
    if found is None:
        return _doubts(entry)
    answer, changes = found.contains(version), entry.get("changes") or []
    if answer == NO and changes and found.only:
        # "2.0.0", then only where it was fixed: an open range, that starts there.
        return _doubts(entry) if _is_after_start(found, version) else [(NO, status)]
    if answer == NO:
        return [(answer, status)]
    try:
        changes = [(published(change["at"]), str(change["status"])) for change in changes]
    except (ValueError, KeyError, TypeError, AttributeError):
        return _doubts(entry)
    reached, perhaps, later = [], [], []
    for other, new in changes:
        position = above(version, other, inclusive=True, is_exact=False)
        if position == YES:
            reached.append(new)
        else:
            later.append(new)
            if position != NO:
                perhaps.append(new)
    # `2.4` can be before or after a change in 2.4.7. Every change is read first: the one that says
    # "affected" can be the last of the list.
    if set(perhaps) - {(reached or [status])[-1]}:
        return [(UNCLEAR, one) for one in dict.fromkeys((status, *reached, *perhaps))]
    if len(set(reached)) > 1 and not _is_ascending(changes):
        # Affected again in 2.0, then fixed in 1.4: which one is the last?
        return _doubts(entry)
    if "unaffected" in reached and "unaffected" in later:
        # Fixed in 2.0.5 and in 2.4.9: 2.4.0 perhaps does not have the fix.
        return [(UNCLEAR, reached[-1]), (UNCLEAR, "affected")]
    return [(answer, reached[-1] if reached else status)]


def _doubts(entry):
    """What is not understood can have each of its statuses. "unaffected" alone would hide it."""
    found = {entry.get("status", "unknown")}
    for change in entry.get("changes") or []:
        new = change.get("status") if isinstance(change, dict) else None
        if new != "unaffected":
            found.add(str(new or "affected"))
    return [(UNCLEAR, status) for status in sorted(found)]


def _is_ascending(changes):
    """The format of the CVEs asks for it, but many publishers give the most recent one first."""
    versions = [version for version, _ in changes]
    pairs = zip(versions, versions[1:], strict=False)
    return all(above(b, a, inclusive=False, is_exact=False) == YES for a, b in pairs)


def _is_after_start(found, version):
    try:
        return above(version, published(found.only), inclusive=True, is_exact=False) != NO
    except ValueError:
        return True


def _is_for_other_systems(item):
    platforms = item.get("platforms", [])
    return bool(platforms) and all(
        isinstance(name, str) and _is_other_system(name) for name in platforms
    )


def _item_answer(item, version):
    if _is_for_other_systems(item):
        return NO
    default = item.get("defaultStatus", "")
    entries = item.get("versions", [])
    if not entries:
        return YES if default == "affected" else UNCLEAR
    # Commits are often given beside the versions: they are only a doubt when they are alone.
    entries = [entry for entry in entries if not _is_commit(entry)]
    if not entries:
        return UNCLEAR
    spelled = [_spelled(entry, item) for entry in entries]
    entries = [one for found, _ in spelled for one in found]
    read, is_uncertain = _of_the_branch(entries, version)
    answer = _entries_answer(read, default, version, is_uncertain)
    # Other limits ignored because of a habit, or a text with words: the NVD must confirm the "no".
    is_likely = len(read) < len(entries) or any(is_and_prior(e.get("version", "")) for e in entries)
    if answer in (NO, LIKELY_NO) and any(is_sentence for _, is_sentence in spelled):
        return UNSAID if _is_after_a_fix(read, version) else UNCLEAR
    return LIKELY_NO if answer == NO and is_likely else answer


def _is_after_a_fix(entries, version, with_single=True):
    """The version follows the end of a range of its own branch, or of every range.

    An author often says nothing about an old branch that is no longer supported: 8.0.53, beside
    "7.0.0 to 7.0.99" and "8.5.0 to 8.5.50", is a doubt.
    """
    ranges = [_entry_range(entry) for entry in entries if entry.get("status") == "affected"]
    if not ranges or None in ranges or not (with_single or all(found.end for found in ranges)):
        return False
    followed = [found for found in ranges if found.is_followed_by(version)]
    own = any(found.last_branch() == version.base[:2] for found in followed)
    return own or len(followed) == len(ranges) and _names_branches(ranges)


def _names_branches(ranges):
    """ "Prior to 6.15.0", or "0.0.0 to 6.15.0": the author can forget the next branches.

    With a start in one of them, or with the ends of several ones, the branches were looked at.
    """
    ends = set()
    for found in ranges:
        start, end = (
            [int(number) for number in re.findall(r"\d+", text)[:9]]
            for text in (found.start or found.only, found.end or found.only)
        )
        if any(start) and (start[0] or end[:1] == [0]):
            return True
        ends.update(end[:1])
    return len(ends) > 1


def _is_after_its_branch(entries, version):
    """The author gives the range of this very branch, and the version comes after its end."""
    ranges = [_entry_range(entry) for entry in entries if entry.get("status") == "affected"]
    try:
        own = [found for found in ranges if version.base[:2] in found.branches()]
    except (ValueError, AttributeError):
        return False  # a text that is not understood
    return bool(own) and all(
        found.start and found.end and found.is_followed_by(version) for found in own
    )


def _is_open(entry):
    """ "0.8.21 and every later version", beside the range of each branch that has a fix."""
    found = _entry_range(entry)
    return bool(found and found.start and not found.end) and not entry.get("changes")


def _entries_answer(entries, default, version, is_uncertain):
    answers = [answer for entry in entries for answer in _entry_answers(entry, version)]
    if is_uncertain:
        answers = [(UNCLEAR if answer == YES else answer, status) for answer, status in answers]
    certain = {status for answer, status in answers if answer == YES}
    doubts = [(answer, status) for answer, status in answers if answer not in (YES, NO)]
    if certain:
        expected = certain.pop()
        if certain or expected not in ("affected", "unaffected"):
            return UNCLEAR
        if others := [answer for answer, status in doubts if status != expected]:
            return any_of(others)
        if expected == "affected" and _is_after_its_branch(entries, version):
            named = [entry for entry in entries if YES in dict(_entry_answers(entry, version))]
            if all(map(_is_open, named)):
                return UNSAID  # fixed in its branch, and affected by the wide range
            # "1.29.2 to 1.31.6" over 1.30: this end was chosen, so the NVD cannot end the doubt.
            ranges = [_entry_range(entry) for entry in named if not entry.get("changes")]
            if len(ranges) == len(named) and all(found and found.start for found in ranges):
                return OVERLAP
        return YES if expected == "affected" else NO
    if others := [answer for answer, status in doubts if status != default]:
        return any_of(others)
    if default in ("affected", "unaffected"):
        return YES if default == "affected" else NO
    if default == "unknown" and _is_after_a_fix(entries, version, with_single=False):
        return UNSAID  # the author does not know, but the NVD can
    is_listed = _is_only_a_list(entries, version) and not _is_after_its_branch(entries, version)
    if default or is_listed:
        return UNCLEAR
    # Nothing is said about a version that is not in the list: the NVD must confirm the "no".
    ranges = [_entry_range(entry) for entry in entries if entry.get("status") == "affected"]
    return LIKELY_NO if any(found and found.is_list for found in ranges) else NO


def _of_the_branch(entries, version):
    """(entries to read, is a "yes" uncertain).

    "Up to 8.0.39", "up to 8.4.2" and "up to 9.0.1" together: one limit for each branch. The last
    one says nothing about 8.4.21.
    """
    limits = []
    for entry in entries:
        found = _entry_range(entry)
        if entry.get("status") == "affected" and found and found.branch():
            limits.append((entry, found))
    if len({found.end for _, found in limits}) < 2:
        return entries, False
    if all(found.contains(version) == YES for _, found in limits):
        return entries, False  # older than all of them
    others = [entry for entry, found in limits if found.branch() != version.base[:2]]
    if len(others) == len(limits):
        return entries, any(found.contains(version) == YES for _, found in limits)
    if not any(found.contains(version) == YES for _, found in limits):
        return entries, False
    return [entry for entry in entries if all(entry is not other for other in others)], False


def _is_only_a_list(entries, version):
    """Without a status for the other versions, an older one was perhaps not tested."""
    ranges = [_entry_range(entry) for entry in entries if entry.get("status") == "affected"]
    return not ranges or any(found.is_list and found.is_after(version) for found in ranges if found)


def _table(item, with_early=True):
    """The versions of an item, to compare it with another one. None when one is not understood.

    `with_early`: from 1.22.0-0. Without: from 1.22.0, which names fewer versions.
    """
    rows = set()
    for entry in item.get("versions", []):
        found = _entry_range(entry)
        if found is None:
            return None  # two texts that are not understood are never the same
        if not with_early:
            found = replace(found, start=found.start.removesuffix("-0"))
        rows.add((entry.get("status"), found, str(entry.get("changes") or [])))
    return rows


def _is_copy(item, items, version):
    """Another organization repeats a table, and says "unknown" for the versions not listed.

    The author of the CVE said that they are not affected: the copy adds no doubt. The versions must
    be the same, or fewer before the first release. Without knowing who wrote both, it is a doubt.
    """
    if item.get("is_author") is not False:
        return False
    if item.get("defaultStatus") != "unknown":
        return False
    if _item_answer(item, version) not in (UNCLEAR, UNSAID):
        return False
    if (own := _table(item)) is None or item.get("platforms"):
        return False
    return any(
        other.get("is_author") is True
        and other.get("defaultStatus") == "unaffected"
        and not other.get("platforms")
        and other.get("vendor") != item.get("vendor")
        and own in (_table(other), _table(other, with_early=False))
        for other in items
    )


def _author_answer(content, version, chosen):
    """(answer, can the NVD confirm that it is "no"?)"""
    items = [item for item in content["affected"] if any(map(chosen, _item_names(item)))]
    items = [item for item in items if not _is_copy(item, items, version)]
    if not items:
        return None, True
    answers = [(_item_answer(item, version), item) for item in items]
    own = [item for item in items if item.get("is_author") is True]
    if own and all(map(_is_for_other_systems, own)):
        # Someone else repeats the versions, and forgets the system: a doubt, not a "yes".
        answers = [
            (ELSEWHERE if answer == YES and item.get("is_author") is False else answer, item)
            for answer, item in answers
        ]
    likely = [item for answer, item in answers if answer in (LIKELY_NO, UNSAID)]
    can_confirm = all(_is_described(item, content, chosen) for item in likely)
    return any_of(answer for answer, _ in answers), can_confirm


def _is_described(item, content, chosen):
    """Does the NVD describe the product of this author, or only another one?"""
    described = [
        cpe_name(match["criteria"]) for match in _matches(content) if _is_own(match, chosen)
    ]
    named = [cpe_name(match["criteria"]) for match in _matches(content)]
    return any(
        is_same_product(own, name) or is_vendor_only(own, name, named)
        for own in _item_names(item)
        for name in described
    )


# Both

AFFECTED, AUTHOR, REVIEW, NOT_AFFECTED = "affected", "author", "review", "not affected"
_REASONS = {
    PARTIAL: "Only a part of the versions named {version} is affected.",
    CONDITION: "It depends on another product or system.",
    OLDER: "The author of the CVE perhaps means every version older than those it names.",
    UNCLEAR: "The affected versions could not be compared.",
    LIKELY_NO: "Probably not affected according to the author, but the NVD does not confirm it.",
    UNSAID: "The author of the CVE does not say clearly if this version is affected.",
    OVERLAP: "The author of the CVE says that this branch is fixed, but gives a wider range too.",
    ELSEWHERE: "The author of the CVE only names other systems, but another source does not.",
}
NO_VERSION = "The NVD names the product, without any version."
OTHER_BRANCHES = "The author of the CVE only names other branches, and says nothing about this one."
OTHER_PRODUCT = "The NVD names this product, but the author of the CVE names another one: {name}."
# Nothing published speaks of this version: displayed after the others that have the same priority.
VAGUE = {NO_VERSION, OTHER_BRANCHES}


@lru_cache(maxsize=1024)  # few reasons, for many results
def lasting_reason(reason):
    """What a decision keeps. These reasons only explain better a result that did not change."""
    if reason in VAGUE:
        return _REASONS[UNCLEAR]
    return "" if reason.startswith(OTHER_PRODUCT.partition("{")[0]) else reason


def is_vague(result):
    """`result`: of this comparison, or of a distribution, which has no reason."""
    return getattr(result, "reason", "") in VAGUE


UNREADABLE = "What the NVD published about this CVE could not be read."
DISAGREE = (
    "The NVD and the author of the CVE do not agree: {nvd} for the NVD, {author} for the author."
)


@dataclass(frozen=True)
class Verdict:
    kind: str
    reason: str = ""


def assess(content, version_text, chosen, is_partial=False):
    """Verdict about an installed version. `chosen`: is this (vendor, product) confirmed?"""
    version = parse(version_text, is_partial)
    if content is None:
        return Verdict(REVIEW, UNREADABLE)
    try:
        return _assess(content, version, version_text, chosen)
    except (ValueError, KeyError, TypeError, AttributeError):
        # One CVE that is malformed never stops the comparison of the others.
        return Verdict(REVIEW, UNREADABLE)


def _assess(content, version, version_text, chosen):
    nvd = _nvd_answer(content, version, chosen)
    author, can_confirm = _author_answer(content, version, chosen)
    if nvd is None and author is None:
        return Verdict(NOT_AFFECTED)
    is_elsewhere = author == UNCLEAR and _names_other_branches(content, version, chosen)
    if nvd is None:
        if is_elsewhere:
            return Verdict(REVIEW, OTHER_BRANCHES)
        return _single(author, AUTHOR, version_text)
    if author is None:
        if nvd == YES and (name := _more_precise(content, chosen)):
            # It can also be a function of this product: the "yes" of the NVD stays.
            return Verdict(AFFECTED, OTHER_PRODUCT.format(name=name))
        if nvd == UNCLEAR and _has_no_version(content, chosen):
            return Verdict(REVIEW, NO_VERSION)
        return _single(nvd, AFFECTED, version_text)
    found = _both(nvd, author, can_confirm, version_text)
    if is_elsewhere and nvd == NO:
        return replace(found, reason=OTHER_BRANCHES)
    return found


def _has_no_version(content, chosen):
    """`cpe:2.3:a:example:tool:-` alone: which versions are affected is not known."""
    own = [match for match in _matches(content) if _is_own(match, chosen)]
    return bool(own) and all(_cpe_range(match) is None for match in own)


def _names_other_branches(content, version, chosen):
    """Every text of the authors is understood, and none is about the branch of this version."""
    items = [item for item in content["affected"] if any(map(chosen, _item_names(item)))]
    if any(item.get("defaultStatus") for item in items):
        return False
    entries = [(entry, item) for item in items for entry in item.get("versions", [])]
    ranges = [_entry_range(one) for entry, item in entries for one in _spelled(entry, item)[0]]
    try:
        return bool(ranges) and all(
            found and found.is_list and version.base[:2] not in found.branches() for found in ranges
        )
    except ValueError:
        return False


def _more_precise(content, chosen):
    """The product of the author, when the NVD only wrote the family: `MySQL Shell` for `mysql`."""
    names = author_names(content)
    described = {cpe_name(match["criteria"]) for match in _matches(content) if match["vulnerable"]}
    own = [name for name in described if chosen(name)]
    if not names or not all(
        any(looks_like_part(name, product) for product in own) and name not in described
        for name in names
    ):
        return ""
    return ", ".join(sorted(product for _, product in names))[:100]


def _single(answer, kind, version):
    if answer in _REASONS:
        return Verdict(REVIEW, _REASONS[answer].format(version=version))
    return Verdict(kind if answer == YES else NOT_AFFECTED)


def _both(nvd, author, can_confirm, version):
    answers = {nvd, author}
    if PARTIAL in answers:
        return _single(PARTIAL, AFFECTED, version)
    words = {YES: "affected", CONDITION: "affected under a condition"}
    words |= {NO: "not affected", LIKELY_NO: "probably not affected"}
    if len(answers) == 2 and answers & {YES, CONDITION} and answers & {NO, LIKELY_NO}:
        return Verdict(REVIEW, DISAGREE.format(nvd=words[nvd], author=words[author]))
    if YES in answers:
        return Verdict(AFFECTED)
    if answers <= {NO, LIKELY_NO, UNSAID} and nvd == NO and can_confirm:
        return Verdict(NOT_AFFECTED)
    # A clear "no" is not enough beside a text that is not understood.
    return _single(any_of(answers), AFFECTED, version)


# Display

MAX_SHOWN = 8


@dataclass
class Details:
    products: list = field(default_factory=list)  # [(vendor, product)]
    nvd: list = field(default_factory=list)  # texts of the affected versions
    author: list = field(default_factory=list)
    fixed: str = ""


def details(content, chosen, version_text=None, is_partial=False):
    """What was published about the chosen products, in a form that can be displayed."""
    found = Details()
    if content is None:
        return found
    version = parse(version_text, is_partial) if version_text else None
    try:
        for match in _matches(content):
            if _is_own(match, chosen):
                _add(found, cpe_name(match["criteria"]), found.nvd, _cpe_range(match), version)
        for item in content["affected"]:
            for name in sorted(filter(chosen, _item_names(item))):
                for entry in item.get("versions", []):
                    if entry.get("status") != "unaffected":
                        text = "" if _entry_range(entry) else entry.get("version", "")[:60]
                        _add(found, name, found.author, _entry_range(entry), version, text)
                        if version and not found.fixed and text:
                            found.fixed = _fixed_in(_spelled(entry, item)[0], version)
                if name not in found.products:
                    found.products.append(name)
    except (ValueError, KeyError, TypeError, AttributeError):
        pass  # the CVE is to review, with this reason
    for texts in (found.nvd, found.author):
        if len(texts) > MAX_SHOWN:
            texts[MAX_SHOWN:] = [f"and {len(texts) - MAX_SHOWN} more"]
    return found


def _fixed_in(entries, version):
    ranges = filter(None, map(_entry_range, entries))
    return next((own.fixed for own in ranges if own.contains(version) == YES), "")


def _add(found, name, texts, versions, version, text=""):
    if name not in found.products:
        found.products.append(name)
    text = str(versions) if versions else text or "not given"
    if text not in texts:
        texts.append(text)
    if version and versions and not found.fixed and versions.contains(version) == YES:
        found.fixed = versions.fixed


FIRST_YEAR = 1990


def looks_alike(version_text, content_list, chosen):
    """Do the CVEs of a product talk about versions like this one? None: nothing to compare."""
    majors = set()
    for content in filter(None, content_list):
        try:
            majors |= _majors_of(content, chosen)
        except (ValueError, KeyError, TypeError, AttributeError):
            pass  # this one says nothing, and the page must open
    if not majors:
        return None
    return parse(version_text).base[0] in majors


def is_numbered_by_year(version_text, content, chosen):
    """Is a CVE only about versions such as 2019.8, when the installed one is 7.1?"""
    try:
        majors = _majors_of(content, chosen) if content else set()
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return bool(majors) and min(majors) >= FIRST_YEAR > parse(version_text).base[0]


def _majors_of(content, chosen):
    majors = set()
    for match in _matches(content):
        if _is_own(match, chosen) and (found := _cpe_range(match)):
            majors |= _majors(found)
    for item in content["affected"]:
        if any(map(chosen, _item_names(item))):
            for entry in item.get("versions", []):
                if found := _entry_range(entry):
                    majors |= _majors(found)
    return majors


def _majors(found):
    result = set()
    for text in filter(None, (found.start, found.end, found.only)):
        if match := re.match(r"v?(\d{1,18})", text, re.I | re.ASCII):
            result.add(int(match[1]))
    return result
