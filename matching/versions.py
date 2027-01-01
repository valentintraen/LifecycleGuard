"""Is a version in the range that a CVE describes? Pure functions, on untrusted text.

A doubt has its own answer: it never becomes "no".
"""

import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum


class Answer(StrEnum):
    YES = "yes"
    NO = "no"
    # The installed version is not precise enough: 8.4, when only 8.4.0 to 8.4.4 are affected.
    PARTIAL = "partial"
    # It depends on another product, that is not searched for.
    CONDITION = "condition"
    # Older than the versions that are named, by an author who perhaps means all the older ones.
    OLDER = "older"
    # The text is not understood, or it is not a number of version.
    UNCLEAR = "unclear"
    # It would be "no" with the usual meaning of a text that has another one.
    LIKELY_NO = "likely no"
    # A sentence, or an author who does not know. It is a doubt like UNCLEAR, that a "no" of the NVD
    # can end, and it never weakens a "yes" of the NVD.
    UNSAID = "unsaid"
    # The author only names other systems, but another organization does not say so.
    ELSEWHERE = "elsewhere"
    # Fixed in its own branch, but inside a wider range of the same author.
    OVERLAP = "overlap"


YES, NO, PARTIAL, CONDITION, OLDER, UNCLEAR, LIKELY_NO, UNSAID, ELSEWHERE, OVERLAP = Answer


def any_of(answers):
    answers = set(answers)
    doubts = (PARTIAL, CONDITION, OLDER, UNCLEAR, ELSEWHERE, OVERLAP, UNSAID, LIKELY_NO)
    return next((one for one in (YES, *doubts) if one in answers), NO)


def all_of(answers):
    answers = set(answers)
    return next((one for one in (NO, UNCLEAR, OLDER, PARTIAL, CONDITION) if one in answers), YES)


# Versions

# After all the numbers: 1.2rc1, 1.1.1k, 1.2-anything. The hash of a commit is not a version.
_VERSION = re.compile(
    r"(?:v|go)?(\d{1,18}(?:\.\d{1,18}){0,9})(?!\.?\d)((?:[a-z]{1,5}\d{0,3})?(?:[-._~+][^\s,<>=|]{0,60})?)",
    re.I | re.ASCII,
)
_PRE = re.compile(r"(alpha|beta|a|b|rc)[.-]?(\d{0,9})", re.ASCII)
_PRE_ORDER = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "rc": 2}


@dataclass(frozen=True)
class Version:
    base: tuple
    suffix: str = ""
    # 8.4 as the tag of an image: any 8.4.x.
    is_partial: bool = False


def parse(text, is_partial=False):
    """Raise ValueError when it is not a version."""
    match = _VERSION.fullmatch(text.strip())
    if not match:
        raise ValueError("not a version")
    # What follows "+" never changes the order.
    suffix = match[2].partition("+")[0].lower().strip("-._~")
    return Version(tuple(map(int, match[1].split("."))), suffix, is_partial)


# Before the final version, from the first one: -preview.7, -SNAPSHOT, rc1-alpine. Only for `order`:
# the comparison with the CVEs knows fewer of them, and has a doubt about the others.
_EARLY_ORDER = ["dev", "nightly", "a", "alpha", "b", "beta", "m", "milestone", "ea", "pre"]
_EARLY_ORDER += ["preview", "c", "cr", "rc", "snapshot"]
# One letter needs its number: OpenSSL 1.1.1a comes after 1.1.1.
_EARLY = re.compile(
    r"(alpha|beta|cr|dev|ea|milestone|nightly|preview|pre|rc|snapshot)(?![a-z])|([abcm])(?=\d)"
)


def order(text):
    """To sort a list: 1.9 is before 1.10, and 1.10rc1 before 1.10. None: not a version.

    Never to say if a version is affected: some answers here are a convention, see `_position`.
    """
    try:
        found = parse(text)
    except ValueError:
        return None
    base = found.base
    while len(base) > 1 and not base[-1]:  # 1.10.0 is 1.10
        base = base[:-1]
    if early := _EARLY.match(found.suffix):
        place = _EARLY_ORDER.index(early[1] or early[2])
        return base, 0, ((True, place, ""), *_parts(found.suffix[early.end() :]))
    own = _parts(found.suffix)
    return base, 2 if own else 1, own


def _parts(text):
    parts = re.findall(r"\d+|[^\W\d_]+", text)
    return tuple((one.isdecimal(), int(one) if one.isdecimal() else 0, one) for one in parts)


def rank(text):
    """The same order, for a list that nobody sorted: what is not a version comes first."""
    known = order(text)
    return known is not None, known or (), text


# Words that make a range of what looks like one version: 2.4.41_and_earlier.
_RANGE_WORDS = {"and", "or", "all", "any", "prior", "earlier", "before", "older", "lower", "less"}
_RANGE_WORDS |= {"below", "under", "up", "to", "through", "until", "from", "since", "later"}
_RANGE_WORDS |= {"above", "newer", "higher", "greater", "after", "onwards", "x"}


_SECOND = re.compile(
    r"(~|_|\.\.+|-)((?:version|ver|v|go)\.?)?(\d{1,18}(?:\.\d{1,18})*)", re.I | re.ASCII
)


# Every dash of Unicode, and what looks like one: minus, bullet, superscript, soft hyphen…
_DASHES = {code: "-" for code in range(0x110000) if unicodedata.category(chr(code)) == "Pd"}
_DASHES |= dict.fromkeys((0xAD, 0x2043, 0x2053, 0x207B, 0x208B, 0x2212), "-")


def _is_end_of_range(base, separator, prefix, text):
    """2.4.0-2.4.41, 2.4-3.7.1, 2.4.0-2.9, 0-2.4 and v1-v3 are ranges.

    8.0.36-28.1 and 8.4.21-22 can be builds: see _may_be_a_range.
    """
    if prefix:
        return True
    if "." not in text:
        return False
    end = tuple(map(int, text.split(".")))
    if separator != "-" or len(end) == len(base):
        return True
    return end > base and (len(end) > len(base) or end[0] == base[0])


def published(text):
    """`parse` for a text of a CVE: what may be a range is not a version."""
    text = text.translate(_DASHES)
    found = parse(text)
    words = re.findall(r"[a-z]+", found.suffix)
    # 5.2.x is a branch: see _branch.
    if found.suffix == "x" or (len(found.suffix) > 1 and _RANGE_WORDS & set(words)):
        raise ValueError("a range")
    if any(_is_end_of_range(found.base, *second.groups()) for second in _SECOND.finditer(text)):
        raise ValueError("a range")
    return found


def _may_be_a_range(own, other):
    """8.0.36-28.1: a build, or up to 28.1? 2.4.0-41: a build, up to 2.4.41, or up to 41?

    True when the installed version is between the two numbers: the answer depends on it.
    """
    if not re.fullmatch(r"\d{1,18}(\.\d{1,18})*", other.suffix):
        return False
    end = tuple(map(int, other.suffix.split(".")))
    if end[0] >= 1000 > other.base[0]:
        return False  # the date of a build
    ends = [end] if len(end) > 1 else [end, other.base[:-1] + end]
    is_after = own.base[: len(other.base)] > other.base
    return is_after and any(own.base[: len(one)] <= one for one in ends)


def is_short(text):
    """An image tag such as 3.3 follows the last 3.3.x."""
    try:
        return len(parse(text).base) < 3
    except ValueError:
        return False


# Position of an installed version compared with another one.
_LOWER, _SAME, _HIGHER, _SAME_OR_HIGHER = "lower", "same", "higher", "same or higher"
_WITHIN = "within"  # 8.4.3, compared with 8.4
_UNKNOWN_PATCH = "unknown patch"  # 8.4, compared with 8.4.3


def _position(own, other):
    # A date or the start of a commit has no order with 8.4.21.
    if any(own.base) and any(other.base) and (own.base[0] < 1000) != (other.base[0] < 1000):
        return None
    size = min(len(own.base), len(other.base))
    if own.base[:size] != other.base[:size]:
        return _LOWER if own.base[:size] < other.base[:size] else _HIGHER
    is_early = other.suffix in ("", "0") or bool(_PRE.fullmatch(other.suffix))
    if any(own.base[size:]):
        return _WITHIN if is_early else None
    if len(own.base) < len(other.base) and own.suffix and not own.suffix.isdecimal():
        return None
    if any(other.base[size:]):
        return _UNKNOWN_PATCH
    if len(own.base) < len(other.base):
        return _SAME_OR_HIGHER if is_early else _UNKNOWN_PATCH
    position = _suffix_position(own.suffix, other.suffix)
    return _SAME_OR_HIGHER if own.is_partial and position == _SAME else position


def _suffix_position(own, other):
    """Of two versions with the same numbers. None: nobody knows."""
    if own == other:
        return _SAME
    if own.isdecimal() and other.isdecimal():
        return _LOWER if int(own) < int(other) else _HIGHER if int(own) > int(other) else _SAME
    if own.isdecimal() and not other:
        return _SAME  # 8.4.21-22 is a build of 8.4.21
    if not own and other == "0":
        return _HIGHER  # 1.27.0-0 comes before every 1.27.0
    first, second = _PRE.fullmatch(own), _PRE.fullmatch(other)
    if first and second:
        keys = [(_PRE_ORDER[item[1]], int(item[2] or 0)) for item in (first, second)]
        return _LOWER if keys[0] < keys[1] else _HIGHER if keys[0] > keys[1] else _SAME
    if "" in (own, other) and {own, other} & {"a", "b"}:
        return None  # 1.1.1a follows 1.1.1 for OpenSSL, but 1.2a comes before 1.2 for others
    if first and not other:
        return _LOWER
    if second and not own:
        return _HIGHER
    letters = [re.fullmatch("[a-z]?", item) for item in (own, other)]  # OpenSSL 1.1.1k
    if all(letters):
        return _LOWER if own < other else _HIGHER
    return None


def below(own, other, *, inclusive, is_exact):
    """`is_exact`: 8.4 is only 8.4.0. Authors also write it for the whole branch."""
    position = _position(own, other)
    if position == _WITHIN:
        return NO if not inclusive or _is_precise(other, is_exact) else UNCLEAR
    if position == _SAME_OR_HIGHER:
        return PARTIAL if inclusive else NO
    return _simple(position, {_LOWER: YES, _SAME: YES if inclusive else NO, _HIGHER: NO})


def _is_precise(other, is_exact):
    """5.2.0.1234 can be a build of 5.2.0, even when the NVD writes it."""
    return is_exact and len(other.base) < 3


def above(own, other, *, inclusive, is_exact):
    position = _position(own, other)
    if position == _WITHIN:
        return YES if is_exact or inclusive else UNCLEAR
    if position == _SAME_OR_HIGHER:
        return YES if inclusive else PARTIAL
    return _simple(position, {_LOWER: NO, _SAME: YES if inclusive else NO, _HIGHER: YES})


def same(own, other, *, is_exact):
    position = _position(own, other)
    if position == _WITHIN:
        return NO if _is_precise(other, is_exact) else UNCLEAR
    if position == _SAME_OR_HIGHER:
        return PARTIAL
    return _simple(position, {_LOWER: NO, _SAME: YES, _HIGHER: NO})


def _simple(position, answers):
    return PARTIAL if position == _UNKNOWN_PATCH else answers.get(position, UNCLEAR)


# Ranges


@dataclass(frozen=True)
class Range:
    """Texts of the bounds. Empty: no bound on this side."""

    start: str = ""
    end: str = ""
    includes_start: bool = True
    includes_end: bool = False
    only: str = ""  # a single version
    is_exact: bool = False
    # The versions named by the author are those that were tested, not all those affected.
    is_list: bool = False

    def __str__(self):
        if self.only:
            return self.only
        start = f"{'≥' if self.includes_start else '>'} {self.start}" if self.start else ""
        end = f"{'≤' if self.includes_end else '<'} {self.end}" if self.end else ""
        return ", ".join(filter(None, (start, end))) or "all versions"

    @property
    def fixed(self):
        is_known = self.end and not self.includes_end and not _branch(self.end)
        return self.end if is_known else ""

    def contains(self, own):
        answer = self._contains(own)
        if answer != NO or self.is_exact or not (last := self.only or self.end) or _branch(last):
            return answer
        return UNCLEAR if _may_be_a_range(own, published(last)) else NO

    def _contains(self, own):
        try:
            if self.only:
                return self._contains_only(own)
            if self.start and self.start == self.end and not self.is_exact:
                return self._contains_older(own)
            if self._is_empty():
                return UNCLEAR
            answers = [YES]
            if self.start:
                answers.append(self._is_after_start(own))
            if self.end:
                answers.append(self._is_before_end(own))
            return all_of(answers)
        except ValueError:
            return UNCLEAR

    def _is_empty(self):
        """From 3.0 to 2.0: these texts do not mean what they seem to."""
        if not self.end:
            return False
        end = _branch(self.end) or published(self.end).base
        if not any(end):
            return True
        if not self.start:
            return False
        if self.start == self.end:
            return not (self.includes_start and self.includes_end)
        start = _branch(self.start) or published(self.start).base
        # From 5.2.x to 5.2.0.
        if _branch(self.start) and start == end[: len(start)] and not any(end[len(start) :]):
            return not _branch(self.end)
        return start[: len(end)] > end

    def _contains_older(self, own):
        """ "From 1.4.2 to 1.4.2" is often written for "up to 1.4.2"."""
        end = published(self.end)
        if _position(own, end) == _WITHIN:
            return UNCLEAR
        answer = below(own, end, inclusive=self.includes_end, is_exact=False)
        is_end = self.includes_end and same(own, end, is_exact=False) == YES
        return OLDER if answer == YES and not is_end else answer

    def branch(self, size=2):
        """Numbers of the branch of the end, when every older version is in the range."""
        if self.only or self.start or not self.end or _branch(self.end):
            return None
        try:
            return published(self.end).base[:size]
        except ValueError:
            return None

    def _contains_only(self, own):
        if prefix := _branch(self.only):
            return all_of([_from(own, prefix), _until(own, prefix)])
        other = published(self.only)
        if other.suffix.isdecimal() and own.base[:-1] == other.base[:-1]:
            # 2.4.0-41 can be a build of 2.4.0, or every version up to 2.4.41.
            if other.base[-1] < own.base[-1] <= int(other.suffix):
                return UNCLEAR
        return same(own, other, is_exact=self.is_exact)

    def _is_after_start(self, own):
        if prefix := _branch(self.start):
            answer = _from(own, prefix)
            if self.includes_start or answer != YES:
                return answer
            # "> 5.2.x": after the branch, or after some version of it?
            return {YES: UNCLEAR, NO: YES}.get(_until(own, prefix), UNCLEAR)
        other, inclusive = published(self.start), self.includes_start
        return above(own, other, inclusive=inclusive, is_exact=self.is_exact)

    def _is_before_end(self, own):
        if prefix := _branch(self.end):
            answer = _until(own, prefix)
            # "< 4.*" is the whole branch 4, like "<= 4.*". "< 4.x" can stop before it.
            if self.includes_end or self.end.strip().endswith("*") or answer != YES:
                return answer
            return YES if _before(own, prefix) == YES else UNCLEAR
        other, inclusive = published(self.end), self.includes_end
        return below(own, other, inclusive=inclusive, is_exact=self.is_exact)

    def is_followed_by(self, own):
        """The installed version comes after the end of this range, which is known."""
        last = self.only or self.end
        if not last or _branch(last):
            return False
        inclusive, end = bool(self.end) and not self.includes_end, published(last)
        ends, size = [end], len(own.base)
        if len(end.base) > size > 1:
            # 9.0.0.30 can be written for 9.0.30.
            ends.append(Version((*end.base[: size - 1], end.base[-1])))
        return all(above(own, one, inclusive=inclusive, is_exact=False) == YES for one in ends)

    def last_branch(self):
        return published(self.only or self.end).base[:2]

    def branches(self):
        """Branches of its bounds. Raise ValueError when one is not a version."""
        bounds = filter(None, (self.start, self.end, self.only))
        return {_branch(text) or published(text).base[:2] for text in bounds}

    def is_after(self, own):
        """The installed version is older than some of the versions of this range."""
        last = self.only or self.end
        if not last:
            return self.contains(own) != YES
        if prefix := _branch(last):
            return _until(own, prefix) != NO
        return below(own, published(last), inclusive=True, is_exact=True) != NO


def _branch(text):
    """(8, 4) for 8.4.x and 8.4.*"""
    match = re.fullmatch(r"v?(\d{1,18}(?:\.\d{1,18}){0,8})\.[x*]", text.strip(), re.I | re.ASCII)
    return match and tuple(map(int, match[1].split(".")))


def _from(own, prefix):
    return above(own, Version(prefix), inclusive=True, is_exact=True)


def _before(own, prefix):
    return below(own, Version(prefix), inclusive=False, is_exact=True)


def _until(own, prefix):
    return _before(own, (*prefix[:-1], prefix[-1] + 1))


# Text written by the author of a CVE

# Longer texts are not understood: the end that would be cut can say "and later".
MAX_TEXT = 300
_NO_START = {"", "0", "*", "-", "n/a", "unspecified", "unknown"}
_ONE = r"(<=|>=|==|<|>|=)\s*([^\s,<>=|]+)"
_CONSTRAINTS = re.compile(rf"\s*{_ONE}(?:(?:\s*,\s*|\s+){_ONE})?\s*", re.ASCII)
_NUMBERS = r"\d{1,18}(?:\.\d{1,18}){1,9}"
_FROM_TO = re.compile(rf"\s*(?:v|go)?({_NUMBERS})\s*-\s*(?:v|go)?({_NUMBERS})\s*", re.I | re.ASCII)


# The only form with words that is read. With any other word, the text is not understood.
_AND_PRIOR = re.compile(rf"\s*({_NUMBERS})\s+and\s+(?:prior|earlier)\s*", re.I | re.ASCII)


def is_and_prior(text):
    return bool(_AND_PRIOR.fullmatch(_without_equal(text)))


def _without_equal(text):
    """`= 1.4.0` says the same thing as `1.4.0`."""
    return re.sub(r"^\s*==?(?![<>=])", "", text)


def read_text(text):
    """The Range of a few certain forms, None for any other text. Never a guess."""
    if len(text) > MAX_TEXT:
        return None
    text = _without_equal(text.translate(_DASHES))
    if text.strip() == "*":
        return Range()
    if match := _AND_PRIOR.fullmatch(text):
        return Range(end=match[1], includes_end=True)
    if match := _FROM_TO.fullmatch(text):
        # 8.4.21-22 is one version. 8.4.0-8.4.9 is a range: both have the same form.
        if match[1].count(".") == match[2].count("."):
            return Range(match[1], match[2], includes_end=True, is_list=True)
        return None
    if match := _CONSTRAINTS.fullmatch(text):
        found = {}
        for sign, version in (match.group(1, 2), match.group(3, 4)):
            if sign is None:
                continue
            if sign.strip("=") in ("", *found) or not re.match(r"(v|go)?\d", version, re.I):
                return None  # two lower bounds, a word, or a single version beside a bound
            found[sign.strip("=")] = (version, "=" in sign)
        start, includes_start = found.get(">", ("", True))
        end, includes_end = found.get("<", ("", False))
        return Range(start, end, includes_start, includes_end)
    if _branch(text):
        return Range(only=text.strip(), is_list=True)
    try:
        found = published(text)
    except ValueError:
        return None
    if len(found.base) < 3 and found.suffix.isdecimal():
        return None  # 7.0-9: every version from 7.0 to 9?
    return Range(only=text.strip(), is_list=True)


# Sentences: 9.0.0.M1 to 9.0.30, all versions prior to 6.15.0, 8.14.0 and 10.14.0…
_NUMBER = r"v?\d{1,18}(?:\.\d{1,18}){1,9}(?:[-.](?:M|RC|alpha|beta)\.?\d{0,3})?"
_START = r"v?\d{1,18}(?:\.\d{1,18}){0,8}(?:\.x)?"
_BEFORE = r"(?:before|prior\s+to|below)(?:\s+versions?)?"
_UP_TO = r"(?:up\s+to|to|through)"
_ALL = r"(?:all\s+)?(?:versions?\s+)?"
_BETWEEN = re.compile(
    rf"({_NUMBER}|{_START})\s+(?:({_BEFORE})|{_UP_TO})\s+({_NUMBER})", re.I | re.A
)
_OLDER = re.compile(rf"(?:({_BEFORE})|{_UP_TO})\s+({_NUMBER})", re.I | re.A)
_ALONE = re.compile(_NUMBER, re.I | re.A)


def without_name(text, names):
    """`Apache Tomcat 9 9.0.44`: the name of the product, then its branch, say nothing more."""
    if len(text) > MAX_TEXT:
        return text
    text = " ".join(text.translate(_DASHES).split())
    for name in sorted(filter(None, names), key=len, reverse=True):
        before = rf"({_ALL}(?:of\s+)?(?:(?:{_BEFORE}|{_UP_TO})\s+)?)"
        own = rf"{before}{re.escape(name)}\s+(?=v?\d|{_BEFORE})"
        text, number = re.subn(rf"^{own}", r"\1", text, count=1, flags=re.I | re.A)
        if number:
            break
    match = re.fullmatch(rf"(\d{{1,18}}(?:\.\d{{1,18}})?) (({_NUMBER})\b.*)", text, re.I | re.A)
    if match and match[3].startswith(f"{match[1]}."):
        return match[2]
    return text


def read_list(text):
    """`2.4.24, 2.4.25`: complete versions and nothing else, None for any other text."""
    if len(text) > MAX_TEXT:
        return None
    parts = re.split(r"\s*(?:,\s*(?:and\s+)?|\s+and\s+)", text.strip())
    is_list = len(parts) > 1 and all(re.fullmatch(r"\d{1,9}(?:\.\d{1,9}){2,4}", p) for p in parts)
    return parts if is_list else None


def read_sentence(text, names=()):
    """[(start, end, is the end affected?)] of a sentence, None when a word is not understood.

    The sentences are ambiguous: the caller never takes a "no" from them alone.
    """
    if len(text) > MAX_TEXT:
        return None
    text = re.sub(rf"^{_ALL}(?:of\s+)?", "", without_name(text, names), flags=re.I | re.A)
    found, is_list_of_ends = [], False
    for part in re.split(r"\s*(?:[,;]\s*(?:and\s+)?|\s+and\s+)", text.strip().rstrip(".")):
        if match := _BETWEEN.fullmatch(part):
            found.append((match[1], match[3], not match[2]))
            is_list_of_ends = False
        elif match := _OLDER.fullmatch(part):
            found.append(("", match[2], not match[1]))
            is_list_of_ends = bool(match[1])
        elif is_list_of_ends and _ALONE.fullmatch(part):
            found.append(("", part, False))  # one end for each branch
        else:
            return None
    return found


def read_fields(version, less_than, less_than_or_equal):
    """The Range of an entry with an end. None when it is not understood."""
    start = version.translate(_DASHES).strip()
    end = (less_than or less_than_or_equal).strip()
    if not end:
        return None
    start = "" if start.lower() in _NO_START else start
    end = "" if end == "*" else end
    for text in filter(None, (start, end)):
        try:
            _branch(text) or published(text)
        except ValueError:
            return None
    # "From 1.4.2 to 1.4.2" names one version. With "before", it is a limit.
    is_list = bool(start) and start == end and not less_than
    return Range(start, end, includes_end=not less_than, is_list=is_list)
