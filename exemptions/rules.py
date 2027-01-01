"""CVEs marked as not concerned: pure functions. In doubt, the CVE is displayed as open."""

from dataclasses import dataclass

from catalog.kernel import is_kernel_command
from matching.installed import is_concerned
from vulns.rules import key_of

NVD = "NVD"
# (vendor, products) of the NVD. Another system can also give its version with `uname`, but nobody
# ports fixes to it.
LINUX = ("linux", ("", "linux_kernel"))
# Displayed wherever a number of CVEs is: they are never left out silently.
APART = "CVEs of a kernel without a known package are counted apart, not with the open ones."
MAX_CVES = 50


@dataclass(frozen=True)
class Target:
    """What a mark is valid for, and nothing else."""

    component_id: int
    source: str  # NVD, or the release of the distribution, such as `debian:trixie`
    package: str  # of the distribution
    origin: str
    version: str  # complete, with the revision of the package


def target_of(release, row):
    """The Target of an installation, or None when its CVEs are not compared."""
    if key := key_of(release, row)[0]:
        source, package = release, key.package
    elif is_concerned(release, row):
        source, package = NVD, ""
    else:
        return None
    return Target(row.component_id, source, package, row.origin, row.full_version)


def may_still_be(target, release, row):
    """False only when this installation is certainly not the target: a doubt ends no mark."""
    own = (row.component_id, row.origin, row.full_version)
    if own != (target.component_id, target.origin, target.version):
        return False
    found = target_of(release, row)
    if target.source == NVD or (found and found.source != NVD):
        return found == target
    return row.provider != "other" and release in ("", target.source)


def covers(tags, own):
    """Does a mark of an author with these tags concern a server? None: an admin, everywhere."""
    return tags is None or not set(tags).isdisjoint(own)


def question(before, now, was_exploited, is_exploited, was_urgent, is_urgent):
    """Why a new decision is needed, or "".

    `before` and `now`: result of the comparison, compared by its value: the same result found
    again by new rules changes nothing. None when the CVE is not found now: nothing is hidden.
    `was_exploited` and `is_exploited` are None when it is not known.
    `was_urgent` and `is_urgent`: P1. No other change of priority needs a new decision. A CVE known
    to be exploited at the decision needs none either: the person knew what matters most.
    """
    if now is None:
        return ""
    if is_exploited and not was_exploited:
        return "The CVE became known to be exploited since the decision."
    if is_urgent and not was_urgent and not was_exploited:
        return "The CVE became P1 urgent since the decision."
    if now != before:
        return "The result changed since the decision."
    return ""


def refusal(cves, exploited):
    """Why these CVEs cannot be marked together, or ""."""
    if not cves:
        return "Select at least one CVE."
    if len(cves) > MAX_CVES:
        return f"Select at most {MAX_CVES} CVEs."
    if len(cves) > 1 and any(cve in exploited for cve in cves):
        return "A CVE known to be exploited must be marked alone."
    return ""


def source_label(source):
    return source.replace(":", " ")


def is_minor(is_unimportant, is_exploited):
    """Is a CVE left out of the numbers because its distribution considers it unimportant?

    Never one that attackers use: it stays open, P1 and told, with this opinion beside it.
    """
    return bool(is_unimportant) and not is_exploited


# Kernel without a known package


def is_unlinked_kernel(row):
    """A distribution ports the fixes, but the NVD only knows the version of the project.

    Compared with it, a kernel has thousands of CVEs that are perhaps fixed. `row`: an installation.
    """
    return row.origin == "command" and not row.source_package and is_kernel_command(row.name)


def is_apart(priority, is_exploited):
    """Which CVEs of such a kernel are counted apart. In doubt, they stay in the numbers.

    Those that attackers use, and the urgent ones, are always counted and told. So are those whose
    use, or whose EPSS score, is not known: CVSS alone never says that a CVE is P1. An EPSS score
    that is too old proves nothing either.
    """
    is_known = priority.epss is not None and not priority.is_old and not priority.is_unreadable
    return is_exploited is False and is_known and not priority.is_urgent
