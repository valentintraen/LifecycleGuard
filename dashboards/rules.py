"""What the dashboards count: pure functions. What is not known is counted, never left out."""

from datetime import timedelta

from lifecycle.state import State

LATE = timedelta(days=3)
RECENT = timedelta(hours=24)

# In the address of a filter.
STATES = {
    "ended": State.ENDED,
    "ending": State.ENDING,
    "unknown": State.UNKNOWN,
    "supported": State.SUPPORTED,
}

# CVSS: the bands of its specification. {address: (label, lowest score)}
SEVERITIES = {
    "critical": ("Critical", 9.0),
    "high": ("High", 7.0),
    "medium": ("Medium", 4.0),
    "low": ("Low", 0.1),
    "none": ("None", 0.0),
}


def severity(cvss):
    """Key of SEVERITIES, or "unknown" without any score: it is never "none"."""
    if cvss is None:
        return "unknown"
    return next(key for key, (_, lowest) in SEVERITIES.items() if cvss >= lowest)


def is_version(text, wanted):
    """8.4 selects 8.4 and 8.4.21, never 8.40: it stops at the end of a number. =8.4 is exact."""
    text, wanted = text.lower(), wanted.strip().lower()
    if wanted.startswith("="):
        return text == wanted[1:].strip()
    if not text.startswith(wanted):
        return False
    rest = text[len(wanted) :]
    return not (rest[:1].isdigit() and wanted[-1:].isdigit())


def may_be_version(text, wanted):
    """Not selected, but perhaps this version: `8.4` can be 8.4.21, and `latest` anything."""
    wanted = wanted.strip().removeprefix("=").strip()
    if not wanted or is_version(text, wanted):
        return False
    if not any(character.isdigit() for character in text) or is_version(wanted, text):
        return True
    # `r58` or `v8.4.1`, when 58 or 8.4 is asked for: another way to write it, perhaps.
    return wanted[0].isdigit() and not text[0].isdigit()


# Asked for by the license of the descriptions: see THIRD_PARTY.md.
CVE_TERMS = "https://www.cve.org/Legal/TermsOfUse"


def nvd_page(cve):
    """Public page of a CVE (CVE-14). Only the browser of the person opens it."""
    return f"https://nvd.nist.gov/vuln/detail/{cve}"


def action(field, fixed="", reason="", is_uncertain=False, is_unimportant=False):
    """What to do about an open CVE of a version. `field`: see exemptions.services.LABELS.

    `is_unimportant`: the distribution says so of a CVE that is known to be exploited.
    """
    if is_unimportant:
        advice = "The distribution considers it unimportant, but attackers use it."
        return f"{action(field, fixed, reason, is_uncertain)} {advice}"
    if field == "fixed":
        return f"Update the package: the fix is in {fixed}." if fixed else "Update the package."
    if field == "unfixed":
        return "The distribution did not publish a fix yet."
    if field == "undetermined":
        return "The distribution does not know yet if this version is affected."
    if field == "minor":
        return "Nothing urgent: the distribution considers it unimportant."
    fix = f"the fix is in {fixed}" if fixed else "the version with the fix is not determined"
    if is_uncertain:
        ported = "The supplier of this package is not certain: it may have ported the fix."
        reason = f"{reason} {ported}".strip()
    if field == "review":
        return f"Check by hand if this version is affected; {fix}. {reason}".strip()
    if fixed:
        return f"Install a version with the fix: {fix}. {reason}".strip()
    unknown = "The version with the fix is not determined: read the public page of the CVE."
    return f"{unknown} {reason}".strip()


INACTIVE = "This component is inactive: it is no longer searched for, and it may have changed."
UNIMPORTANT_UNKNOWN = (
    "The distribution considers some CVEs unimportant, without knowing if attackers use them."
)


def doubts(result):
    """Why a CVE that was not found can still be there: [sentence]. Empty: "none found" is true.

    `result`: a Summary of `vulns` or `matching`.
    """
    found = [result.reason] if result.reason else []
    is_compared = result.is_nvd and result.is_compared  # what is missing is then said below
    if not result.is_checked and not found and not is_compared:
        found.append("Not checked.")
    if result.is_nvd:
        found += [f"To decide: {result.to_decide}"] if result.to_decide else []
        found += [result.included] if result.included else []
        if result.unreadable:
            found.append(f"CVEs of the NVD that could not be read: {result.unreadable}.")
    else:
        if result.is_checked and result.is_partial:
            found.append("Some updates are missing from the public data of this system.")
    if result.is_old:
        found.append(f"The data of {result.dated_at:%Y-%m-%d} is old: it may have changed since.")
    return found


def server_state(states, is_known, is_undetermined=False):
    """State of a server from those of its versions: the first of STATES that it has (DSH-6).

    `is_known`: a collection succeeded. Without a version, nothing says that it is supported.
    `is_undetermined`: it could not tell if a component is installed, which counts as unknown.
    """
    if not is_known or not states:
        return State.UNKNOWN
    if is_undetermined:
        states = {*states, State.UNKNOWN}
    return next(state for state in STATES.values() if state in states)


def is_late(last_success, is_not_contacted, now):
    """Not collected with success for more than 3 days, or never (DSH-7).

    A server that answers but whose collection fails is late too: its versions are not up to date.
    """
    return not is_not_contacted and is_old(last_success, now)


def is_old(last_success, now):
    """What is displayed about this server may have changed, even if nobody expects better."""
    return last_success is None or now - last_success > LATE
