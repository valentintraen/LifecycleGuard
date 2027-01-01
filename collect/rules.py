"""What a collection changes: pure functions."""

from dataclasses import dataclass, field, replace

from catalog.detection import State

# From this number, commands that say nothing are a problem of the server, not of a software.
MANY = 3


@dataclass(frozen=True)
class Outcome:
    """Everything known about a component on a server.

    With a reason, something could not be determined: nothing can be said to have disappeared.
    """

    found: tuple = ()  # (origin, Found)
    reason: str = ""
    # Not reported because of another component: that does not say that it is absent.
    is_hidden: bool = False
    # Another component, that is unknown, may be the one that was found.
    is_doubtful: bool = False
    # The origins whose detectors all answered.
    concluded: frozenset = field(default=frozenset(), compare=False)
    failed: frozenset = field(default=frozenset(), compare=False)  # the other origins
    causes: frozenset = field(default=frozenset(), compare=False)  # see Detection.cause
    has_clue: bool = field(default=True, compare=False)  # something suggests that it is there


def outcome(results):
    """From the (origin, Detection) of every detector of a component."""
    if not results:
        return Outcome(reason="This component has no detector.")
    found = [(origin, item) for origin, detection in results for item in detection.found]
    reasons = [detection.reason for _, detection in results if detection.state == State.UNKNOWN]
    failures = [detection for _, detection in results if detection.state == State.UNKNOWN]
    failed = frozenset(origin for origin, row in results if row.state == State.UNKNOWN)
    return Outcome(
        tuple(found),
        " ".join(dict.fromkeys(reasons)),
        concluded=frozenset({origin for origin, _ in results} - failed),
        failed=failed,
        causes=frozenset(row.cause for row in failures if row.cause),
        has_clue=bool(found) or any(row.has_clue or not row.cause for row in failures),
    )


def mute(outcomes):
    """Components with a command that said nothing."""
    return {key for key, own in outcomes.items() if "mute" in own.causes}


def problem(outcomes, former, known, is_reliable):
    """Why the server itself seems to have a problem, or "". Nothing is then set aside (COL-9).

    `former`: the components that were mute the last time that all was normal, or None.
    `known`: those that have an open installation.
    """
    if not is_reliable:
        return "The packages of this server could not be read."
    asked = [own for own in outcomes.values() if "command" in own.failed | own.concluded]
    # A silent command whose software was clearly not found is not a failure of the server.
    failed = sum("command" in own.failed and own.has_clue for own in asked)
    if failed >= MANY and failed * 2 >= len(asked):
        return "At least half of the commands failed."
    if former is not None and len(mute(outcomes) - former) >= MANY:
        return "Several commands became silent at once."
    lost = [key for key in known if key in outcomes and outcomes[key].reason]
    if sum(not outcomes[key].found for key in lost) >= MANY:
        return "Several installed components could not be determined at once."
    return ""


def is_aside(own, is_seen):
    """Unknown, but never seen on this server, and without anything that suggests it (COL-9)."""
    return bool(own.reason) and not (own.found or own.has_clue or is_seen)


def without_ignored(outcomes, ignored_if_present):
    """`ignored_if_present` gives, for a component, the one that hides it."""
    kept = {}
    for component, own in outcomes.items():
        other = outcomes.get(ignored_if_present.get(component))
        if other and other.found:
            own = Outcome(is_hidden=bool(own.found or own.reason))
        elif other and other.reason and own.found:
            # What was found is kept: a doubt must not hide its CVEs.
            reasons = f"It may have to be ignored. {other.reason}", own.reason
            reason = " ".join(filter(None, reasons))
            own = replace(own, reason=reason, is_doubtful=True)
        kept[component] = own
    return kept


@dataclass(frozen=True)
class Changes:
    seen: dict  # known key: Found
    opened: dict  # new key: Found
    closed: set  # known keys


def changes(known, own):
    """Compare the (origin, full version) keys of open installations with an outcome."""
    found = {}
    for origin, item in own.found:
        key = (origin, item.full_version)
        first = found.setdefault(key, item)
        # Two packages of the same version, from two places: nobody is known to maintain both.
        if (first.provider, first.repository) != (item.provider, item.repository):
            first = found[key] = replace(first, provider="", repository="")
        if (first.source, first.source_version) != (item.source, item.source_version):
            found[key] = replace(first, source="", source_version="")
    # Another version from the same place, whose detectors all answered: this one was replaced.
    replaced = {origin for origin, _ in found if origin in own.concluded}
    gone = {key for key in set(known) - set(found) if not own.reason or key[0] in replaced}
    return Changes(
        seen={key: item for key, item in found.items() if key in known},
        opened={key: item for key, item in found.items() if key not in known},
        closed=gone,
    )
