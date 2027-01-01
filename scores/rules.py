"""Priority of a CVE (CVE-4): pure functions."""

from dataclasses import dataclass
from datetime import timedelta
from decimal import ROUND_DOWN, Decimal

WARNING_AGE = timedelta(days=7)
MAX_AGE = timedelta(days=30)

NVD = "nvd@nist.gov"  # how the NVD signs its own scores
URGENT = 1
LABELS = {1: "P1 urgent", 2: "P2 high", 3: "P3 medium", None: "Not scored", 4: "P4 low"}
# Read in this order. What is not known comes before what is known to be low.
ORDER = {level: position for position, level in enumerate(LABELS)}


@dataclass(frozen=True)
class Priority:
    level: int | None  # None: not scored, which is never low
    epss: float | None = None
    percentile: float | None = None
    cvss: float | None = None
    is_unreadable: bool = False  # what the NVD publishes: CVSS is then not known
    is_old: bool = False  # `epss` is too old to say that the CVE is low
    cvss_version: str = ""

    @property
    def label(self):
        return LABELS[self.level]

    @property
    def tone(self):
        """Class of its color, always beside its label."""
        return f"p{self.level}" if self.level else "unscored"

    @property
    def is_cvss_2(self):
        """Its score comes from an old method: nobody published another one."""
        return is_cvss_2(self.cvss_version)

    @property
    def is_urgent(self):
        return self.level == URGENT

    @property
    def text(self):
        """In one line, where the scores are not displayed."""
        return (
            f"{self.label} (its CVSS score could not be read)" if self.is_unreadable else self.label
        )

    @property
    def order(self):
        return ORDER[self.level]

    @property
    def epss_text(self):
        return percent(self.epss)

    @property
    def percentile_text(self):
        return percent(self.percentile)


NOT_SCORED = Priority(None)


def percent(value):
    """Rounded down: 9.996% is not displayed as 10%, which would be another priority."""
    exact = Decimal(str(value)) * 100
    return f"{exact.quantize(Decimal('0.01'), ROUND_DOWN).normalize():f}%"


def level_of(epss, percentile, cvss):
    """The first row that matches. CVSS is only used without EPSS."""
    if epss is not None:
        if epss >= 0.10:
            return URGENT
        return 2 if percentile >= 0.95 else 3 if percentile >= 0.80 else 4
    if cvss is None:
        return None
    return 2 if cvss >= 9 else 3 if cvss >= 7 else 4


# The same rows, for a person.
EXPLANATION = [
    (Priority(1), "Known to be exploited, whatever its scores. Or EPSS of 10% or more."),
    (Priority(2), "Percentile of EPSS of 95% or more. Without EPSS: CVSS of 9 or more."),
    (Priority(3), "Percentile of EPSS of 80% or more. Without EPSS: CVSS of 7 or more."),
    (Priority(4), "Every other CVE that has a score."),
    (NOT_SCORED, "Neither EPSS nor CVSS is known: it can be serious."),
]


def is_cvss_2(version):
    return version.startswith(("1", "2"))


def _current(scores):
    """Versions 3 and 4 of CVSS. The second one is only read when there is nothing else."""
    recent = [score for score in scores if not is_cvss_2(score["version"])]
    return recent or scores


def by_source(scores):
    """(scores of the NVD, scores of the others)"""
    own = [score for score in scores if score["source"] == NVD]
    return _current(own), _current([score for score in scores if score["source"] != NVD])


def counted(scores):
    """The score that decides (CVE-11), or None.

    The highest one of the NVD, or of the others without it. The version 2 never comes before the
    versions 3 and 4, whoever gives them.
    """

    def place(score):
        return is_cvss_2(score["version"]), score["source"] != NVD, -score["score"]

    return min(scores, key=place, default=None)


def priority(epss, scores, is_expired=False, is_exploited=None):
    """`epss`: (score, percentile) or None.

    `scores`: those of CVSS, or None when they could not be read. See `counted`.
    `is_expired`: the scores of EPSS are too old to say that a CVE is low.
    `is_exploited`: attackers use it, so no score can make it less than urgent. None: not known, and
    nothing changes.
    """
    score, percentile = epss or (None, None)
    chosen = counted(scores or [])
    cvss, version = (chosen["score"], chosen["version"]) if chosen else (None, "")
    level = level_of(score, percentile, cvss)
    if epss and is_expired:
        alone = level_of(None, None, cvss)
        level = alone if level == 4 else min(level, alone, key=ORDER.get)
    if is_exploited:
        level = URGENT
    is_old = bool(epss and is_expired)
    return Priority(level, score, percentile, cvss, scores is None, is_old, version)
