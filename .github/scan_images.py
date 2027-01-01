"""What the CI says about the CVEs that Grype finds in the images.

A critical or high CVE stops the CI, unless its publisher says that there is no fix, or an exception
of image-cves.toml has a reason and an end date. What is not known, a severity or a fix, stops it
too. The others are displayed or counted, and so is what Grype cannot read. Only the standard
library: the machine of the CI has no other.
"""

import datetime
import json
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

NOT_URGENT = {"Medium", "Low", "Negligible"}  # any other word is urgent, "Unknown" too
NO_FIX = {"not-fixed", "wont-fix"}
LONGEST = datetime.timedelta(days=120)


@dataclass(frozen=True)
class Finding:
    image: str
    cve: str
    severity: str
    package: str
    version: str
    state: str  # "fixed", one of NO_FIX, or anything else: nobody said if a fix exists
    fixed_in: str = ""

    def __str__(self):
        fix = "nobody says if a fix exists"
        if self.state == "fixed":
            fix = f"fixed in {self.fixed_in}"
        elif self.state in NO_FIX:
            fix = "no fix yet, according to its publisher"
        return f"{self.severity:8} {self.cve:18} {self.package} {self.version}: {fix}"

    @property
    def is_urgent(self):
        return self.severity not in NOT_URGENT


def exceptions(text, today):
    """{(image, cve, package): (reason, until)}. Raise ValueError when one is not complete."""
    found = {}
    for item in tomllib.loads(text).get("exception", []):
        if set(item) != {"image", "packages", "cves", "reason", "until"}:
            raise ValueError(f"image, packages, cves, reason and until are expected: {item}")
        if not isinstance(item["until"], datetime.date) or len(item["reason"].strip()) < 20:
            raise ValueError(f"A date and a real reason are expected: {item}")
        if item["until"] > today + LONGEST:
            raise ValueError(f"An exception lasts {LONGEST.days} days at most: {item['until']}")
        for cve in item["cves"]:
            for package in item["packages"]:
                if (item["image"], cve, package) in found:
                    raise ValueError(f"One exception is expected for {cve} in {package}.")
                found[item["image"], cve, package] = item["reason"], item["until"]
    return found


def not_analyzed(text):
    """{image: [text]} of the programs that Grype does not recognize: their CVEs are unknown."""
    found = {}
    for item in tomllib.loads(text).get("not_analyzed", []):
        if set(item) != {"image", "program", "reason"}:
            raise ValueError(f"image, program and reason are expected: {item}")
        found.setdefault(item["image"], []).append(f"{item['program']}: {item['reason']}")
    return found


def findings(image, report):
    """[Finding] of a report of Grype. Raise ValueError if it says nothing about this image."""
    if not (report.get("distro") or {}).get("name") or "matches" not in report:
        raise ValueError(f"Grype did not recognize {image}: its CVEs are not known.")
    # `distro-eol`, the only one of Grype 0.124: its CVEs are no longer published. Any other one
    # would say that something is not known.
    if alerts := {
        str(alert.get("type"))
        for row in report.get("alertsByPackage") or []
        for alert in row.get("alerts") or []
    }:
        raise ValueError(f"The CVEs of {image} are not all known: {', '.join(sorted(alerts))}.")
    found = set()
    for match in report["matches"]:
        row, artifact = match["vulnerability"], match["artifact"]
        # The name of the CVE, rather than the one of the database of a language.
        names = [row["id"], *(other["id"] for other in match.get("relatedVulnerabilities") or ())]
        name = next((name for name in names if name.startswith("CVE-")), names[0])
        fix = row.get("fix") or {}
        found.add(
            Finding(
                *(image, name, row["severity"], artifact["name"], artifact["version"]),
                *(fix.get("state") or "unknown", ", ".join(fix.get("versions") or ["?"])),
            )
        )
    order = {"Critical": 0, "High": 1}
    return sorted(found, key=lambda item: (order.get(item.severity, 2), item.cve, item.package))


def judge(found, accepted, today):
    """({finding: reason} accepted, [refused], [exceptions that no longer serve])"""
    excused, refused, used = {}, [], set()
    for item in found:
        if not item.is_urgent or item.state in NO_FIX:
            continue
        key = item.image, item.cve, item.package
        reason, until = accepted.get(key, ("", None))
        used.add(key)
        if until and until >= today:
            excused[item] = f"{reason} (until {until})"
        else:
            refused.append(item)
    return excused, refused, sorted(set(accepted) - used)


def main(path, *arguments):
    today, found = datetime.datetime.now(datetime.UTC).date(), []
    text = Path(path).read_text()
    accepted, unread = exceptions(text, today), not_analyzed(text)
    for argument in arguments:
        image, _, file = argument.rpartition("=")
        name = image.partition("@")[0].partition(":")[0]
        rows = findings(name, json.loads(Path(file).read_text()))
        found += rows
        print(f"\n== {image}")
        for (severity, state), number in sorted(
            Counter((r.severity, r.state) for r in rows).items()
        ):
            print(f"{number:4} {severity}, {state}")
        for program in unread.get(name, []):
            print(f"     NOT ANALYZED, its CVEs are unknown: {program}")
    excused, refused, unused = judge(found, accepted, today)
    waiting = [item for item in found if item.is_urgent and item.state in NO_FIX]
    print(f"\nCritical, high or not rated, without a fix yet: {len(waiting)}")
    for item in waiting:
        print(f"  {item.image}: {item}")
    print(f"\nAccepted until a date: {len(excused)}")
    for item, reason in excused.items():
        print(f"  {item.image}: {item}\n    {reason}")
    if unused:
        print("\nExceptions that no longer serve, to remove:")
        for key in unused:
            print("  " + " ".join(key))
    print(f"\nTo treat now, a fix exists or nobody knows: {len(refused)}")
    for item in refused:
        print(f"  {item.image}: {item}")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
