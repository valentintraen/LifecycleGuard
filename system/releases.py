"""Versions published on GitHub: names, order, and the answer of the site. Nothing is contacted."""

import json
import re

HOST = "api.github.com"
# The official one, the same as in deploy/update.sh. Never a setting: whoever changed it could
# announce a version that is not one.
REPOSITORY = "valentintraen/LifecycleGuard"
# Every tag that starts with v, without pages.
PATH = f"/repos/{REPOSITORY}/git/matching-refs/tags/v"
HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
MAX_BYTES = 2 * 1024**2
# The name of a tag, and what pyproject.toml has: v1.0.0-rc2 and 1.0.0rc2.
_VERSION = re.compile(r"v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-?rc(\d{1,5}))?", re.ASCII)


class ReleaseError(Exception):
    """The message can be displayed."""


def key(version):
    """What sorts the versions: 1.0.0-rc2 comes before 1.0.0. None if it is not a version."""
    found = _VERSION.fullmatch(version)
    if not found:
        return None
    *numbers, candidate = found.groups()
    return (*map(int, numbers), candidate is None, int(candidate or 0))


def parse(body):
    """Names of the versions of an answer, the most recent first. The other tags are ignored."""
    try:
        names = [row["ref"].removeprefix("refs/tags/") for row in json.loads(body)]
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise ReleaseError("The answer of GitHub is not understood.") from None
    found = sorted({name for name in names if name.startswith("v") and key(name)}, key=key)
    if not found:
        raise ReleaseError("No published version was found.")
    return found[:-51:-1]


def newer(versions, installed):
    """The most recent version after the installed one, "", or None if nobody can tell.

    A candidate, such as 1.1.0-rc1, is only told to those who already have one.
    """
    current = key(installed)
    if current is None:
        return None
    is_final = current[3]
    later = [
        name
        for name in versions
        if (own := key(name)) and own > current and (own[3] or not is_final)
    ]
    return max(later, key=key, default="")
