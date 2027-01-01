"""Business rules on accounts: pure functions, without database access."""

from datetime import timedelta

from django.db import models

MAX_FAILURES = 5
LOCK_DURATION = timedelta(minutes=15)


class Role(models.TextChoices):
    VIEWER = "viewer", "Viewer"
    MANAGER = "manager", "Manager"
    ADMIN = "admin", "Admin"


_RANK = {Role.VIEWER: 1, Role.MANAGER: 2, Role.ADMIN: 3}


def role_allows(role, required):
    """Roles are hierarchical. An unrecognized role allows nothing."""
    return _RANK.get(role, 0) >= _RANK[required]


def is_locked(locked_until, now):
    return locked_until is not None and now < locked_until


def after_failure(failures, now):
    """Return the new failure count and the end of the lock, if this failure causes one."""
    failures += 1
    if failures >= MAX_FAILURES:
        return 0, now + LOCK_DURATION
    return failures, None


def changed_fields(before, after):
    return {name: [before[name], after[name]] for name in after if before[name] != after[name]}
