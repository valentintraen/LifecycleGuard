from datetime import UTC, datetime, timedelta

import pytest

from accounts.roles import (
    LOCK_DURATION,
    Role,
    after_failure,
    changed_fields,
    is_locked,
    role_allows,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_roles_are_hierarchical():
    order = [Role.VIEWER, Role.MANAGER, Role.ADMIN]
    for i, role in enumerate(order):
        assert [role_allows(role, required) for required in order] == [j <= i for j in range(3)]


@pytest.mark.parametrize("role", ["", None, "root"])
def test_unrecognized_role_allows_nothing(role):
    assert not role_allows(role, Role.VIEWER)


def test_fifth_failure_locks():
    assert after_failure(3, NOW) == (4, None)
    assert after_failure(4, NOW) == (0, NOW + timedelta(minutes=15))


def test_lock_boundary():
    end = NOW + LOCK_DURATION
    assert is_locked(end, end - timedelta(seconds=1))
    assert not is_locked(end, end)
    assert not is_locked(None, NOW)


def test_changed_fields():
    assert changed_fields({"a": 1, "b": 2}, {"a": 1, "b": 3}) == {"b": [2, 3]}
