from datetime import UTC, datetime, timedelta

import pytest

from nvd.rules import belongs_to, has_gap, is_optional, missing, years

EVE = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
NEW_YEAR = datetime(2027, 1, 1, tzinfo=UTC)
OLD = {str(year) for year in range(2002, 2027)}


def test_the_list_of_the_years_follows_the_date():
    assert years(EVE) == sorted(OLD)
    assert years(NEW_YEAR) == [*sorted(OLD), "2027"]
    assert years(datetime(2041, 6, 1, tzinfo=UTC))[-1] == "2041"


def test_new_year():
    """2026 is needed on the last day; 2027 is not on the first one, nor during January."""
    assert not is_optional("2026", EVE)
    assert missing(OLD - {"2026"}, EVE) == ["2026"]
    assert missing(OLD, EVE) == missing(OLD, NEW_YEAR) == []
    assert is_optional("2027", NEW_YEAR) and not is_optional("2026", NEW_YEAR)
    assert missing(OLD - {"2026"}, NEW_YEAR) == ["2026"]
    assert missing(OLD, datetime(2027, 1, 31, 23, tzinfo=UTC)) == []
    assert missing(OLD, datetime(2027, 2, 1, tzinfo=UTC)) == ["2027"]


def test_gap():
    assert has_gap(None, EVE)
    assert not has_gap(EVE - timedelta(days=7), EVE)
    assert has_gap(EVE - timedelta(days=7, seconds=1), EVE)


@pytest.mark.parametrize(
    ("cve", "name", "expected"),
    [
        ("CVE-2024-0001", "2024", True),
        ("CVE-2023-0001", "2024", False),
        ("CVE-1999-0001", "2002", True),
        ("CVE-2003-0001", "2002", False),
        ("CVE-1999-0001", "modified", True),
    ],
)
def test_file_of_a_cve(cve, name, expected):
    assert belongs_to(cve, name) == expected
