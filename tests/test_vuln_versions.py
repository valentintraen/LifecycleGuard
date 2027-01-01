"""Order of versions, compared with the tools of the distributions when they are available."""

import itertools
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from vulns.versions import deb_key, rpm_key

from .version_pairs import deb_pairs, rpm_pairs

# In increasing order.
DEB = ["1.0~~", "1.0~rc1-1", "1.0", "1.0-0.1", "1.0-1", "1.0-1+b1", "1.0-1+deb12u1"]
DEB += ["1.0-1+deb12u10", "1.0a-1", "1.0+really0.9-1", "1.0.1-1", "1.9-1", "1.10-1"]
DEB += ["1.10-1.1", "1:0.1-1", "2:0-1"]
RPM = ["1.0~rc1-1", "1.0-1", "1.0-1.el9", "1.0-1.el9_2", "1.0-2.el9", "1.0-10.el9", "1.0^git1-1"]
RPM += ["1.0a-1", "1.0.1-1", "1.10-1", "1:0.1-1"]


@pytest.mark.parametrize(("key", "ordered"), [(deb_key, DEB), (rpm_key, RPM)])
def test_order(key, ordered):
    assert sorted(reversed(ordered), key=key) == ordered
    for first, second in itertools.pairwise(ordered):
        assert key(first) < key(second)


@pytest.mark.parametrize(
    ("key", "first", "second"),
    [
        (deb_key, "1.0", "0:1.0"),
        (deb_key, "1.0", "1.0-0"),
        (deb_key, "1.0-1", "1.00-1"),
        (deb_key, "1.0", "1.0-00"),
        (rpm_key, "1.0-1", "0:1.0-1"),
        (rpm_key, "1.0-1.el9", "1_0-01.el9"),
    ],
)
def test_equal(key, first, second):
    assert key(first) == key(second)


@pytest.mark.parametrize("key", [deb_key, rpm_key])
@pytest.mark.parametrize("text", ["", "a b", "x:1", ":1", "1:", "1\n", "é", "1;id", "9" * 300])
def test_not_a_version(key, text):
    with pytest.raises(ValueError, match="not a version"):
        key(text)


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("3.5.1-0~deb13u1", "3.5.1-0"),
        ("3.5.1-0~deb13u1", "3.5.1"),
        ("3.5.1-0", "3.5.1-0+deb13u1"),
        ("3.5.1-0", "3.5.1-0.1"),
        ("0~20260101-1", "0-1"),
        ("0~rc1", "0"),
    ],
)
def test_zero_before_a_tilde(lower, higher):
    assert deb_key(lower) < deb_key(higher)


def sign(key, first, second):
    first, second = key(first), key(second)
    return "<" if first < second else ">" if first > second else "="


@pytest.mark.skipif(not shutil.which("dpkg"), reason="dpkg is not installed")
def test_same_order_as_dpkg():
    names = {"<": "lt", "=": "eq", ">": "gt"}

    def is_right(pair):
        first, second = pair
        command = ["dpkg", "--compare-versions", first, names[sign(deb_key, *pair)], second]
        return subprocess.run(command, stderr=subprocess.DEVNULL).returncode == 0

    pairs = [*itertools.combinations(DEB, 2), *deb_pairs()]
    with ThreadPoolExecutor(8) as pool:
        wrong = [
            pair for pair, right in zip(pairs, pool.map(is_right, pairs), strict=True) if not right
        ]
    assert not wrong


def test_same_order_as_rpm():
    lines = (Path(__file__).parent / "data/rpm-order.txt").read_text().splitlines()
    recorded = [line.split() for line in lines]
    assert [(first, second) for first, _, second in recorded] == rpm_pairs()
    assert {answer for _, answer, _ in recorded} == {"<", "=", ">"}
    wrong = [line for line in recorded if sign(rpm_key, line[0], line[2]) != line[1]]
    assert not wrong
