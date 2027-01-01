"""Pairs of versions, always the same, to compare the order with the real tools.

`rpm` is not installed where the tests run: its answers are recorded in data/rpm-order.txt. To
record them again, from the root of the project:

    python -m tests.version_pairs | docker run --rm -i --network none rockylinux/rockylinux:9 \\
        python3 -c "$(cat tests/data/rpm-order.py)" > tests/data/rpm-order.txt
"""

import random

SEED = 20261227
# Short pieces, with many zeros, tildes and empty parts: this is where the rules are special.
DEB = ["0", "00", "1", "01", "9", "10", "~", "~~", "~deb13u1", "~rc", "+", "+b1", "+deb13u1", "."]
DEB += [".0", ".1", "a", "b", "Z", "a0", "u1", "ubuntu"]
RPM = ["0", "00", "1", "01", "9", "10", "~", "~rc1", "^", "^git1", ".", "..", "_", "+", ".0", ".1"]
RPM += ["a", "b", "Z", "a0", ".el9", ".el9_2", ".el9_10"]


def _version(rng, pieces, revisions):
    def part(size):
        return "".join(rng.choices(pieces, k=rng.randint(0, size)))

    epoch = rng.choice(["", "", "", "0:", "1:"])
    return epoch + rng.choice("001") + part(3) + rng.choice(revisions(part))


def _pairs(pieces, revisions, number):
    rng = random.Random(SEED)  # noqa: S311
    for _ in range(number):
        first = _version(rng, pieces, revisions)
        if rng.random() < 0.5:
            yield first, _version(rng, pieces, revisions)
        else:  # nearly the same: a piece more at the end
            yield first, first + rng.choice(pieces)


def deb_pairs(number=4000):
    return list(_pairs(DEB, lambda part: ["", "-0", "-0" + part(2), "-1" + part(2)], number))


def rpm_pairs(number=6000):
    # A package always has a release.
    return list(_pairs(RPM, lambda part: ["-0", "-0" + part(2), "-1" + part(2)], number))


if __name__ == "__main__":
    for pair in rpm_pairs():
        print(*pair)
