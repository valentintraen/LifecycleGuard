# Runs in a container: adds the answer of the real rpm to each pair of versions.
import sys

import rpm


def split(version):
    epoch, colon, rest = version.partition(":")
    if not colon:
        epoch, rest = "0", version
    return (epoch, *rest.split("-"))


for line in sys.stdin:
    first, second = line.split()
    print(first, "=><"[rpm.labelCompare(split(first), split(second))], second)
