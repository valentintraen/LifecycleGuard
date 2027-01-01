"""Link the running kernel to its package: pure functions.

The installed package can be newer than the kernel that is running, until the next restart. Without
a certain link, the kernel is not compared: it must never look free of vulnerabilities.
"""

import re
from dataclasses import replace

COMMAND = "uname -r; uname -v"
# Asked with the names of the detectors, to know who provides the kernel.
PACKAGES = ("linux-image-[0-9]*",)
_DEBIAN_VERSION = re.compile(r"(?:^| )Debian (\S+) \(")


def is_kernel_command(target):
    return re.match(r"uname\b", target.strip()) is not None


def running_package(text, packages, manager):
    """The package of the running kernel, or None. `text` is printed by COMMAND."""
    lines = text.splitlines()
    if len(lines) != 2:
        return None
    release, details = (line.strip() for line in lines)
    if manager == "dpkg":
        version = _DEBIAN_VERSION.search(details)
        names = {f"linux-image-{release}", f"linux-image-{release}-unsigned"}
        found = [
            package
            for package in packages
            if package.name in names
            and version
            and package.full_version == version[1]
            and package.provider == "distribution"
            and (package.source == "linux" or package.source.startswith("linux-signed-"))
        ]
        source = "linux"
    else:
        full_version = release.rpartition(".")[0]  # without the architecture
        found = [
            package
            for package in packages
            if package.name == "kernel-core" and package.full_version == full_version
        ]
        source = "kernel"
    if len(found) != 1:
        return None
    # The signed image has its own source package, but the same version as `linux`.
    return replace(found[0], source=source, source_version=found[0].full_version)


def link(item, package):
    """`item` was found by the detector of the kernel."""
    if package is None or not package.full_version.startswith(item.version):
        return item
    return replace(
        item,
        source=package.source,
        source_version=package.source_version,
        provider=package.provider,
        repository=package.repository,
    )
