"""Origin of the packages. The servers, repositories and names are fictional."""

import subprocess

import pytest

from catalog.origins import APT_SOURCES, Provider, apt_command, apt_providers, rpm_providers
from catalog.packages import parse_dpkg

DEBIAN = {"ID": "debian", "VERSION_CODENAME": "trixie"}
UBUNTU = {"ID": "ubuntu", "VERSION_CODENAME": "noble"}


def source(host, suite, component="main"):
    return f"http://{host}/apt {suite}/{component} amd64 Packages"


def sources(*items):
    """(source, release) as in `apt-cache policy`."""
    text = "Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n"
    for name, release in items:
        text += f" 500 {name}\n     release {release}\n     origin mirror.example.com\n"
    return text + "Pinned packages:\n"


def table(name, installed, *versions):
    text = f"{name}:\n  Installed: {installed}\n  Candidate: {installed}\n  Version table:\n"
    for version, *names in versions:
        mark = " *** " if version == installed else "     "
        text += f"{mark}{version} 500\n" + "".join(f"        500 {item}\n" for item in names)
        if version == installed:
            text += "        100 /var/lib/dpkg/status\n"
    return text


MAIN = source("mirror.example.com", "trixie")
SECURITY = source("mirror.example.com", "trixie-security")
BACKPORTS = source("mirror.example.com", "trixie-backports")
CONTRIB = source("mirror.example.com", "trixie", "contrib")
NEXT = source("mirror.example.com", "forky")
VENDOR = source("vendor.example.com", "trixie")
SILENT = source("silent.example.com", "./")
UNIVERSE = source("mirror.example.com", "noble", "universe")
NOBLE = source("mirror.example.com", "noble")
ESM = source("esm.example.com", "noble-apps-security")
FILES = sources(
    (MAIN, "v=13.8,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64"),
    (SECURITY, "v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main"),
    (BACKPORTS, "o=Debian Backports,a=stable-backports,n=trixie-backports,c=main,b=amd64"),
    (CONTRIB, "v=13.8,o=Debian,a=stable,n=trixie,l=Debian,c=contrib,b=amd64"),
    (NEXT, "o=Debian,a=testing,n=forky,l=Debian,c=main,b=amd64"),
    (VENDOR, "o=Vendor, Inc.,a=trixie,n=trixie,l=Vendor,c=main,b=amd64"),
    (SILENT, "c="),
    (UNIVERSE, "v=24.04,o=Ubuntu,a=noble,n=noble,l=Ubuntu,c=universe,b=amd64"),
    (NOBLE, "v=24.04,o=Ubuntu,a=noble,n=noble,l=Ubuntu,c=main,b=amd64"),
    (ESM, "v=24.04,o=UbuntuESMApps,a=noble-apps-security,n=noble,c=main,b=amd64"),
)
DISTRIBUTION, OTHER, UNCERTAIN = Provider.DISTRIBUTION, Provider.OTHER, Provider.UNKNOWN


@pytest.mark.parametrize(
    ("system", "versions", "expected"),
    [
        (DEBIAN, [("1.2-1", MAIN)], DISTRIBUTION),
        (DEBIAN, [("1.2-1", SECURITY), ("1.1-1", MAIN)], DISTRIBUTION),
        (DEBIAN, [("1.2-1", MAIN, VENDOR)], DISTRIBUTION),
        (DEBIAN, [("1.2-1", VENDOR), ("1.1-1", MAIN)], OTHER),
        (DEBIAN, [("1.2-1", BACKPORTS), ("1.1-1", MAIN)], UNCERTAIN),
        (DEBIAN, [("1.2-1", CONTRIB)], UNCERTAIN),
        (DEBIAN, [("1.2-1", NEXT)], UNCERTAIN),
        (DEBIAN, [("1.2-1", SILENT)], UNCERTAIN),
        (DEBIAN, [("1.2-1",)], UNCERTAIN),  # no list, or installed by hand
        # An update is waiting: the installed version is no longer in the lists.
        (DEBIAN, [("1.2-1",), ("1.2-2", SECURITY)], DISTRIBUTION),
        (DEBIAN, [("1.2-1",), ("1.3-1", SECURITY)], UNCERTAIN),
        (DEBIAN, [("1.2-1",), ("1.3-1", VENDOR)], OTHER),
        (DEBIAN, [("1.2-1",), ("1.2-2", MAIN), ("1.3-1", VENDOR)], UNCERTAIN),
        (UBUNTU, [("1.2-1", NOBLE)], DISTRIBUTION),
        (UBUNTU, [("1.2-1", UNIVERSE)], UNCERTAIN),
        (UBUNTU, [("1.2-1", ESM)], UNCERTAIN),
        (UBUNTU, [("1.2-1", MAIN)], UNCERTAIN),
        ({"ID": "mint", "ID_LIKE": "ubuntu"}, [("1.2-1", NOBLE)], UNCERTAIN),
        ({"ID": "debian"}, [("1.2-1", MAIN)], UNCERTAIN),
    ],
)
def test_apt(system, versions, expected):
    found = apt_providers(FILES, table("tool", "1.2-1", *versions), system)
    assert found["tool", "1.2-1"][0] == expected


def test_repository_is_named():
    found = apt_providers(FILES, table("tool", "1.2-1", ("1.2-1", VENDOR)), DEBIAN)
    assert found == {("tool", "1.2-1"): (OTHER, "Vendor, Inc.")}


def test_several_packages_and_phased_updates():
    text = table("a", "1-1", ("1-1", MAIN)) + table("b", "2-1", ("2-1", VENDOR))
    text = text.replace("1-1 500\n", "1-1 500 (phased 40%)\n") + table("c", "(none)")
    assert {key: kind for key, (kind, _) in apt_providers(FILES, text, DEBIAN).items()} == {
        ("a", "1-1"): DISTRIBUTION,
        ("b", "2-1"): OTHER,
    }


@pytest.mark.parametrize("text", ["garbage\n", "tool:\n  Installed: 1\n  <b>x</b>\n", "\x00"])
def test_unexpected_output_is_refused(text):
    with pytest.raises(ValueError, match="unexpected"):
        apt_providers(FILES, text, DEBIAN)
    assert apt_providers(FILES, "", DEBIAN) == {}


@pytest.mark.parametrize(
    ("system", "vendor", "expected"),
    [
        ("rhel", "Red Hat, Inc.", UNCERTAIN),  # rpm does not tell BaseOS from AppStream
        ("rocky", "Rocky Enterprise Software Foundation", UNCERTAIN),
        ("rocky", "Fedora Project", UNCERTAIN),  # EPEL
        ("rocky", "(none)", UNCERTAIN),
        ("rocky", "", UNCERTAIN),
        ("fedora", "Fedora Project", DISTRIBUTION),
        ("rocky", "PostgreSQL Global Development Group", OTHER),
    ],
)
def test_rpm(system, vendor, expected):
    found = rpm_providers(f"tool\t1.2-1.el9\t{vendor}\n", {"ID": system})
    assert found["tool", "1.2-1.el9"][0] == expected


def test_same_rpm_from_two_vendors_is_uncertain():
    text = "tool\t1-1\tVendor A\ntool\t1-1\tVendor B\n"
    assert rpm_providers(text, {"ID": "rocky"})["tool", "1-1"][0] == UNCERTAIN


# Shell

HOSTILE = [
    "$(touch pwned)",
    "`touch pwned`",
    "; touch pwned;",
    "' ; touch pwned ; '",
    '" ; touch pwned ; "',
    "a\ntouch pwned",
    "| touch pwned",
    "& touch pwned &",
    "> pwned",
    "--option=pwned",
    "-f",
    "$HOME",
    "~",
    "{a,b}",
    "a b",
    "\\",
    "*",
    "python3.[0-9]*",
    "tool?",
    "!!",
]


def run(folder, names, printed="openssl\n"):
    """Run the real command with a shell, and false tools that note their arguments."""
    tools = folder / "tools"
    tools.mkdir()
    for tool, output in (("dpkg-query", printed), ("apt-cache", "")):
        (tools / f"{tool}.out").write_text(output)
        script = (
            f'#!/bin/sh\nprintf "%s\\0" "$@" > "{folder}/{tool}.args"\ncat "{tools}/{tool}.out"\n'
        )
        (tools / tool).write_text(script)
        (tools / tool).chmod(0o755)
    work = folder / "work"
    work.mkdir()
    # Files that an unquoted pattern would match.
    for name in ("python3.9", "tool1"):
        (work / name).touch()
    path = f"{tools}:/usr/bin:/bin"
    command = ["sh", "-c", apt_command(names)]
    done = subprocess.run(command, cwd=work, env={"PATH": path}, capture_output=True, timeout=30)
    assert sorted(file.name for file in work.iterdir()) == ["python3.9", "tool1"]

    def arguments(tool):
        file = folder / f"{tool}.args"
        return file.read_text().split("\0")[:-1] if file.exists() else None

    return done, arguments("dpkg-query"), arguments("apt-cache")


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_name_is_one_plain_argument(tmp_path, name):
    _, query, _ = run(tmp_path, [name])
    assert query[-2:] == ["--", name]


def test_all_hostile_names_together(tmp_path):
    _, query, _ = run(tmp_path, HOSTILE)
    assert query[query.index("--") + 1 :] == sorted(HOSTILE)


def test_hostile_names_printed_by_the_server(tmp_path):
    """What dpkg prints goes to apt-cache through a pipe, never through a shell."""
    printed = "$(touch pwned)\n; touch pwned\n--option=pwned\n'\na b\n*\n"
    _, _, policy = run(tmp_path, ["openssl"], printed)
    assert policy == ["policy", "--", *printed.splitlines()]


def test_nothing_is_asked_when_no_package_is_installed(tmp_path):
    done, _, policy = run(tmp_path, ["openssl"], printed="")
    assert (done.returncode, policy) == (0, None)


def test_sources_command_has_no_parameter():
    assert APT_SOURCES == "apt-cache policy"


def test_origin_is_not_part_of_the_package_list():
    """A failure of apt-cache must not prevent the versions from being read."""
    assert parse_dpkg("tool\tii \t1.2-1\ttool\t1.2-1\n")[0].provider == ""
