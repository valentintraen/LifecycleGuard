from pathlib import Path

import pytest

from catalog.detection import Found, State
from catalog.models import Detector
from catalog.packages import (
    debian_upstream_version,
    is_other,
    matching,
    package_manager,
    parse_dpkg,
    parse_os_release,
    parse_rpm,
    release_of,
)
from catalog.services import Probe

DATA = Path(__file__).parent / "data"  # recorded from the official container images


def read(name):
    return (DATA / name).read_text()


@pytest.mark.parametrize(
    ("full", "upstream"),
    [
        ("1:9.2p1-2+deb12u3", "9.2p1"),
        ("2.36-9+deb12u15", "2.36"),
        ("3.0.2-0ubuntu1.31", "3.0.2"),
        ("5:24.0.7-1~debian.12~bookworm", "24.0.7"),
        ("1:10.11.6-0+deb12u1", "10.11.6"),
        ("3.23+nmu1", "3.23+nmu1"),
        ("12.4+deb12u5", "12.4"),
        ("2.4.57+dfsg-1", "2.4.57"),
        ("2.0+really1.9-1", "1.9"),
        ("17.0.9+9-1~deb12u1", "17.0.9+9"),
        ("1.0~rc2-3", "1.0~rc2"),
        ("18.19.0-1nodesource1", "18.19.0"),
        ("20230311", "20230311"),
        ("1-2-3", "1-2"),
        ("", ""),
    ],
)
def test_debian_upstream_version(full, upstream):
    assert debian_upstream_version(full) == upstream


def test_openssh_package_keeps_everything():
    text = "openssh-server\tii \t1:9.2p1-2+deb12u3\topenssh\t1:9.2p1-2+deb12u3\n"
    expected = Found("openssh-server", "9.2p1", "1:9.2p1-2+deb12u3", "openssh", "1:9.2p1-2+deb12u3")
    assert parse_dpkg(text) == [expected]


LIBSSL = Found("libssl3", "3.0.2", "3.0.2-0ubuntu1.31", "openssl", "3.0.2-0ubuntu1.31")


@pytest.mark.parametrize(
    ("system", "manager", "expected"),
    [
        ("debian", "dpkg", Found("libc6", "2.36", "2.36-9+deb12u15", "glibc", "2.36-9+deb12u15")),
        (
            "ubuntu",
            "dpkg",
            LIBSSL,
        ),
        ("rocky", "rpm", Found("openssl-libs", "3.5.9", "1:3.5.9-1.el9_9", "openssl")),
        ("alma", "rpm", Found("bash", "4.4.20", "4.4.20-6.el8_10", "bash")),
    ],
)
def test_recorded_systems(system, manager, expected):
    assert package_manager(parse_os_release(read(f"{system}-os-release.txt"))) == manager
    parse = {"dpkg": parse_dpkg, "rpm": parse_rpm}[manager]
    packages = parse(read(f"{system}-packages.txt"))
    assert expected in packages
    assert "gpg-pubkey" not in {package.name for package in packages}


@pytest.mark.parametrize(
    ("text", "manager"),
    [
        ("ID=linuxmint\nID_LIKE='ubuntu debian'", "dpkg"),
        ('ID="ol"\nID_LIKE="fedora"', "rpm"),
        ("ID=alpine", None),
        ("ID=opensuse-leap\nID_LIKE='suse opensuse'", None),
        ("", None),
        ("ID='unterminated", None),
    ],
)
def test_package_manager(text, manager):
    assert package_manager(parse_os_release(text)) == manager


def test_removed_dpkg_packages_are_not_installed():
    text = (
        "a\trc \t1.0-1\ta\t1.0-1\nb\tun \t\tb\t\nc\thi \t2.0-1\tc\t2.0-1\nd\tiF \t3.0-1\td\t3.0-1\n"
    )
    assert [package.name for package in parse_dpkg(text)] == ["c", "d"]


def test_same_package_for_two_architectures_is_listed_once():
    assert len(parse_dpkg("libc6\tii \t2.36-9\tglibc\t2.36-9\n" * 2)) == 1


def test_several_versions_of_a_package():
    text = "kernel\t(none)\t5.14.0\t1.el9\tkernel-5.14.0-1.el9.src.rpm\n"
    versions = [
        p.full_version
        for p in parse_rpm(text + text.replace("-1.el", "-2.el").replace("\t1.el", "\t2.el"))
    ]
    assert versions == ["5.14.0-1.el9", "5.14.0-2.el9"]


@pytest.mark.parametrize("parse", [parse_dpkg, parse_rpm])
@pytest.mark.parametrize(
    "text", ["", "\n", "bash\t1\n", "dpkg-query: error\n", "a\tb\tc\td\te\tf\n"]
)
def test_unexpected_text_is_an_error_not_an_empty_list(parse, text):
    with pytest.raises(ValueError):
        parse(text)


def test_control_characters_are_refused():
    with pytest.raises(ValueError):
        parse_dpkg("bash\tii \t5.2\x1b[31m-1\tbash\t5.2-1\n")


def test_matching():
    packages = [
        Found(n, "1", "1", n) for n in ("postgresql-15", "postgresql-common", "PostgreSQL-15")
    ]
    assert [p.name for p in matching(packages, "postgresql-[0-9]*")] == ["postgresql-15"]
    assert matching(packages, "postgresql") == []


@pytest.mark.parametrize(
    ("text", "release"),
    [
        ("ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie", "debian:trixie"),
        ("ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble", "ubuntu:noble"),
        ("ID=rhel\nVERSION_ID=9.4", "rhel:9"),
        ("ID=rocky\nVERSION_ID=10.0\nVERSION_CODENAME=x", "rocky:10"),
        ("ID=linuxmint\nID_LIKE=ubuntu\nVERSION_CODENAME=zena", "linuxmint:zena"),
        ("ID=debian", ""),
        ("ID=rocky", ""),
        ("ID='<b>'\nVERSION_CODENAME=x", ""),
        ("", ""),
    ],
)
def test_release(text, release):
    assert release_of(parse_os_release(text)) == release


def row(name, version, source=None):
    return f"{name}\tii \t{version}\t{source or name}\t{version}\n"


def rpm(name, epoch, version, source="perl-5.32.1-481.el9"):
    return f"{name}\t{epoch}\t{version}\t481.el9\t{source}.src.rpm\n"


PERL = [rpm("perl-base", "(none)", "2.27"), rpm("perl-libs", "4", "5.32.1")]


def test_perl_base_is_only_perl_on_debian():
    """On Red Hat systems, it is the module `base`, with a version of its own: false CVEs."""
    [found] = matching(parse_dpkg(row("perl-base", "5.36.0-7+deb12u4", "perl")), "perl-base")
    assert found.version == "5.36.0"
    packages = parse_rpm("".join([*PERL, rpm("perl-interpreter", "4", "5.32.1")]))
    assert [found.name for found in matching(packages, "perl-base")] == ["perl-libs"]
    [found] = matching(packages, "perl-interpreter")
    assert (found.version, found.full_version) == ("5.32.1", "4:5.32.1-481.el9")


def test_perl_without_its_interpreter_is_still_found():
    """Its library has the same CVEs: Perl must not disappear from the server."""
    [found] = matching(parse_rpm("".join(PERL)), "perl-base")
    assert (found.name, found.full_version) == ("perl-libs", "4:5.32.1-481.el9")
    # Without its library, the version is not determined: it is not absent.
    [found] = matching(parse_rpm(PERL[0]), "perl-base")
    assert found.version == ""
    assert matching(parse_dpkg(row("bash", "5.2-1")), "perl-base") == []


def test_loki_of_debian_is_another_software():
    """`loki` is an analysis of genes in Debian and Ubuntu, and the logs of Grafana elsewhere."""
    text = row("bash", "5.2-1") + row("loki", "2.4.7.4-10")
    [found] = matching(parse_dpkg(text), "loki")
    assert is_other(found)
    for version in ("2.4.2", "3.5.1", "2.4.7"):
        [found] = matching(parse_dpkg(row("loki", version)), "loki")
        assert found.version == version and not is_other(found)


@pytest.mark.parametrize(
    ("name", "full", "version"),
    [
        ("dotnet-runtime-6.0", "6.0.133-0ubuntu1~22.04.1", "6.0.33"),
        ("dotnet-runtime-7.0", "7.0.119-0ubuntu1~22.04.1", "7.0.19"),
        ("dotnet-runtime-8.0", "8.0.34-0ubuntu1~22.04.1", "8.0.34"),
        ("dotnet-runtime-6.0", "6.0.33-1", "6.0.33"),  # packages.microsoft.com
        ("dotnet-runtime-6.0", "6.0.428-1", "6.0.428"),  # another series: nothing is guessed
        ("aspnetcore-runtime-6.0", "6.0.133-0ubuntu1~22.04.1", "6.0.33"),
        ("dotnet-hostfxr-7.0", "7.0.119-0ubuntu1~22.04.1", "7.0.19"),
        ("dotnet-sdk-6.0", "6.0.133-0ubuntu1~22.04.1", "6.0.133"),
    ],
)
def test_dotnet_runtime_of_ubuntu_has_the_number_of_the_sdk(name, full, version):
    """In Ubuntu 22.04, the package 7.0.119 contains the runtime 7.0.19."""
    [found] = parse_dpkg(row(name, full, "dotnet6"))
    assert (found.version, found.full_version) == (version, full)


def test_transitional_pdftk_is_not_a_version():
    text = row("pdftk", "2.02-5+b1") + row("pdftk-java", "3.3.2-1")
    [found] = matching(parse_dpkg(text), "pdftk")
    assert is_other(found)
    [found] = matching(parse_dpkg(row("pdftk", "2.02-4+b2")), "pdftk")
    assert found.version == "2.02" and not is_other(found)


def test_another_software_under_the_same_name_is_never_absent():
    """It is installed: a component that someone made for it would be silently forgotten."""
    detect = object.__new__(Probe)
    detect._packages = parse_dpkg(row("loki", "2.4.7.4-10") + row("bash", "5.2-1"))
    found = detect._detect_package(Detector(type="package", target="loki"))
    assert found.state == State.UNKNOWN and "Another software" in found.reason
    assert detect._detect_package(Detector(type="package", target="x")).state == State.ABSENT
    # Beside the real one, it adds nothing.
    detect._packages = parse_dpkg(row("loki", "3.5.1") + row("pdftk", "2.02-5+b1"))
    found = detect._detect_package(Detector(type="package", target="[lp]*"))
    assert [item.name for item in found.found] == ["loki"]
