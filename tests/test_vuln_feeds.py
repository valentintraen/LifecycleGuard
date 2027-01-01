"""Reading of the vulnerability databases, which are untrusted. Every CVE is fictional."""

import io
import json
import struct
import zipfile

import pytest

from vulns.archive import ArchiveError, Limits, read_entries
from vulns.feeds import FeedError, parse_debian, parse_osv

SMALL = Limits(entries=10, entry_bytes=1000, total_bytes=3000)


def status(state="resolved", fixed="1.0-2", urgency="not yet assigned"):
    return {"status": state, "urgency": urgency} | ({"fixed_version": fixed} if fixed else {})


def debian(package="tool", **vulnerabilities):
    """`CVE_2026_0001={release: status}`"""
    return {
        package: {
            name.replace("_", "-"): {"releases": releases}
            for name, releases in vulnerabilities.items()
        }
    }


def advisory(*cves, fixed="1.0-2.el9", package="tool", ecosystem="Rocky Linux:9", **fields):
    events = [{"introduced": "0"}, {"fixed": fixed}]
    affected = {
        "package": {"name": package, "ecosystem": ecosystem},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
    }
    return {"id": "RLSA-2026:1", "upstream": list(cves), "affected": [affected]} | fields


def archive(*contents, names=None, method=zipfile.ZIP_DEFLATED):
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w", method) as written:
        for index, content in enumerate(contents):
            text = content if isinstance(content, bytes) else json.dumps(content).encode()
            written.writestr(names[index] if names else f"{index}.json", text)
    return file.getvalue()


def read_debian(data):
    return parse_debian(json.dumps(data).encode()).releases


# Debian


def test_debian_statuses():
    found = read_debian(
        debian(
            CVE_2026_0001={"trixie": status(), "bookworm": status(fixed="0")},
            CVE_2026_0002={"trixie": status("open", None)},
            CVE_2026_0003={"trixie": status("undetermined", None)},
            CVE_2026_0004={"trixie": status("open", None, "unimportant")},
            TEMP_0000001_ABCDEF={"trixie": status("open", None)},
        )
    )
    assert found == {
        "debian:trixie": {
            "tool": [
                ["CVE-2026-0001", "fixed", "1.0-2", False],
                ["CVE-2026-0002", "open", "", False],
                ["CVE-2026-0003", "undetermined", "", False],
                ["CVE-2026-0004", "open", "", True],
            ]
        },
        # Never affected: the package is known, without any vulnerability.
        "debian:bookworm": {"tool": []},
    }


@pytest.mark.parametrize(
    "wrong",
    [
        status("new"),
        status(fixed=None),
        status(fixed="1 2"),
        status(fixed=3),
        "resolved",
        None,
    ],
    ids=str,
)
def test_unreadable_package_is_not_said_to_be_safe(wrong):
    many = {f"tool-{n}": debian(CVE_2026_0001={"trixie": status()})["tool"] for n in range(50)}
    found = read_debian(many | debian(CVE_2026_0001={"trixie": wrong}))
    assert found["debian:trixie"]["tool"] is None
    assert found["debian:trixie"]["tool-1"]
    with pytest.raises(FeedError, match="format"):  # the same for every package: a new format
        read_debian(debian(CVE_2026_0001={"trixie": wrong}))


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>",
        b"[]",
        b"{}",
        b"[" * 200_000,
        b'{"tool": []}',
        b'{"tool": {}}',
        b'{"../tool": {}}',
        b'{"tool": {"CVE-2026-0001": []}}',
        b'{"tool": {"CVE-2026-0001": {"releases": []}}}',
        b'{"tool": {"<b>": {"releases": {}}}}',
        b'{"tool": {"CVE-2026-0001": {"releases": {"<b>": {}}}}}',
    ],
    ids=lambda body: body[:40],
)
def test_wrong_debian_database_is_refused(body):
    with pytest.raises(FeedError):
        parse_debian(body)


# OSV


def test_osv_keeps_every_fix_and_the_right_release():
    body = archive(
        advisory("CVE-2026-0001", fixed="1.0-3.el9"),
        advisory("CVE-2026-0001", "CVE-2026-0002", "X-1", fixed="1.0-2.el9"),
        advisory("CVE-2026-0003", fixed="1.0-2.el8", ecosystem="Rocky Linux:8"),
        advisory("CVE-2026-0004", fixed="1.0-2.module+el9"),
        advisory("CVE-2026-0005", withdrawn="2026-01-01T00:00:00Z"),
        advisory("CVE-2026-0006", ecosystem="Other:9"),
        advisory(fixed="1.0-9.el9"),
    )
    assert parse_osv("rocky", body).releases == {
        "rocky:9": {
            "tool": [
                ["CVE-2026-0001", "fixed", "1.0-2.el9", False],
                ["CVE-2026-0001", "fixed", "1.0-3.el9", False],
                ["CVE-2026-0002", "fixed", "1.0-2.el9", False],
            ]
        },
        "rocky:8": {"tool": [["CVE-2026-0003", "fixed", "1.0-2.el8", False]]},
    }


@pytest.mark.parametrize(
    ("ecosystem", "release"),
    [
        ("Red Hat:enterprise_linux:9::appstream", "rhel:9"),
        ("Red Hat:enterprise_linux:9::baseos", "rhel:9"),
        ("Red Hat:enterprise_linux:10.2", "rhel:10"),
        ("Red Hat:enterprise_linux:7::server", "rhel:7"),
        ("Red Hat:enterprise_linux:9::realtime", None),
        ("Red Hat:rhel_eus:9.4::baseos", None),
        ("Red Hat:jboss_enterprise_application_platform:8", None),
    ],
)
def test_red_hat_products(ecosystem, release):
    other = advisory("CVE-2026-0009", package="other", ecosystem="Red Hat:enterprise_linux:8")
    body = archive(advisory("CVE-2026-0001", ecosystem=ecosystem), other)
    found = parse_osv("rhel", body).releases
    assert {name for name, packages in found.items() if "tool" in packages} == {release} - {None}


@pytest.mark.parametrize(
    "ranges",
    [
        None,
        [],
        [{"events": [{"introduced": "0"}]}],
        [{"events": [{"introduced": "1"}, {"fixed": "2"}]}],
        [{"events": [{"introduced": "0"}, {"fixed": "a b"}]}],
        [{"events": [{"introduced": "0"}, {"fixed": "2"}, {"introduced": "3"}]}],
        [{"events": [{"introduced": "0"}, {"last_affected": "2"}]}],
    ],
    ids=str,
)
def test_unexpected_range_is_not_said_to_be_safe(ranges):
    wrong = advisory("CVE-2026-0001")
    wrong["affected"][0]["ranges"] = ranges
    others = [advisory("CVE-2026-0002", package=f"tool-{n}") for n in range(50)]
    assert parse_osv("rocky", archive(wrong, *others)).releases["rocky:9"]["tool"] is None


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>",
        archive(),
        archive(b"{"),
        archive([]),
        archive({"affected": [1]}),
        archive(advisory("CVE-2026-0001", package="../x")),
        archive(advisory("CVE-2026-0001") | {"upstream": "CVE-2026-0001"}),
        archive(advisory("CVE-2026-0001"))[:-5],
        archive(advisory("CVE-2026-0001"))[5:],
    ],
    ids=range(10),
)
def test_wrong_osv_database_is_refused(body):
    with pytest.raises(FeedError):
        parse_osv("rocky", body)


# Archives


def test_names_of_the_entries_are_never_used(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    names = ["../../evil", "/etc/passwd", "C:\\evil", "a/../../b", "same", "same"]
    body = archive(*[b"x"] * 6, names=names)
    assert list(read_entries(body, SMALL)) == [b"x"] * 6
    assert list(tmp_path.iterdir()) == [] and not (tmp_path.parent / "evil").exists()


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        ([b"x"] * 11, "too many entries"),
        ([b"x" * 1001], "entry of the archive is too large"),
        ([b"x" * 1000] * 4, "content of the archive is too large"),
        ([b"\0" * 50_000_000], "too large"),  # 50 MB in 50 kB
    ],
)
def test_limits(contents, message):
    with pytest.raises(ArchiveError, match=message):
        list(read_entries(archive(*contents), SMALL))


def test_limits_are_included():
    assert len(list(read_entries(archive(*[b"x" * 300] * 10), SMALL))) == 10
    assert list(read_entries(archive(b"x" * 1000), SMALL)) == [b"x" * 1000]


def test_false_announced_size_is_not_trusted():
    """The size is written in two places, that the author of the archive chooses."""
    body = bytearray(archive(b"x" * 5000))
    size = struct.pack("<L", 5000)
    while (place := body.find(size)) >= 0:
        body[place : place + 4] = struct.pack("<L", 10)
    with pytest.raises(ArchiveError):
        list(read_entries(bytes(body), SMALL))


def test_huge_directory_is_refused_before_it_is_read(monkeypatch):
    body = archive(*[b""] * 200)
    monkeypatch.setattr(zipfile, "ZipFile", None)
    with pytest.raises(ArchiveError, match="too many entries"):
        list(read_entries(body, SMALL))


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_other_compressions_are_refused(method):
    with pytest.raises(ArchiveError, match="not accepted"):
        list(read_entries(archive(b"x", method=method), SMALL))


def test_encrypted_and_damaged_archives_are_refused():
    body = bytearray(archive(b"x" * 100))
    place = body.find(b"PK\x01\x02") + 8
    body[place] |= 1
    with pytest.raises(ArchiveError, match="not accepted"):
        list(read_entries(bytes(body), SMALL))
    body = bytearray(archive(b"content", method=zipfile.ZIP_STORED))
    body[body.find(b"content")] ^= 1
    with pytest.raises(ArchiveError, match="damaged"):
        list(read_entries(bytes(body), SMALL))
