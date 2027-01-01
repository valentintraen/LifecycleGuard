"""Trial of a component on a server: what would be kept, and nothing saved (CAT-3)."""

from datetime import timedelta

import pytest
from django.apps import apps
from django.utils import timezone

from audit.models import AuditEntry
from catalog.commands import container_command, http_command, limited, list_containers_command
from catalog.kernel import COMMAND as KERNEL
from catalog.models import Component
from collect import trial
from collect.models import Installation
from lifecycle import services as lifecycle
from lifecycle.automatic import key_of as match_key
from lifecycle.models import Import, Product, ProductMatch
from matching import choices
from matching.models import Decision
from nvd.models import State

from .nvd_files import cve
from .test_automatic import one, run  # noqa: F401
from .test_catalog import OPENSSH, attempt, form_data, system
from .test_eol_server import replies as apt
from .test_matching import author, cpe, data, install, nvd, publish  # noqa: F401
from .test_nvd_import import clock, imported, site  # noqa: F401
from .test_origins import MAIN, table

ID = b"a" * 64


def docker(*images):
    lines = b"".join(ID + b"\t" + image.encode() + b"\t<no value>\tsha256:1\n" for image in images)
    lists = {list_containers_command(False, every): (0, lines) for every in (False, True)}
    return system("debian", "dpkg", OPENSSH) | lists


def rows(response):
    return response.context["preview"]["rows"]


def product(name="tool"):
    now = timezone.now()
    Import(succeeded_at=now, generated_at=now).save()
    found = Product.objects.create(
        name=name, label=name.title(), confirmed_at=now, published_at=now, labels={"eol": "Support"}
    )
    found.cycles.create(name="1.2", is_eol=True, eol_date=(now - timedelta(days=9)).date())
    return found


def everything():
    """Every row of every table, except the session and the trace of the trial."""
    models = [model for model in apps.get_models() if model._meta.label != "sessions.Session"]
    return {
        model._meta.label: sorted(map(str, model.objects.order_by().values()))
        for model in models
        if model != AuditEntry
    }


TOOL = {"type": "docker", "target": "example/tool"}
COMMAND = {"type": "command", "target": "tool -v"}


def test_same_choices_as_the_worker(one, install, run, admin_client, remote_server):  # noqa: F811
    """The same products and the same dates as after a real collection."""
    product()
    server = remote_server(docker("example/tool:1.2.0"))
    before = everything()
    response = attempt(admin_client, server, TOOL, name="tool")
    assert everything() == before
    assert AuditEntry.objects.first().action == "detectors tried"
    [item] = rows(response)
    assert item["row"].version == "1.2.0" and item["row"].pk is None
    assert item["eol"].state == "End of life" and item["eol"].cycle == "1.2"
    page = response.content.decode()
    assert "Nothing was saved, except the trace in the audit log." in page
    install(server="web-2")
    run()
    chosen = {str(choice) for choice in Decision.objects.get().choices.all()}
    assert chosen and set(item["cves"]["names"].split(", ")) == chosen


def test_what_a_person_decided_counts(one, admin_client, remote_server):  # noqa: F811
    component = Component.objects.create(name="tool")
    saved = component.detectors.create(type="docker", target="example/tool")
    other = product("another")
    ProductMatch.objects.create(component=component, product=other)
    decision = Decision.objects.create(component=component, decided_at=timezone.now())
    decision.choices.create(vendor="mine", product="mine")
    server = remote_server(docker("example/tool:1.2.0"))
    values = form_data(TOOL, name="renamed", saved=[saved], action="try", server=server.pk)
    before = everything()
    [item] = rows(admin_client.post(f"/components/{component.pk}/", values))
    assert item["cves"]["names"] == "mine / mine" and item["eol"].project == "Another"
    assert everything() == before


def shown_names(response):
    [item] = rows(response)
    return set(filter(None, item["cves"]["names"].split(", "))), item["cves"]["reason"]


def as_the_worker():
    """What the worker chose, in the words of the page of the products."""
    decision = Decision.objects.get()
    return {str(row) for row in decision.choices.all()}, choices.to_decide(decision)


def test_corrected_products(one, install, run, admin_client, remote_server):  # noqa: F811
    """What a person left out does not come back, and what they added is there."""
    row = install(server="web-2")
    run()
    decision = Decision.objects.get()
    names = {(item.vendor, item.product) for item in decision.choices.all()}
    left = sorted(names)[0]
    assert choices.decide(None, row.component_id, names - {left} | {("other", "added")})
    run()
    assert Decision.objects.get().is_automatic
    server = remote_server(docker("example/tool:1.2.0"))
    values = {"action": "try", "server": server.pk, "name": "tool"}
    values = form_data(TOOL, saved=list(row.component.detectors.all()), **values)
    names, _ = shown_names(admin_client.post(f"/components/{row.component_id}/", values))
    assert names == as_the_worker()[0]
    assert "other / added" in names and " / ".join(left) not in names


def share_the_image():
    """Another product has the same image: none is certain any more."""
    now, image = timezone.now(), "pkg:docker/example/tool"
    values = {"identifiers": [image], "confirmed_at": now, "published_at": now}
    Product.objects.create(name="another", label="Another", **values)
    assert lifecycle.suggester().reliable("tool", "", [("docker", "example/tool")])[0] is None


@pytest.mark.parametrize(("is_automatic", "is_certain"), [(1, 1), (1, 0), (0, 0)])
def test_the_basis_of_the_dates_is_kept(admin_client, remote_server, is_automatic, is_certain):
    """The end of the active support, that a person chose, came before the one of the security."""
    component = Component.objects.create(name="tool")
    component.detectors.create(type="docker", target="example/tool")
    found, today = product(), timezone.localdate()
    dates = {"eol_date": today + timedelta(days=900), "eoas_date": today - timedelta(days=9)}
    found.cycles.update(is_eol=False, is_eoas=True, **dates)
    match = ProductMatch(component=component, product=found, basis="eoas")
    match.is_automatic, match.key = is_automatic, match_key(component)
    match.save()
    if not is_certain:
        share_the_image()
    server = remote_server(docker("example/tool:1.2.0"))
    values = {"action": "try", "server": server.pk, "name": "tool"}
    values = form_data(TOOL, saved=list(component.detectors.all()), **values)
    [item] = rows(admin_client.post(f"/components/{component.pk}/", values))
    assert item["eol"].state == "End of life" and item["eol"].date == dates["eoas_date"]


def test_a_choice_that_the_worker_would_remove(one, publish, admin_client, remote_server):  # noqa: F811
    """The component changed since: neither its dates, nor the products that they give."""
    publish(cve("CVE-2026-0015", **nvd(cpe("suite", versionEndExcluding="9"))))
    component = Component.objects.create(name="tool")
    component.detectors.create(type="docker", target="example/tool")
    found = product()
    Product.objects.update(identifiers=["cpe:2.3:a:example:suite"])
    match = ProductMatch(component=component, product=found, is_automatic=True)
    match.key = match_key(component)
    match.save()
    share_the_image()
    server = remote_server(docker("example/tool:1.2.0"))
    assert try_again(admin_client, server, component)[0]["names"] == "example / suite"
    ProductMatch.objects.update(key="old")
    assert "suite" not in try_again(admin_client, server, component)[0]["names"]


def test_former_products(one, install, run, admin_client, remote_server):  # noqa: F811
    """The worker keeps its automatic products until the component changes."""
    row = install(server="web-2")
    run()
    Decision.objects.get().choices.create(vendor="former", product="name", is_automatic=True)
    server = remote_server(docker("example/tool:1.2.0"))
    assert "former / name" in try_again(admin_client, server, row.component)[0]["names"]
    cves, _ = try_again(admin_client, server, row.component, target="tool")
    assert "former / name" not in cves["names"]


def manual(*names):
    """A component whose products were chosen by a person."""
    component = Component.objects.create(name="tool")
    component.detectors.create(type="docker", target="example/tool")
    choices.decide(None, component.pk, set(names))
    return component


def try_again(client, server, component, target="example/tool"):
    values = {"action": "try", "server": server.pk, "name": component.name}
    detector = TOOL | {"target": target}
    values = form_data(detector, saved=list(component.detectors.all()), **values)
    response = client.post(f"/components/{component.pk}/", values)
    [item] = rows(response)
    return item["cves"], response.content.decode()


def test_no_product_applies(one, admin_client, remote_server):  # noqa: F811
    server = remote_server(docker("example/tool:1.2.0"))
    cves, page = try_again(admin_client, server, manual())
    assert cves["reason"] == "A person decided that no product applies."
    assert '<span class="badge unknown">To decide</span>' not in page


def test_changed_detectors_must_be_confirmed(one, admin_client, remote_server):  # noqa: F811
    server = remote_server(docker("example/tool:1.2.0"))
    component = manual(("example", "tool"))
    assert try_again(admin_client, server, component)[0]["reason"] == ""
    cves, page = try_again(admin_client, server, component, target="tool")
    assert cves["reason"] == "The detectors changed: the products must be confirmed again."
    assert '<span class="badge unknown">To decide</span>' in page


def test_dates_entered_by_hand_are_not_replaced(admin_client, remote_server):
    component = Component.objects.create(name="tool")
    product()
    server = remote_server(docker("example/tool:1.2.0"))
    values = {"action": "try", "server": server.pk, "name": "tool"}
    date = timezone.localdate() + timedelta(days=30)
    url, values = f"/components/{component.pk}/", form_data(TOOL, **values)
    assert rows(admin_client.post(url, values))[0]["eol"].state == "End of life"
    component.manual_dates.create(version="1.2.0", eol_date=date, entered_at=timezone.now())
    assert rows(admin_client.post(url, values))[0]["eol"].state != "End of life"


def test_a_version_that_cannot_be_compared(one, admin_client, remote_server):  # noqa: F811
    server = remote_server(docker("example/tool:1.2.0") | {limited("tool -v"): (0, b"build x")})
    detector = COMMAND | {"pattern": "build .+"}
    [item] = rows(attempt(admin_client, server, detector, name="tool"))
    assert "stay unknown" in item["cves"]["reason"]


def test_a_system_is_not_a_product(one, admin_client, remote_server):  # noqa: F811
    product("debian")
    server = remote_server(docker("example/tool:1.2.0"))
    [item] = rows(attempt(admin_client, server, TOOL, name="debian"))
    assert item["cves"]["reason"] == "This is the system: its packages are checked one by one."


def test_an_inactive_component(admin_client, remote_server):
    text = "This component is not active: a collection would not look for it."
    server = remote_server(docker("example/tool:1.2.0"))
    page = attempt(admin_client, server, TOOL, name="tool", active=False).content.decode()
    assert text in page
    page = attempt(admin_client, server, TOOL, name="tool")
    assert text not in page.content.decode() and not page.context["preview"]["is_partial"]


@pytest.mark.parametrize("label", ["", "\u202e" + "x" * 5000])
def test_the_answer_of_the_command_of_a_container(admin_client, remote_server, label):
    line = f"{ID.decode()}\texample/tool:latest\t{label}\t1\n".encode()
    answer = b"\x1e" + ID + b"\nno version here\n"
    listed, command = (
        list_containers_command(False),
        container_command("example/tool", "tool -v", 0),
    )
    replies = docker() | {listed: (0, line), command: (0, answer)}
    detector = TOOL | {"container_command": "tool -v"}
    [text] = attempt(admin_client, remote_server(replies), detector).context["trial"].texts
    assert text.startswith("example/tool:latest") and "\u202e" not in text
    assert len(text) == 1001 if label else "no version here" in text


def test_a_package_follows_the_system_of_the_server(admin_client, remote_server):
    now, today = timezone.now(), timezone.localdate()
    debian = product("debian")
    end = today + timedelta(days=700)
    debian.cycles.create(name="12", is_eol=False, eol_date=end)
    component = Component.objects.create(name="debian")
    ProductMatch.objects.create(component=component, product=debian)
    answers = apt(["tool"], table("tool", "1.2-1", ("1.2-1", MAIN)), tool="1.2-1")
    answers = {
        command: (status, text.replace(b"trixie", b"bookworm").replace(b"v=13", b"v=12"))
        for command, (status, text) in answers.items()
    }
    server = remote_server(answers)
    values = {"version": "12", "full_version": "12", "first_seen": now, "last_seen": now}
    server.installations.create(component=component, origin="command", name="x", **values)
    [item] = rows(attempt(admin_client, server, "tool", name="tool"))
    assert item["eol"].state == "Supported" and item["eol"].date == end


def test_a_package_that_the_nvd_does_not_describe():
    """A distribution whose CVEs are not imported: the products of the NVD would be wrong."""
    row = Installation(origin="package", provider="distribution", name="tool", version="1.2")
    cves = trial._cves(row, "ubuntu:24.04", None, {"names": "example / tool", "reason": ""})
    assert cves == {"reason": "The packages of this system are not compared yet."}


def test_doubts_are_told(one, publish, install, run, admin_client, remote_server):  # noqa: F811
    """A product is certain, and the CVEs of another one could concern this version."""
    paid = author("< 1.4", "Tool Enterprise", "Example")
    publish(cve("CVE-2026-0081", modified="2026-12-27T11:30:00.000", **paid))
    response = attempt(admin_client, remote_server(docker("example/tool:1.2.0")), TOOL, name="tool")
    install(server="web-2")
    run()
    assert shown_names(response) == as_the_worker()
    assert "paid edition of example / tool" in response.content.decode()
    assert '<span class="badge unknown">To decide</span>' in response.content.decode()


def test_an_unfinished_import_chooses_nothing(one, admin_client, remote_server):  # noqa: F811
    State.objects.update(covered_until=None)
    response = attempt(admin_client, remote_server(docker("example/tool:1.2.0")), TOOL, name="tool")
    assert shown_names(response) == (set(), "The complete import of the NVD is not finished.")


def test_the_kernel_follows_its_package(admin_client, remote_server):
    """As in a collection, where the packages of the other components are always read."""
    uname = "6.12.10-amd64\n#1 SMP Debian 6.12.10-1 (2026-01-02)\n"
    name, version = "linux-image-6.12.10-amd64", "6.12.10-1"
    answers = apt([], table(name, version, (version, MAIN)), **{name: version})
    answers = {
        command: (
            status,
            text.replace(b"trixie", b"bookworm")
            .replace(b"v=13", b"v=12")
            .replace(b"\t%s\t" % name.encode(), b"\tlinux\t"),
        )
        for command, (status, text) in answers.items()
    }
    answers |= {limited(KERNEL): (0, uname.encode())}
    answers |= {limited("uname -v"): (0, uname.splitlines()[1].encode())}
    detector = {"type": "command", "target": "uname -v", "pattern": r"Debian (\S+)"}
    [item] = rows(attempt(admin_client, remote_server(answers), detector, name="linux_kernel"))
    assert item["row"].source_package == "linux"
    assert item["cves"] == {"reason": "Compared with the CVEs of the packages of the distribution."}


def test_contained_code_is_told(admin_client, remote_server):
    Component.objects.create(name="other")
    server = remote_server(docker("example/tool:1.2.0"))
    page = attempt(admin_client, server, TOOL, name="tool", contains="other: engine")
    assert "The CVEs of the code that it contains will be looked for too:" in page.content.decode()
    assert page.context["preview"]["contains"] == "other: engine"


def test_every_image_is_shown_when_none_matches(admin_client, remote_server):
    server = remote_server(docker(*(f"example/{'x' * 90}{n}:latest" for n in range(20))))
    [text] = attempt(admin_client, server, TOOL).context["trial"].texts
    assert "x0:latest" in text and len(text) == 1001 and text.endswith("…")


def test_the_image_is_shown_when_it_gives_no_version(admin_client, remote_server):
    server = remote_server(docker("example/tool:latest", "example/other:latest"))
    assert attempt(admin_client, server, TOOL).context["trial"].texts == ["example/tool:latest"]


def test_the_answer_of_an_http_request(admin_client, remote_server):
    url = "http://localhost:8080/version"
    replies = system("debian", "dpkg", OPENSSH) | {http_command(url): (0, b"HTTP/1.1 200\n\nabc")}
    [text] = (
        attempt(
            admin_client,
            remote_server(replies),
            {"type": "http", "target": url, "pattern": r"v(\d+)"},
        )
        .context["trial"]
        .texts
    )
    assert text.endswith("abc")


def test_several_detectors_and_versions(admin_client, remote_server):
    replies = docker("example/tool:1.2.0", "example/tool:1.3.0", "team/tool:1.3.0")
    server = remote_server(replies | {limited("tool -v"): (3, b"")})
    detectors = [
        TOOL,
        {"type": "docker", "target": "tool"},
        {"type": "command", "target": "tool -v"},
    ]
    response = attempt(admin_client, server, *detectors, name="tool")
    assert [item["row"].version for item in rows(response)] == ["1.2.0", "1.3.0"]
    assert response.context["preview"]["is_partial"]
    assert "A detector could not answer" in response.content.decode()
    for item in rows(response):  # nothing was imported
        assert item["eol"].state == "Unknown"
        assert "is not finished" in item["cves"]["reason"]


def test_a_package_of_the_distribution(admin_client, remote_server):
    """Its origin is read as in a collection: its CVEs are not those of the NVD."""
    answers = apt(["tool"], table("tool", "1.2-1", ("1.2-1", MAIN)), tool="1.2-1")
    answers = {
        command: (status, text.replace(b"trixie", b"bookworm").replace(b"v=13", b"v=12"))
        for command, (status, text) in answers.items()
    }
    [item] = rows(attempt(admin_client, remote_server(answers), "tool", name="tool"))
    assert item["row"].provider == "distribution"
    assert item["cves"] == {"reason": "Compared with the CVEs of the packages of the distribution."}


def test_without_a_name(one, admin_client, remote_server):  # noqa: F811
    response = attempt(admin_client, remote_server(docker("example/tool:1.2.0")), TOOL, name="")
    [item] = rows(response)
    assert item["cves"].get("to_decide") and not Component.objects.exists()


@pytest.mark.parametrize("status", [0, 1])
def test_the_answer_is_shown_when_no_version_is_read(admin_client, remote_server, status):
    answer = b"Tool\t<b>build</b> \x1b[31mred\x00\nsecond line\n" + b"x" * 5000
    replies = system("debian", "dpkg", OPENSSH) | {limited("tool -v"): (status, answer)}
    response = attempt(
        admin_client, remote_server(replies), {"type": "command", "target": "tool -v"}
    )
    page = response.content.decode()
    assert response.context["trial"].state == "unknown" and response.context["preview"] is None
    assert "Tool &lt;b&gt;build&lt;/b&gt; \ufffd[31mred\ufffd\nsecond line" in page
    assert "x" * 900 in page and "x" * 1001 not in page and "<b>build" not in page
    assert not Installation.objects.exists()


def test_the_answer_is_not_shown_when_a_version_is_read(admin_client, remote_server):
    replies = system("debian", "dpkg", OPENSSH) | {limited("tool -v"): (0, b"private 1.2.3\n")}
    page = attempt(admin_client, remote_server(replies), COMMAND)
    assert "1.2.3" in page.content.decode() and "private" not in page.content.decode()


def test_a_trial_says_why_a_found_version_is_not_enough(admin_client, remote_server):
    replies = docker("example/tool:1.2.0")
    replies[list_containers_command(False, every=True)] = (1, b"")
    page = attempt(admin_client, remote_server(replies), TOOL).content.decode()
    assert "1.2.0" in page and "could not be listed" in page
