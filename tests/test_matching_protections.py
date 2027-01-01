"""What is not compared yet is never "None found". Each test fails without one protection."""

# ruff: noqa: F811
import json
from datetime import timedelta

import pytest

from jobs.models import Job
from jobs.services import call_all
from lifecycle.models import Product, ProductMatch
from matching import automatic, compare, index
from matching.models import CheckedVersion, Choice, Decision, Failure
from nvd.models import Vulnerability

from .nvd_files import cve
from .test_matching import author, cpe, data, decide, found, install, nvd, publish, show  # noqa: F401
from .test_matching_failures import broken, worker  # noqa: F401
from .test_nvd_import import clock, imported, site, work  # noqa: F401

pytestmark = pytest.mark.django_db
SUITE = ("example", "suite")
SAFE = "99.0"  # no CVE concerns it


@pytest.fixture
def compared(data, install, decide):
    row = install(SAFE, "suite")
    decide(row, SUITE)
    return row


def run():
    job = Job.objects.create(type=Job.Type.NVD_COMPARE, status="running")
    result = compare.run(job)
    job.delete()
    return result


def test_none_found_after_a_complete_comparison(compared, show):
    """Else the other tests would prove nothing."""
    assert "None found" in show(compared)[0]


@pytest.mark.parametrize("step", ["index", "choice"])
def test_an_unfinished_step_compares_nothing(compared, install, show, monkeypatch, step):
    new = install("98.0", "suite", server="web-2")
    if step == "index":
        monkeypatch.setattr(index, "is_complete", lambda: False)
        monkeypatch.setattr(index, "build", lambda *args: False)
    else:
        monkeypatch.setattr(automatic, "run", lambda *args: False)
    status, message = run()[:2]
    assert status == "done" and "it will continue" in message
    assert not CheckedVersion.objects.filter(version="98.0").exists()
    assert "None found" not in show(new)[0]


def test_the_end_of_the_time_leaves_the_rest_to_the_next_job(
    compared, install, show, monkeypatch, clock
):
    rows = [install(f"{number}.0", "suite", server=f"web-{number}") for number in (97, 98)]
    real, done, now = compare._compare_one, [], [0]

    def slow(*args):
        done.append(args)
        now[0] += compare.SECONDS + 1
        return real(*args)

    with monkeypatch.context() as patch:
        patch.setattr(compare, "monotonic", lambda: now[0])
        patch.setattr(compare, "_compare_one", slow)
        assert "It will continue" in run()[1] and len(done) == 1
    pages = [show(row)[0] for row in rows]
    assert sorted("None found" in page for page in pages) == [False, True]
    clock.now += timedelta(minutes=1)
    call_all([compare.request])
    work()
    assert all("None found" in show(row)[0] for row in rows)


@pytest.mark.parametrize("change", ["deleted", "emptied"])
def test_a_decision_that_changed_during_the_job_is_not_compared(compared, change):
    decision = Decision.objects.get()
    if change == "deleted":
        decision.delete()
    else:
        Choice.objects.all().delete()
    assert compare._compare(decision.pk, "98.0", False) is False
    assert not CheckedVersion.objects.filter(version="98.0").exists()


def test_products_chosen_again_are_not_compared_yet(compared, show):
    """They stay until the worker chooses again, with their former results."""
    Decision.objects.update(is_automatic=True, evaluated="")
    page = "".join(show(compared))
    assert "None found" not in page and "The products are being chosen" in page


def test_a_doubt_is_not_a_no(compared, show):
    """Without any certain product, a person has to decide: nobody said that none applies."""
    Choice.objects.all().delete()
    Decision.objects.update(is_automatic=True, evaluated="x", note="Several products.")
    page = "".join(show(compared))
    assert "No product of the NVD applies" not in page and "Several products." in page


@pytest.mark.parametrize("change", ["decision", "product"])
def test_a_choice_of_a_person_ends_the_wait_after_an_error(
    compared, install, decide, worker, monkeypatch, change
):
    install("98.0", "suite", server="web-2")
    real = compare._compare
    monkeypatch.setattr(compare, "_compare", broken(real, "suite"))
    worker()
    assert Failure.objects.exists() and not worker()
    monkeypatch.setattr(compare, "_compare", real)
    if change == "decision":
        decide(compared, SUITE, ("example", "tool"))
    else:
        product = Product.objects.create(
            name="tool", label="Tool", confirmed_at="2026-12-27T00:00Z"
        )
        ProductMatch.objects.create(component=compared.component, product=product)
    worker()
    assert not Failure.objects.exists()
    assert CheckedVersion.objects.filter(version="98.0").exists()


def test_an_included_code_never_weakens_a_certain_result(data, install, decide, publish):
    """The CVE names the software and the code that it contains: it is affected, not to review."""
    row = install("1.0", "suite")
    row.component.includes = [["example / tool", []]]
    row.component.save()
    decide(row, SUITE)
    both = [cpe(name, versionEndExcluding="2.0") for name in ("suite", "tool")]
    publish(cve("CVE-2026-0080", **nvd(*both)))
    assert found(row)["CVE-2026-0080"] == "affected"


NOTHING = {"configurations": [], "affected": []}


def test_a_cve_without_all_its_products_is_not_linked(data):
    """Else the search of a CVE would say that no server has its products."""
    content = Vulnerability.objects.get(cve="CVE-2026-0010").content

    def is_linked(value):
        return index.is_linked(Vulnerability(cve="CVE-2026-0081", content=value))

    assert is_linked(content)
    # Neither a list without any name, nor a good name beside something that cannot be read.
    unnamed = NOTHING | {"affected": [{"vendor": "n/a", "product": "n/a", "versions": []}]}
    unreadable = json.loads(json.dumps(content).replace("cpe:2.3:a:example:tool:", "cpe:9:tool:"))
    mixed = content | {"configurations": content["configurations"] + unreadable["configurations"]}
    assert mixed != content
    found = [None, {}, NOTHING, unnamed, mixed, content | {"affected": [1]}]
    assert [is_linked(value) for value in found] == [False] * 6
