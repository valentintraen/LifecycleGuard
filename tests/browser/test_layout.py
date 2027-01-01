"""What the QA of the 1.0.0 saw on the pages. See docs/architecture.md."""

import pytest
from django.contrib.auth import get_user_model

from accounts.roles import Role
from catalog.models import Component
from collect.models import Installation
from inventory.models import ConnectionStatus, Server, Tag
from matching.models import Result
from nvd.models import Vulnerability

from ..test_exemptions import mark  # noqa: F401
from ..test_nvd_import import imported, site  # noqa: F401
from .test_pages import args  # noqa: F401

CONTRAST = """selector => {
  const canvas = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
  const over = (...colors) => {
    canvas.clearRect(0, 0, 1, 1);
    for (const color of colors) { canvas.fillStyle = color; canvas.fillRect(0, 0, 1, 1); }
    return [...canvas.getImageData(0, 0, 1, 1).data].slice(0, 3);
  };
  const light = rgb => {
    const [r, g, b] = rgb.map(v => v / 255)
      .map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
    return .2126 * r + .7152 * g + .0722 * b;
  };
  return [...document.querySelectorAll(selector)].map(node => {
    const parents = [];
    for (let e = node; e; e = e.parentElement) parents.unshift(getComputedStyle(e).backgroundColor);
    const back = over(...parents), text = over(...parents, getComputedStyle(node).color);
    const [a, b] = [light(back), light(text)].sort((x, y) => y - x);
    return (a + .05) / (b + .05);
  });
}"""


def test_the_account_stays_on_the_right_after_a_form(person, clock):
    visitor = person(Role.ADMIN)
    visitor.open("server_create")
    page = visitor.page
    right = "() => innerWidth - document.querySelector('.account').getBoundingClientRect().right"
    before = page.evaluate(right)
    page.fill("[name=name]", "web-1.example.com")
    page.fill("[name=address]", "not an address")
    page.locator("main form button").first.click()
    page.locator(".errorlist").first.wait_for()
    page.wait_for_load_state()
    assert page.locator(".languages").count() == 0  # what was typed would be lost
    assert page.evaluate(right) == before


@pytest.mark.parametrize("size", [(1440, 900), (1440, 2000), (1920, 1080)])
def test_the_color_of_the_panel_goes_to_the_bottom(person, args, size):  # noqa: F811
    visitor = person(Role.ADMIN)
    page = visitor.page
    page.set_viewport_size({"width": size[0], "height": size[1]})
    visitor.open("home")
    area = "() => document.querySelector('.area').getBoundingClientRect().bottom"
    assert page.evaluate(area) >= size[1]
    page.evaluate("scrollTo(0, document.body.scrollHeight)")
    assert page.evaluate(area) >= size[1]
    color = "s => getComputedStyle(document.querySelector(s))"
    assert "linear-gradient" in page.evaluate(f"({color})('.area').backgroundImage")
    assert page.evaluate("document.body.scrollHeight - innerHeight") == page.evaluate("scrollY")


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_the_legend_of_the_priorities_can_be_read(person, args, theme):  # noqa: F811
    visitor = person(Role.ADMIN)
    page = visitor.page
    page.emulate_media(color_scheme=theme)
    visitor.open("cve_list")
    page.locator("details.explain summary").click()
    found = page.evaluate(CONTRAST, "details.explain .badge")
    assert len(found) >= 5 and min(found) >= 7  # the color of the text


LINES = """() => [...document.querySelectorAll('.gauge strong')].map(node => {
  const range = document.createRange();
  range.selectNodeContents(node);
  return new Set([...range.getClientRects()].map(place => place.top)).size;
})"""


def test_a_score_of_ten_is_on_one_line(person, args, clock):  # noqa: F811
    cve = Result.objects.values_list("cve", flat=True)[0]
    metric = {"source": "nvd@nist.gov", "type": "Primary", "version": "3.1", "score": 10.0}
    Vulnerability.objects.update_or_create(
        cve=cve,
        defaults={
            "content": {"scores": [metric], "exploited": ""},
            "modified_at": clock.now,
            "published_at": clock.now,
        },
    )
    visitor = person(Role.ADMIN)
    visitor.open("cve_list")
    for width in (1024, 1440, 1600, 1920):
        visitor.page.set_viewport_size({"width": width, "height": 900})
        found = visitor.page.evaluate(LINES)
        assert found and set(found) == {1}, width


def test_the_table_of_the_servers_in_spanish(person, clock):
    tags = [Tag.objects.create(name=name) for name in ("Production", "Databases", "Exposed")]
    for number, status in enumerate(ConnectionStatus.values):
        server = Server.objects.create(
            name=f"proxy-madrid-{number:02}.example.com",
            address=f"192.0.2.{number + 100}",
            tested_at=clock.now,
            connection_status=status,
            is_suspended=not number,
        )
        server.tags.set(tags)
    old = Component.objects.create(name="old")  # its state is a long word
    for server in Server.objects.all():
        Installation.objects.create(
            server=server, component=old, version="1", first_seen=clock.now, last_seen=clock.now
        )
    visitor = person(Role.ADMIN)
    get_user_model().objects.update(language="es")
    visitor.page.set_viewport_size({"width": 1024, "height": 800})
    visitor.open("server_list")
    extra = """() => {
      const table = document.querySelector('.table');
      return table.scrollWidth - table.clientWidth;
    }"""
    assert visitor.page.evaluate(extra) <= 0


STARTS = """() => [...document.querySelectorAll('td:last-child')]
  .filter(cell => cell.querySelector('button')).map(cell => {
    const range = document.createRange(), edit = cell.querySelector('a').getBoundingClientRect();
    range.selectNodeContents(cell.querySelector('button'));
    return [...range.getClientRects()].map(line => line.left - edit.left);
  })"""


def test_run_now_is_aligned_with_edit(person, args):  # noqa: F811
    visitor = person(Role.ADMIN)
    get_user_model().objects.update(language="fr")
    visitor.page.set_viewport_size({"width": 1024, "height": 800})
    visitor.open("schedule_list")
    found = visitor.page.evaluate(STARTS)
    assert found and all(abs(left) < 1 for row in found for left in row)


def test_the_buttons_do_not_touch_select_all(person, args):  # noqa: F811
    visitor = person(Role.ADMIN)
    visitor.open("suggestion_list")
    gap = """() => {
      const [form, links] = ['#selection', '.selection'].map(name => document.querySelector(name));
      return links.getBoundingClientRect().top - form.getBoundingClientRect().bottom;
    }"""
    assert visitor.page.evaluate(gap) >= 8
