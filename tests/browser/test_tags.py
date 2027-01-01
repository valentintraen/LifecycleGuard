"""Tags of the servers: smaller where they are repeated on each line (DSH-16)."""

import pytest
from django.utils import timezone

from accounts.roles import Role
from catalog.models import Component
from collect.models import Installation
from inventory.models import Server, Tag

STYLE = "node => [parseFloat(getComputedStyle(node).fontSize), node.offsetHeight]"


@pytest.fixture
def tagged(transactional_db, clock):
    server = Server.objects.create(name="web-1", address="192.0.2.10")
    for number, color in enumerate(Tag.Color.values):
        server.tags.add(Tag.objects.create(name=f"production {number}", color=color))
    row = Component.objects.create(name="nginx")
    now = timezone.now()
    names = {"name": "nginx", "version": "1.2.0", "full_version": "1.2.0"}
    Installation.objects.create(
        server=server, component=row, origin="package", first_seen=now, last_seen=now, **names
    )


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [360, 1280])
def test_the_tags_of_the_places_are_smaller_and_readable(person, tagged, scheme, width):
    page = person(Role.VIEWER).page
    page.set_viewport_size({"width": width, "height": 800})
    page.emulate_media(color_scheme=scheme)
    found = {}
    for address in ("/servers/", "/dashboards/places/"):
        page.goto(address)
        found[address] = page.locator("main .tag").first.evaluate(STYLE)
    size, height = found["/dashboards/places/"]
    assert 13 <= size < found["/servers/"][0] == 16
    assert height >= 20
