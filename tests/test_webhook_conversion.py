"""Migrations 0004 to 0007 of `notify`: a former webhook tells the same things, and none twice."""

import pytest
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

BEFORE, AFTER = [("notify", "0003_tags")], [("notify", "0007_after_conversion")]


def migrate(target):
    executor = MigrationExecutor(connection)
    executor.migrate(target)
    return executor.loader.project_state(target).apps


@pytest.fixture
def former(transactional_db):
    """The tables of 1.0.0rc1. The last ones come back at the end, for the other tests."""
    yield migrate(BEFORE)
    migrate(AFTER)


def test_webhooks_become_contacts_with_notifications(former):
    now = timezone.now()
    tag = former.get_model("inventory", "Tag").objects.create(name="Web")
    component = former.get_model("catalog", "Component").objects.create(name="tool")
    Webhook, Known = (former.get_model("notify", name) for name in ("Webhook", "Known"))
    former.get_model("notify", "Watch").objects.create(pk=1, started_at=now, succeeded_at=now)
    chat = Webhook.objects.create(
        name="Chat",
        place="chat.example.com",
        encrypted_url="kept",
        events=["cve", "change"],
        threshold=2,
        is_limited=True,
    )
    chat.tags.add(tag)
    chat.ignored.add(component)
    Webhook.objects.create(name="Silent", is_enabled=False)
    name = "N" * 100
    Webhook.objects.create(name=name, events=["eol"])
    Webhook.objects.create(name=name[:-1] + "x", events=["eol"])
    for event in ("cve", "change"):
        Known.objects.create(
            webhook=chat, event=event, key="1:a", servers=[1], level=2, told_at=now
        )
    chat.deliveries.create(event="cve", title="Title")

    apps = migrate(AFTER)
    Contact, Notification = (apps.get_model("notify", name) for name in ("Contact", "Notification"))
    assert Contact.objects.count() == 4 and not Contact.objects.get(name="Silent").is_enabled
    contact = Contact.objects.get(name="Chat")
    assert (contact.place, contact.encrypted_url) == ("chat.example.com", "kept")
    assert contact.deliveries.get().title == "Title"
    found = {row.template: row for row in contact.notifications.all()}
    assert found.keys() == {"cve", "installed", "removed", "updated"}
    for row in found.values():
        assert (row.threshold, row.is_limited, row.looked_at) == (2, True, now)
        assert (row.grouping, row.frequency, row.next_at) == ("all", "now", None)
        assert row.tags.get().name == "Web" and row.ignored.get().name == "tool"
        known = row.known.get()
        assert (known.key, known.servers, known.level, known.told_at) == ("1:a", [1], 2, now)
    assert found["cve"].name == "Chat: new CVEs"
    names = set(Notification.objects.filter(template="eol").values_list("name", flat=True))
    assert len(names) == 2 and all(len(name) <= 100 for name in names)
