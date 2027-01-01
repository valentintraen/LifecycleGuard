"""Search of servers, shared by the list and by the collection of its content."""

from django.db.models import Q

from config.sorting import Column, Ordered, Sorting

from .forms import ServerFilterForm
from .models import ConnectionStatus, Server, in_service


def describe(servers):
    """{server key: its state} of these servers. Given by `dashboards`, which knows the versions."""
    return {}


def select(state, is_late, is_decommissioned=False):
    """Keys of the servers with this state. Given by `dashboards` too."""
    raise NotImplementedError


# The most urgent first. "Unknown" is not among them: it is not a position.
_STATES = ["ENDED", "ENDING", "SUPPORTED"]
_FAILURES = [status for status in ConnectionStatus if status != ConnectionStatus.OK]


def _state(row):
    """Supported, but not collected for a long time: nobody knows if it still is."""
    state = row["state"]
    name = state and state.state.name
    if name == "SUPPORTED" and state.is_old:
        return None
    return _STATES.index(name) if name in _STATES else None


def _connection(row):
    status = row["connection_status"]
    if not status and row["pending_host_key"] and not row["decommissioned_at"]:
        status = ConnectionStatus.HOST_KEY_NEW
    order = [*_FAILURES, ConnectionStatus.OK]
    return order.index(status) if status in order else None


COLUMNS = {
    "name": Column("Name", lambda row: row["name"].lower()),
    "eol": Column(
        "End of life",
        _state,
        unknown="Something could not be determined, or nothing was collected for more than 3 days.",
    ),
    "status": Column(
        "Status", lambda row: 2 if row["decommissioned_at"] else int(row["is_suspended"])
    ),
    "connection": Column(
        "Connection",
        _connection,
        unknown="The connection was never tested.",
        note="Those that failed come together, before those that are connected.",
    ),
}


def sorted_servers(params):
    """(filter form, servers in the order asked for, Sorting)"""
    form, servers = filtered_servers(params)
    sorting = Sorting(COLUMNS, params.get("sort"))
    if not sorting.column:
        return form, servers, sorting
    names = ["pk", "name", "is_suspended", "decommissioned_at"]
    names += ["connection_status", "pending_host_key"]
    rows = list(servers.values(*names))
    states = describe([row["pk"] for row in rows]) if sorting.name == "eol" else {}
    for row in rows:
        row["state"] = states.get(row["pk"])
    return form, Ordered(servers, [row["pk"] for row in sorting.apply(rows)]), sorting


def filtered_servers(params):
    """Return the filter form and the servers it selects. An invalid filter is ignored."""
    form = ServerFilterForm(params)
    form.is_valid()
    filters = form.cleaned_data
    servers = Server.objects.select_related("profile").prefetch_related("tags")
    if query := filters.get("q"):
        servers = servers.filter(Q(name__icontains=query) | Q(address__icontains=query))
    if tag := filters.get("tag"):
        servers = servers.filter(tags=tag)
    status = filters.get("status")
    is_decommissioned = status == "decommissioned"
    if is_decommissioned:
        servers = servers.exclude(decommissioned_at=None)
    else:
        servers = in_service(servers)
    if status in ("active", "suspended"):
        servers = servers.filter(is_suspended=status == "suspended")
    state, seen = filters.get("state"), filters.get("seen")
    if state or seen:
        servers = servers.filter(pk__in=select(state, bool(seen), is_decommissioned))
    return form, servers
