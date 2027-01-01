"""Collections requested by the schedule."""

from inventory.models import Server, in_service
from jobs.models import Job
from jobs.services import enqueue


def servers(schedule):
    """Those that the schedule contacts, each one once.

    Neither a suspended server nor a decommissioned one.
    """
    found = in_service(Server.objects).filter(is_suspended=False)
    if schedule.is_limited:
        found = found.filter(tags__in=schedule.tags.all()).distinct()
    return list(found)


def request(author, chosen):
    return enqueue(author, Job.Type.COLLECT, chosen)
