from django.apps import AppConfig


class VulnsConfig(AppConfig):
    name = "vulns"

    def ready(self):
        from jobs.models import Job
        from jobs.schedules import TASKS, Task
        from jobs.services import AT_START, HANDLERS

        from .importer import run
        from .services import compare_outdated
        from .sources import DATABASES

        HANDLERS[Job.Type.CVE_IMPORT] = run
        hosts = " and ".join(sorted({database.host for database in DATABASES}))
        TASKS[Job.Type.CVE_IMPORT] = Task(hosts, minimum=6, default=24)
        AT_START.append(compare_outdated)
