from django.apps import AppConfig


class ScoresConfig(AppConfig):
    name = "scores"

    def ready(self):
        from jobs.models import Job
        from jobs.schedules import TASKS, Task
        from jobs.services import HANDLERS

        from .feed import HOST
        from .importer import run

        HANDLERS[Job.Type.EPSS_IMPORT] = run
        TASKS[Job.Type.EPSS_IMPORT] = Task(HOST, minimum=24, default=24)
