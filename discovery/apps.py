from django.apps import AppConfig


class DiscoveryConfig(AppConfig):
    name = "discovery"

    def ready(self):
        from jobs.models import Job
        from jobs.services import HANDLERS

        from .services import run

        # Never in jobs.schedules.TASKS: only an admin asks for it (CAT-9).
        HANDLERS[Job.Type.DISCOVER] = run
