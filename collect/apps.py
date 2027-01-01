from django.apps import AppConfig


class CollectConfig(AppConfig):
    name = "collect"

    def ready(self):
        from catalog.services import PREVIEWS
        from jobs.models import Job
        from jobs.schedules import TASKS, Task
        from jobs.services import HANDLERS

        from .scheduled import request, servers
        from .services import run
        from .trial import preview

        HANDLERS[Job.Type.COLLECT] = run
        PREVIEWS.append(preview)
        # After 3 days without a collection, a server is late: every week would always be too late.
        TASKS[Job.Type.COLLECT] = Task(
            "Your servers, over SSH",
            minimum=2,
            default=24,
            maximum=48,
            servers=servers,
            request=request,
        )
