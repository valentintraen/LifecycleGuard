from django.apps import AppConfig


class NvdConfig(AppConfig):
    name = "nvd"

    def ready(self):
        from jobs.models import Job
        from jobs.schedules import TASKS, Task
        from jobs.services import HANDLERS, OFTEN

        from .feed import HOST
        from .importer import run_full, run_update
        from .services import advance, blocked

        HANDLERS[Job.Type.NVD_FULL] = run_full
        HANDLERS[Job.Type.NVD_UPDATE] = run_update
        TASKS[Job.Type.NVD_UPDATE] = Task(HOST, minimum=2, default=2, blocked=blocked)
        OFTEN.append(advance)
