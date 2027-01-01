from django.apps import AppConfig


class SystemConfig(AppConfig):
    name = "system"

    def ready(self):
        from dashboards.services import WARNINGS
        from jobs.models import Job
        from jobs.schedules import TASKS, Task
        from jobs.services import HANDLERS, OFTEN

        from .backups import blocked
        from .dumper import check_folder
        from .dumper import run as run_backup
        from .importer import run
        from .releases import HOST
        from .services import warnings

        HANDLERS[Job.Type.VERSIONS] = run
        # After 3 days without an answer, nobody knows: every week would always be too late.
        TASKS[Job.Type.VERSIONS] = Task(HOST, minimum=24, default=24, maximum=48)
        HANDLERS[Job.Type.BACKUP] = run_backup
        TASKS[Job.Type.BACKUP] = Task(
            "No site: the folder of the backups", minimum=6, default=24, blocked=blocked
        )
        OFTEN.append(check_folder)
        WARNINGS.append(warnings)
