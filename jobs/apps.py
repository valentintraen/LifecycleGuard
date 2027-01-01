from django.apps import AppConfig


class JobsConfig(AppConfig):
    name = "jobs"

    def ready(self):
        from audit.retention import delete_old_entries
        from inventory.services import TAG_USES

        from .schedules import limited_to, run_due
        from .services import OFTEN

        OFTEN.append(run_due)
        OFTEN.append(delete_old_entries)
        TAG_USES.append(limited_to)
