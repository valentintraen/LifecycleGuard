from django.apps import AppConfig


class NotifyConfig(AppConfig):
    name = "notify"

    def ready(self):
        from config.crypto import STORED
        from dashboards.services import WAITING
        from inventory.services import TAG_USES
        from jobs.models import Job
        from jobs.services import HANDLERS, OFTEN

        from .sender import run
        from .services import limited_to, not_sent, request_due, stored_secrets

        HANDLERS[Job.Type.NOTIFY] = run
        OFTEN.append(request_due)
        STORED.append(stored_secrets)
        TAG_USES.append(limited_to)
        WAITING.append(not_sent)
