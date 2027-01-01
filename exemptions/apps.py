from django.apps import AppConfig


class ExemptionsConfig(AppConfig):
    name = "exemptions"

    def ready(self):
        from audit.changes import DELETED_TOO
        from jobs.services import OFTEN

        from .services import deleted_with, review

        OFTEN.append(review)
        DELETED_TOO.append(deleted_with)
