from django.apps import AppConfig


class PrivacyConfig(AppConfig):
    name = "privacy"

    def ready(self):
        from jobs.services import OFTEN

        from .services import delete_expired_sessions

        OFTEN.append(delete_expired_sessions)
