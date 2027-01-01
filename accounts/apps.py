from django.apps import AppConfig


class AccountsConfig(AppConfig):
    name = "accounts"

    def ready(self):
        from dashboards.services import WAITING
        from inventory.services import TAG_USES

        from .services import blind, limited_to

        TAG_USES.append(limited_to)
        WAITING.append(blind)
