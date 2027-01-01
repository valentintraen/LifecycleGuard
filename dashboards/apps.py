from django.apps import AppConfig


class DashboardsConfig(AppConfig):
    name = "dashboards"

    def ready(self):
        from inventory import search

        from .services import describe, select_servers

        search.describe, search.select = describe, select_servers
