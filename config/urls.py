from django.urls import include, path

from audit.views import audit_download, audit_list, audit_retention

from .health import health
from .language import set_language
from .theme import set_theme

urlpatterns = [
    path("health/", health, name="health"),
    path("language/", set_language, name="set_language"),
    path("theme/", set_theme, name="set_theme"),
    path("audit/", audit_list, name="audit_list"),
    path("audit/download/", audit_download, name="audit_download"),
    path("audit/retention/", audit_retention, name="audit_retention"),
    path("", include("accounts.urls")),
    path("", include("privacy.urls")),
    path("", include("config_store.urls")),
    path("", include("inventory.urls")),
    path("", include("catalog.urls")),
    path("", include("collect.urls")),
    path("", include("discovery.urls")),
    path("", include("jobs.urls")),
    path("", include("lifecycle.urls")),
    path("", include("vulns.urls")),
    path("", include("nvd.urls")),
    path("", include("scores.urls")),
    path("", include("matching.urls")),
    path("", include("exemptions.urls")),
    path("", include("dashboards.urls")),
    path("", include("notify.urls")),
    path("", include("system.urls")),
    path("", include("api.urls")),
]
