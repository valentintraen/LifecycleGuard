from django.urls import path

from . import views

urlpatterns = [
    path("api-tokens/", views.token_list, name="token_list"),
    path("api-tokens/new/", views.token_create, name="token_create"),
    path("api-tokens/<int:pk>/", views.token_edit, name="token_edit"),
    path("api-tokens/<int:pk>/revoke/", views.token_revoke, name="token_revoke"),
    path("api/v1/status/", views.api_status, name="api_status"),
    path("api/v1/servers/", views.api_servers, name="api_servers"),
    path("api/v1/servers/<int:pk>/", views.api_server, name="api_server"),
    path("api/v1/servers/<int:pk>/components/", views.api_components, name="api_components"),
    path("api/v1/servers/<int:pk>/cves/", views.api_cves, name="api_cves"),
    path("api/v1/cves/<cve:cve>/", views.api_cve, name="api_cve"),
    path("api/v1/software/", views.api_software, name="api_software"),
    path(
        "api/v1/software/<int:pk>/servers/",
        views.api_software_servers,
        name="api_software_servers",
    ),
    path("api/v1/collections/", views.api_collections, name="api_collections"),
    path("api/v1/collections/<int:pk>/", views.api_job, name="api_job"),
    path("api/<path:rest>", views.api_unknown, name="api_unknown"),
]
