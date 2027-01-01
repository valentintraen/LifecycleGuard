from django.urls import path, register_converter

from . import views
from .converters import CveConverter

register_converter(CveConverter, "cve")

urlpatterns = [
    path("", views.home, name="home"),
    path("dashboards/eol/", views.eol_board, name="dashboard_eol"),
    path("dashboards/server/", views.server_board, name="dashboard_server"),
    path("dashboards/pins/", views.pin_board, name="dashboard_pins"),
    path("dashboards/places/", views.place_board, name="dashboard_places"),
    path("dashboards/history/", views.history_board, name="dashboard_history"),
    path("dashboards/export/<slug:table>/", views.dashboard_export, name="dashboard_export"),
    path("changes/", views.change_list, name="change_list"),
    path("software/", views.software_list, name="software_list"),
    path("software/<int:pk>/", views.software_detail, name="software_detail"),
    path("cves/", views.cve_list, name="cve_list"),
    path("cves/<cve:cve>/", views.cve_detail, name="cve_detail"),
    path("calendar/", views.calendar, name="calendar"),
]
