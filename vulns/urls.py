from django.urls import path

from . import views

urlpatterns = [
    path("cves/data/", views.cve_data, name="cve_data"),
    path("cves/data/import/", views.cve_import, name="cve_import"),
]
