from django.urls import path

from . import views

urlpatterns = [
    path("cves/nvd/", views.nvd_data, name="nvd_data"),
    path("cves/nvd/import/", views.nvd_import, name="nvd_import"),
]
