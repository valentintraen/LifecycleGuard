from django.urls import path

from . import views

urlpatterns = [
    path("cves/scores/", views.score_data, name="score_data"),
    path("cves/scores/import/", views.score_import, name="score_import"),
]
