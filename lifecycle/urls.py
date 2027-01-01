from django.urls import path

from . import views

urlpatterns = [
    path("eol/", views.eol_list, name="eol_list"),
    path("eol/import/", views.eol_import, name="eol_import"),
    path("eol/confirm/", views.eol_confirm, name="eol_confirm"),
    path("eol/automatic/", views.eol_automatic, name="eol_automatic"),
    path("eol/components/<int:pk>/", views.eol_match, name="eol_match"),
    path("eol/components/<int:pk>/dates/new/", views.eol_date_add, name="eol_date_add"),
    path("eol/dates/<int:pk>/delete/", views.eol_date_delete, name="eol_date_delete"),
]
