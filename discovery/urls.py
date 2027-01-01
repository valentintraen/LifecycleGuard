from django.urls import path

from . import views

urlpatterns = [
    path("suggestions/", views.suggestion_list, name="suggestion_list"),
    path("suggestions/ignore/", views.suggestion_ignore, name="suggestion_ignore"),
    path("suggestions/servers/", views.suggestion_servers, name="suggestion_servers"),
    path("suggestions/<int:pk>/declare/", views.suggestion_declare, name="suggestion_declare"),
]
