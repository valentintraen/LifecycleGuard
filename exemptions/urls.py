from django.urls import path

from . import views

urlpatterns = [
    path(
        "installations/<int:pk>/not-concerned/", views.installation_mark, name="installation_mark"
    ),
    path("not-concerned/<int:pk>/undo/", views.exemption_undo, name="exemption_undo"),
]
