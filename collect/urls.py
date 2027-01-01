from django.urls import path

from . import saving, views

urlpatterns = [
    path("installations/<int:pk>/cves/", views.installation_cves, name="installation_cves"),
    path("installations/<int:pk>/close/", views.installation_close, name="installation_close"),
    path("servers/<int:pk>/", views.server_detail, name="server_detail"),
    path("servers/new/", saving.server_create, name="server_create"),
    path("servers/<int:pk>/edit/", saving.server_edit, name="server_edit"),
    path("servers/collect/", views.collect_many, name="collect_many"),
    path("servers/<int:pk>/collect/", views.server_collect, name="server_collect"),
]
