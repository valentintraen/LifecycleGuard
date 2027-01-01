from django.urls import path

from . import views

urlpatterns = [
    path("servers/", views.server_list, name="server_list"),
    path("servers/manage/", views.server_admin, name="server_admin"),
    path("servers/bulk/", views.server_bulk, name="server_bulk"),
    path("servers/host-keys/", views.host_key_list, name="host_key_list"),
    path("servers/<int:pk>/delete/", views.server_delete, name="server_delete"),
    path("servers/<int:pk>/decommission/", views.server_decommission, name="server_decommission"),
    path("servers/<int:pk>/return/", views.server_return, name="server_return"),
    path("servers/<int:pk>/test/", views.server_test, name="server_test"),
    path("servers/<int:pk>/approve/", views.server_approve, name="server_approve"),
    path("tags/", views.tag_list, name="tag_list"),
    path("tags/new/", views.tag_create, name="tag_create"),
    path("tags/<int:pk>/", views.tag_edit, name="tag_edit"),
    path("tags/<int:pk>/delete/", views.tag_delete, name="tag_delete"),
    path("ssh-profiles/", views.profile_list, name="profile_list"),
    path("ssh-profiles/new/", views.profile_create, name="profile_create"),
    path("ssh-profiles/<int:pk>/", views.profile_edit, name="profile_edit"),
    path("ssh-profiles/<int:pk>/delete/", views.profile_delete, name="profile_delete"),
]
