from django.urls import path

from . import views

urlpatterns = [
    path("system/", views.system_state, name="system_state"),
    path("system/backup/", views.former_backup_page, name="system_backup"),
    path("system/backups/", views.backup_list, name="backup_list"),
    path("system/backups/run/", views.backup_run, name="backup_run"),
    path("system/backups/settings/", views.backup_settings, name="backup_settings"),
    path("system/updates/", views.update_state, name="update_state"),
]
