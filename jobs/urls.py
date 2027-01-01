from django.urls import path

from . import views

urlpatterns = [
    path("jobs/", views.job_list, name="job_list"),
    path("jobs/<int:pk>/restart/", views.job_restart, name="job_restart"),
    path("schedules/", views.schedule_list, name="schedule_list"),
    path("schedules/<slug:pk>/edit/", views.schedule_edit, name="schedule_edit"),
    path("schedules/<slug:pk>/run/", views.schedule_run, name="schedule_run"),
]
