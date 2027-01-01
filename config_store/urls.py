from django.urls import path

from . import views

urlpatterns = [path("settings/internet/", views.internet_access, name="internet_access")]
