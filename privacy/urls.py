from django.urls import path

from . import views

urlpatterns = [
    path("users/<int:pk>/export/", views.user_export, name="user_export"),
    path("users/deleted/", views.user_deleted_list, name="user_deleted_list"),
    path("users/deleted/anonymize/", views.user_anonymize, name="user_anonymize"),
]
