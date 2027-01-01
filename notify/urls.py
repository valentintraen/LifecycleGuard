from django.urls import path

from . import views

urlpatterns = [
    path("webhooks/", views.webhook_list, name="webhook_list"),
    path("webhooks/address/", views.webhook_address, name="webhook_address"),
    path("webhooks/messages/", views.webhook_messages, name="webhook_messages"),
    path("webhooks/messages/<int:pk>/send/", views.webhook_send, name="webhook_send"),
    path("webhooks/contacts/new/", views.contact_create, name="contact_create"),
    path("webhooks/contacts/<int:pk>/", views.contact_edit, name="contact_edit"),
    path("webhooks/contacts/<int:pk>/test/", views.contact_test, name="contact_test"),
    path("webhooks/contacts/<int:pk>/delete/", views.contact_delete, name="contact_delete"),
    path("webhooks/notifications/new/", views.notification_new, name="notification_new"),
    path(
        "webhooks/notifications/new/<str:template>/",
        views.notification_create,
        name="notification_create",
    ),
    path("webhooks/notifications/<int:pk>/", views.notification_edit, name="notification_edit"),
    path(
        "webhooks/notifications/<int:pk>/test/", views.notification_test, name="notification_test"
    ),
    path(
        "webhooks/notifications/<int:pk>/delete/",
        views.notification_delete,
        name="notification_delete",
    ),
]
