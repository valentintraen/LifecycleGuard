"""Message that gives the result of a connection test."""

from django.contrib import messages

from .models import ConnectionStatus


def report(request, name, status):
    if status == ConnectionStatus.OK:
        messages.success(request, f"{name}: connection successful.")
    else:
        label = ConnectionStatus(status).label.lower()
        messages.error(request, f"{name}: connection not established, {label}.")
