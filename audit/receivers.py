from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver

from accounts.signals import account_event

from .log import record


@receiver(account_event)
def on_account_event(sender, action, user, author, details, **kwargs):
    record(author, action, user, details)


@receiver(user_logged_in)
def on_login(sender, user, **kwargs):
    record(user, "logged in", user)
