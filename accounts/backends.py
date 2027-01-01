import logging

from django.contrib.auth.backends import ModelBackend
from django.db import transaction
from django.utils import timezone

from .models import User
from .roles import after_failure, is_locked
from .signals import account_event

logger = logging.getLogger(__name__)


class LockoutBackend(ModelBackend):
    """Password check with a temporary lock after repeated failures.

    The row lock makes simultaneous attempts on one account wait for each other, so they cannot
    exceed the limit. Every refusal takes the time of a password check and looks the same from
    outside: it does not reveal whether the account exists.
    """

    @transaction.atomic
    def authenticate(self, request, username=None, password=None, **kwargs):
        if username is None or password is None:
            return None
        username = User.normalize_username(username)
        user = User.objects.select_for_update().filter(username=username).first()
        if user is None:
            User().set_password(password)
            # The value typed is not logged: it may be a password entered in the wrong field.
            logger.warning("Login refused: unknown username")
            return None

        password_ok = user.check_password(password)
        now = timezone.now()
        if not user.is_active or is_locked(user.locked_until, now):
            # Attempts made during a lock do not extend it.
            logger.warning("Login refused: user %s is inactive or locked", user.pk)
            return None

        if password_ok:
            if user.failed_logins or user.locked_until:
                user.failed_logins, user.locked_until = 0, None
                user.save(update_fields=["failed_logins", "locked_until"])
            return user

        user.failed_logins, user.locked_until = after_failure(user.failed_logins, now)
        user.save(update_fields=["failed_logins", "locked_until"])
        action = "account locked" if user.locked_until else "login failed"
        account_event.send(User, action=action, user=user, author=None, details={})
        return None
