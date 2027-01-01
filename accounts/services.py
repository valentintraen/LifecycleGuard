"""Every change to an account goes through here: one transaction, one audit entry."""

from django.db import transaction

from . import scope
from .models import User
from .roles import Role, changed_fields
from .signals import account_event


class LastAdminError(Exception):
    """The change would leave the application without an active admin."""


def _emit(action, user, author, details=None):
    account_event.send(User, action=action, user=user, author=author, details=details or {})


def _names(tags):
    return ", ".join(sorted(tag.name for tag in tags))


def _protect_last_admin(pk):
    # Locking every active admin stops two admins from removing each other at the same time.
    admins = User.objects.select_for_update().filter(role=Role.ADMIN, is_active=True)
    if [admin.pk for admin in admins.order_by("pk")] == [pk]:
        raise LastAdminError


@transaction.atomic
def create_user(author, user, password, tags=()):
    user.set_password(password)
    user.must_change_password = True
    user.save()
    user.tags.set(tags)
    details = {"role": user.role} | ({"tags": _names(tags)} if tags else {})
    _emit("user created", user, author, details)


@transaction.atomic
def update_user(author, pk, *, role, is_active, tags=None):
    if role != Role.ADMIN or not is_active:
        _protect_last_admin(pk)
    user = User.objects.select_for_update().get(pk=pk)
    after = {"role": role, "is_active": is_active}
    changes = changed_fields({name: getattr(user, name) for name in after}, after)
    if tags is not None:
        changes |= changed_fields({"tags": _names(user.tags.all())}, {"tags": _names(tags)})
        user.tags.set(tags)
    if changes:
        user.role, user.is_active = role, is_active
        user.save(update_fields=["role", "is_active"])
        _emit("user updated", user, author, changes)


@transaction.atomic
def delete_user(author, pk):
    _protect_last_admin(pk)
    user = User.objects.select_for_update().get(pk=pk)
    _emit("user deleted", user, author, {"role": user.role})
    user.delete()


@transaction.atomic
def set_temporary_password(author, pk, password):
    """Also unlocks the account, and ends its open sessions."""
    user = User.objects.select_for_update().get(pk=pk)
    user.set_password(password)
    user.must_change_password = True
    user.failed_logins, user.locked_until = 0, None
    user.save()
    _emit("temporary password set", user, author)


@transaction.atomic
def unlock_user(author, pk):
    user = User.objects.select_for_update().get(pk=pk)
    if user.locked_until or user.failed_logins:
        user.failed_logins, user.locked_until = 0, None
        user.save(update_fields=["failed_logins", "locked_until"])
        _emit("account unlocked", user, author)


@transaction.atomic
def change_own_password(user, password):
    user.set_password(password)
    user.must_change_password = False
    user.save(update_fields=["password", "must_change_password"])
    _emit("password changed", user, user)


def limited_to(tag):
    """What a tag limits: see inventory.services.TAG_USES."""
    return [f"User {user}" for user in User.objects.exclude(role=Role.ADMIN).filter(tags=tag)]


def blind_accounts():
    return scope.blind(User.objects.exclude(role=Role.ADMIN))


def blind(user):
    """Told to the admins: the accounts that see no server."""
    if not user.is_admin:
        return []
    number = blind_accounts().filter(is_active=True).count()
    return [("Users who see no server: give them tags", number, "user_list", "")] if number else []
