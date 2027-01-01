from django.contrib.auth import get_user_model

from .models import AuditEntry


def user_of(author):
    """The account behind an action, or None: the worker, or an application that uses the API."""
    return author if isinstance(author, get_user_model()) else None


def record(author, action, obj, details=None, name="", kind=""):
    """Add an audit entry. Call it in the transaction of the change; never pass a secret value.

    `author`: a user, or a token of the API, which has the same method `get_username`.
    `name` replaces the name of the object, for an entry about several of them.
    `kind` replaces its type, for what is not an object: `obj` is then None.
    """
    return AuditEntry.objects.create(
        author=user_of(author),
        author_name=author.get_username() if author else "",
        action=action,
        object_type=kind or obj._meta.verbose_name,
        object_name=(name or str(obj))[:200],
        details=details or {},
    )
