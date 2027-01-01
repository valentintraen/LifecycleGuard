from django.utils import timezone

from accounts import scope

from .models import Token


def _valid():
    return Token.objects.filter(revoked_at=None, expires_on__gte=timezone.now().date())


def limited_to(tag):
    """What a tag limits: see inventory.services.TAG_USES."""
    return [f"API token {token}" for token in _valid().filter(tags=tag)]


def blind(user):
    """Told to the admins: the tokens that see no server."""
    others = _valid().exclude(role=Token.SUPERVISION)  # it needs none
    number = scope.blind(others).count() if user.is_admin else 0
    return (
        [("API tokens that see no server: give them tags", number, "token_list", "")]
        if number
        else []
    )
