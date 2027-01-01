from django.contrib.auth.models import AbstractBaseUser, BaseUserManager
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.db import models, transaction
from django.utils import timezone

from .roles import Role, is_locked, role_allows
from .signals import account_event


class UserManager(BaseUserManager):
    def get_by_natural_key(self, username):
        return self.get(username=self.model.normalize_username(username))

    @transaction.atomic
    def create_superuser(self, username, password=None):
        """Called by `manage.py createsuperuser`, which creates the first admin."""
        user = self.model(username=self.model.normalize_username(username), role=Role.ADMIN)
        user.set_password(password)
        user.save(using=self._db)
        account_event.send(
            User, action="user created", user=user, author=None, details={"role": user.role}
        )
        return user


class User(AbstractBaseUser):
    username = models.CharField(
        max_length=150,
        unique=True,
        validators=[UnicodeUsernameValidator()],
        help_text="Letters, digits and @ . + - _ only. Upper and lower case are equivalent.",
        error_messages={"unique": "A user with that username already exists."},
    )
    role = models.CharField(max_length=10, choices=Role.choices, default=Role.VIEWER)
    is_active = models.BooleanField(
        "active", default=True, help_text="An inactive user cannot log in."
    )
    # Of the interface. Empty until the person chooses one: see config/language.py.
    language = models.CharField(max_length=5, blank=True, editable=False)
    # Servers that a viewer or a manager can see: see scope.py. An admin sees all of them.
    tags = models.ManyToManyField(
        "inventory.Tag",
        blank=True,
        related_name="+",
        verbose_name="tags of the visible servers",
        help_text="A viewer or a manager only sees the servers that have one of these tags. "
        "Without any, they see none. An admin sees every server.",
    )
    must_change_password = models.BooleanField(default=False)
    failed_logins = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    USERNAME_FIELD = "username"
    REQUIRED_FIELDS = []

    objects = UserManager()

    class Meta:
        ordering = ["username"]

    @classmethod
    def normalize_username(cls, username):
        return super().normalize_username(username).lower()

    @property
    def is_locked(self):
        return is_locked(self.locked_until, timezone.now())

    @property
    def is_admin(self):
        return self.role == Role.ADMIN

    @property
    def is_manager(self):
        return role_allows(self.role, Role.MANAGER)
