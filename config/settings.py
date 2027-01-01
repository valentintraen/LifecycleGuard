"""Production settings. Everything secret or site-specific comes from the environment."""

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from .crypto import parse_keys


def required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ImproperlyConfigured(f"Missing environment variable: {name}")
    return value


BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = required("SECRET_KEY")
try:
    ENCRYPTION_KEYS = parse_keys(required("ENCRYPTION_KEY"))
except ValueError as error:
    raise ImproperlyConfigured(f"Invalid ENCRYPTION_KEY: {error}") from None
SITE_HOST = required("SITE_HOST")
DEBUG = False
ALLOWED_HOSTS = [SITE_HOST]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": required("DB_HOST"),
        "PORT": os.environ.get("DB_PORT", "5432"),
        "NAME": required("DB_NAME"),
        "USER": required("DB_USER"),
        "PASSWORD": required("DB_PASSWORD"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
        "OPTIONS": {"connect_timeout": 5},
    }
}
# Only given to the container `migrate`, which creates this role: see system.database.
APP_DB_PASSWORD = os.environ.get("APP_DB_PASSWORD", "")
# Given to `migrate` and `worker`, never to `web`.
BACKUP_DB_PASSWORD = os.environ.get("BACKUP_DB_PASSWORD", "")
# On the machine, only to display it: the worker has this folder as system.folders.ROOT.
BACKUP_DIR = os.environ.get("BACKUP_DIR", "")
POSTGRES_PROGRAMS = "/usr/lib/postgresql/17/bin"

INSTALLED_APPS = [
    "django.forms",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "audit",
    "config_store",
    "inventory",
    "catalog",
    "jobs",
    "collect",
    "discovery",
    "lifecycle",
    "vulns",
    "nvd",
    "scores",
    "matching",
    "exemptions",
    "dashboards",
    "notify",
    "system",
    "api",
    "privacy",
]

MIDDLEWARE = [
    # First: the static files and the errors have the policy too.
    "config.csp.ContentSecurityPolicyMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "config.language.LanguageMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "accounts.access.AccessMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "config.navigation.navigation",
                "config.language.languages",
                "config.theme.theme",
            ],
            "builtins": [
                "django.templatetags.i18n",
                "config.language",
                "config.filters",
                "config.sorting",
            ],
        },
    }
]

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

AUTH_USER_MODEL = "accounts.User"
AUTHENTICATION_BACKENDS = ["accounts.backends.LockoutBackend"]
_VALIDATORS = "django.contrib.auth.password_validation"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": f"{_VALIDATORS}.UserAttributeSimilarityValidator"},
    {"NAME": f"{_VALIDATORS}.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": f"{_VALIDATORS}.CommonPasswordValidator"},
    {"NAME": f"{_VALIDATORS}.NumericPasswordValidator"},
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "home"
LOGOUT_REDIRECT_URL = "login"
SESSION_COOKIE_AGE = 12 * 3600

# Safe because only the proxy can reach this application, and it overwrites the header.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_SECURE = True
# Browsers apply HSTS to a host name whatever the port: on localhost, it would break
# every other local HTTP service.
SECURE_HSTS_SECONDS = 0 if SITE_HOST == "localhost" else 30 * 24 * 3600
# Covering subdomains or joining the preload list would bind other sites of the same domain.
SILENCED_SYSTEM_CHECKS = ["security.W005", "security.W021"]

LANGUAGE_CODE = "en"
LANGUAGES = [("en", "English"), ("fr", "Français"), ("es", "Español")]
LOCALE_PATHS = [BASE_DIR / "locale"]
FORMAT_MODULE_PATH = "config.formats"
MESSAGE_STORAGE = "config.language.MessageStorage"
FORM_RENDERER = "django.forms.renderers.TemplatesSetting"  # templates/django/forms
TIME_ZONE = "UTC"
# In containers, its own networks are the stack and nothing else: see config_store/addresses.py.
REFUSE_OWN_NETWORKS = os.environ.get("REFUSE_OWN_NETWORKS", "") == "yes"
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"refusals": {"()": "config.logs.OneLineForARefusal"}},
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "INFO"},
    # Paramiko describes every connection; failures are reported by the application.
    "loggers": {
        "paramiko": {"level": "CRITICAL"},
        "django.request": {"filters": ["refusals"]},
    },
}
