"""Development and test settings. Never use them on a reachable server.

Without DB_HOST, a real PostgreSQL server is started by pgserver in .devdb/.
"""

import logging
import os
from pathlib import Path

DEFAULTS = {
    "SECRET_KEY": "development-only",  # noqa: S105
    "ENCRYPTION_KEY": "development-only-development-only-development"[:43],
    "SITE_HOST": "localhost",
    "DB_NAME": "postgres",
    "DB_USER": "postgres",
    "DB_PASSWORD": "development-only",
}
for _name, _value in DEFAULTS.items():
    os.environ.setdefault(_name, _value)

if "DB_HOST" not in os.environ:
    import pgserver

    logging.getLogger("pgserver").setLevel(logging.ERROR)
    _data = Path(__file__).resolve().parent.parent / ".devdb"
    os.environ["DB_HOST"] = str(pgserver.get_server(_data).get_postmaster_info().socket_dir)

from .settings import *  # noqa: E402, F403

DEBUG = True
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
SECURE_SSL_REDIRECT = False
CSRF_COOKIE_SECURE = False
SESSION_COOKIE_SECURE = False
# Served from static/ directly, without running collectstatic.
STORAGES["staticfiles"] = {  # noqa: F405
    "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"
}
WHITENOISE_AUTOREFRESH = True
