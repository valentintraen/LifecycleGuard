import gc
import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

application = get_wsgi_application()

from accounts.scope import close_by_default  # noqa: E402 - once the applications are loaded

close_by_default()

# A page can read 200,000 CVEs. By default, the garbage collector looks at all the objects again
# each time that a few hundred more exist, which took a quarter of the time of such a page.
gc.freeze()
gc.set_threshold(50_000, 10, 10)
