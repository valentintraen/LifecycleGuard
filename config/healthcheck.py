"""Container health check: calls /health/ the way the proxy does. Exits with 1 on failure."""

import os
import urllib.request

request = urllib.request.Request(
    "http://127.0.0.1:8000/health/",
    headers={"Host": os.environ["SITE_HOST"], "X-Forwarded-Proto": "https"},
)
urllib.request.urlopen(request, timeout=7).close()  # noqa: S310
