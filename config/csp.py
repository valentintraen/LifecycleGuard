"""Content-Security-Policy: a browser refuses anything the application does not need.

The pages have no script and no inline style, so injected ones are never run. Django 6 has a
built-in equivalent, which can replace this module after the next LTS release.
"""

from django.conf import settings

POLICY = "; ".join(
    [
        "default-src 'none'",
        "style-src 'self'",
        "img-src 'self'",
        "form-action 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
    ]
)


class ContentSecurityPolicyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        # In development, the error pages of Django need their inline styles.
        if not (settings.DEBUG and response.status_code in (404, 500)):
            response["Content-Security-Policy"] = POLICY
        return response
