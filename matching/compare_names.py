"""Which names are among the chosen products."""

from .rules import package_slugs, without_edition


def chooser(choices):
    """The function that says if a vendor and a product are among the choices."""
    return chooser_of((choice.vendor, choice.product) for choice in choices)


def chooser_of(names):
    names = {tuple(name) for name in names}
    return lambda name: name in names or (name[0], "") in names


def packages_named(products, others=()):
    """The packages that can contain these products: those with the same name, or one of `others`.

    `nginx_open_source` is `nginx` for a distribution, and nothing in `http_server` says `httpd`:
    the others are the names of the component and of its packages.
    """
    products = [product for product in products if product]
    return package_slugs([*products, *map(without_edition, products), *others])


def is_about(description, words):
    """A CVE without description can be about anything."""
    text = (description or "").lower()
    return not words or not text or any(word.lower() in text for word in words)
