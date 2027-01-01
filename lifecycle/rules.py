"""Business rules: pure functions."""

import re
from datetime import timedelta
from fnmatch import translate
from urllib.parse import urlsplit

from catalog.commands import image_matches

MAX_AGE = timedelta(days=7)


def is_stale(dated_at, now):
    """Data that was never imported is stale too."""
    return dated_at is None or now - dated_at > MAX_AGE


def address_of(text):
    """The address of a page, or "" when the text is something else: only a page becomes a link."""
    try:
        parts = urlsplit(text)
        is_page = parts.scheme in ("https", "http") and bool(parts.hostname)
    except ValueError:
        return ""
    return text if is_page and not re.search(r"\s", text) else ""


# Suggestion of products

MAX_SUGGESTIONS = 5
# "postgresql_server" is PostgreSQL. The last word is removed as long as it says nothing.
_ROLES = {"server", "client", "docker", "agent", "common", "core"}


def _key(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def variants(text):
    """`python3-server`, then `python3`, then `python`."""
    words = _key(text).split("-")
    names = ["-".join(words)]
    while len(words) > 1 and words[-1] in _ROLES:
        words.pop()
        names.append("-".join(words))
    if short := names[-1].rstrip("0123456789"):
        names.append(short.strip("-"))
    return names


def own_names(text):
    """Stricter than `variants`: an agent or a client is not the software itself."""
    words = _key(text).split("-")
    while len(words) > 1 and words[-1] in {"server", "docker"}:
        words.pop()
    name = "-".join(words)
    return [item for item in (_key(text), name, name.rstrip("0123456789").strip("-")) if item]


def _package_url(text):
    """`pkg:deb/ubuntu/nginx` is ("package", "nginx"). Other identifiers are not used."""
    kind, _, rest = text.removeprefix("pkg:").partition("/")
    name = re.split(r"[@?#]", rest)[0]
    if not text.startswith("pkg:") or not name:
        return None
    if kind in ("deb", "rpm"):
        return "package", name.rpartition("/")[2]
    if kind == "docker":
        return "docker", name.removeprefix("library/")
    return None


class Suggester:
    """`products` contains (name, label, aliases, identifiers)."""

    def __init__(self, products):
        self.names, self.packages, self.images = {}, {}, {}
        self.shared = set()  # aliases of several products
        for name, _, _, identifiers in products:
            self.names[_key(name)] = name
            for item in filter(None, map(_package_url, identifiers)):
                index = self.packages if item[0] == "package" else self.images
                index.setdefault(item[1], []).append(name)
        # A name always wins over the alias or the label of another product.
        for name, label, aliases, _ in products:
            for other in (*aliases, label):
                if self.names.setdefault(_key(other), name) != name:
                    self.shared.add(_key(other))
        self.shared -= {_key(name) for name, *_ in products}

    def suggest(self, name, hint, detectors):
        """Return [(product name, reason)], the most likely first. `detectors`: (type, target)."""
        found = {}
        if hint and (product := self.names.get(_key(hint))):
            found[product] = "named by the catalog"
        for candidate in variants(name):
            if product := self.names.get(candidate):
                found.setdefault(product, "same name")
        for type_, target in detectors:
            for product in self._by_detector(type_, target):
                found.setdefault(
                    product, "same package" if type_ == "package" else "same Docker image"
                )
        return list(found.items())[:MAX_SUGGESTIONS]

    def reliable(self, name, hint, detectors):
        """(product name, reason) when there is no doubt, else (None, why)."""
        if hint and _key(hint) in self.names and _key(hint) not in self.shared:
            return self.names[_key(hint)], "named by the catalog"
        exact = _key(name)
        found = [exact] if exact in self.names else [n for n in own_names(name) if n in self.names]
        products = {self.names[item] for item in found}
        others = {product for item in detectors for product in self._by_detector(*item)}
        if not products:
            why = "only its package or image suggests one" if others else "no product has its name"
            return None, why
        if len(products) > 1 or self.shared & set(found) or (others and not products & others):
            return None, "several products are possible"
        return products.pop(), "same name"

    def names_it(self, product, name, detectors):
        """Do the name, a package or an image say that the component is this product?

        A hint is not enough: it can be the product whose dates are used.
        """
        found = {self.names.get(item) for item in own_names(name)}
        return product in found.union(*(self._by_detector(*item) for item in detectors))

    def _by_detector(self, type_, target):
        if type_ == "package":
            if target in self.packages:
                return self.packages[target]
            if re.search(r"[*?\[]", target):
                matches = re.compile(translate(target)).match
                return [
                    name
                    for package in self.packages
                    if matches(package)
                    for name in self.packages[package]
                ]
        elif type_ == "docker":
            return [
                name
                for image in self.images
                if image_matches(image, target)
                for name in self.images[image]
            ]
        return []
