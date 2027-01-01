"""Names of products that look like a component: pure functions."""

import re

# The last word is removed as long as it says nothing: "mysql_server" is MySQL.
ROLES = {"server", "client", "docker", "agent", "common", "core"}

# At the end of a name: `nginx open source`, `Portainer (Community Edition)`, `powershell 7.4`.
# They are given to the product itself, with the same version numbers.
_FREE = {"opensource", "oss", "foss", "community", "ce"}
# These ones can have more code, or their own versions: a person decides.
_PAID = {"enterprise", "ee", "pro"}
_BESIDE_EDITION = {"edition", "editions", "version", "server", "software", "and"}
_VERSION = re.compile(r"v?\d+(?:\.(?:\d+|x))+")


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def slug(text):
    """`Node.js` and `nodejs` are the same name."""
    found = words(text)
    while len(found) > 1 and found[-1] in ROLES:
        found.pop()
    return "".join(found)


def slugs(names):
    """Names to search for a component: python3 is python too."""
    found = {slug(name) for name in names}
    return {name for item in found for name in (item, item.rstrip("0123456789")) if len(name) > 1}


def package_slugs(names):
    """The same for packages, of which none is left out: `R`, `docker` or `agent` can be a software.

    A name that is too common only gives CVEs to review.
    """
    found = {slug(name) for name in names}
    return {name for item in found for name in (item, item.rstrip("0123456789")) if name}


def looks_related(names, vendor, product):
    """`names`: [words]. Does one of them appear entirely in this vendor and product?"""
    own = set(words(f"{vendor} {product}"))
    return any(name and set(name) <= own for name in names)


def own_name(text):
    """Stricter than `slug`: an agent or a client is not the software itself."""
    found = words(text)
    while len(found) > 1 and found[-1] in {"server", "docker"}:
        found.pop()
    return "".join(found)


def is_vendor_known(vendor):
    """`[UNKNOWN]` is not. A name in any alphabet is."""
    return re.sub(r"[\W_]+", "", vendor.lower()) not in ("", "unknown")


def _split_edition(product):
    """(name without its version, and without its edition if it is free, name without both or "")

    `tool pro 7.4` is `tool pro`, the paid edition of `tool`.
    """
    name = re.sub(r"\bopen[\W_]*source\b", "opensource", product.lower().replace("_", " "))
    left = [word.strip(".") for word in re.findall(r"[a-z0-9.+#]+", name)]
    editions, end = set(), len(left)
    for position in range(len(left) - 1, 0, -1):
        word = left[position]
        if word in _FREE | _PAID or _VERSION.fullmatch(word):
            editions.add(word)
        elif word == "free" and left[position + 1 :][:1] in (["edition"], ["version"]):
            editions.add(word)
        elif word in _BESIDE_EDITION or not word:
            continue  # only counts with an edition before it
        else:
            break
        end = position
    if not editions:
        return product.lower(), ""
    base = " ".join(left[:end])
    if not editions & _PAID or editions & (_FREE | {"free"}):
        return base, ""
    return " ".join([base, *(word for word in left[end:] if not _VERSION.fullmatch(word))]), base


def without_edition(product):
    """`nginx_open_source` is nginx. The paid edition keeps its name."""
    return _split_edition(product)[0]


def paid_edition_of(product):
    """`tool` for `tool enterprise server`, or ""."""
    return _split_edition(product)[1]


def is_paid_edition(chosen, other):
    """Is `other` (vendor, product) the paid edition of `chosen`, from the same vendor?"""
    base = paid_edition_of(other[1])
    is_same_vendor = is_vendor_known(other[0]) and words(chosen[0]) == words(other[0])
    return bool(base) and is_same_vendor and is_same_product(chosen, (other[0], base))


def is_one_product(names, groups):
    """`names`: {key: vendor} of products with the same name. `groups`: [{keys named by a CVE}].

    One vendor, or vendors that are all linked by CVEs that name several of them.
    """
    if len({" ".join(words(vendor)) for vendor in names.values()}) == 1:
        return True
    linked, left = set(list(names)[:1]), [group & names.keys() for group in groups]
    while found := [group for group in left if group & linked and group - linked]:
        linked = linked.union(*found)
    return bool(names) and linked == names.keys()


def is_other_name(chosen, other, shared, total):
    """Is `other` (vendor, product) the name that someone else gives to the product `chosen`?

    `shared`: number of its CVEs that name `chosen` too, among `total`. Oracle has an HTTP server
    made from the one of Apache: only a few of its CVEs are shared.
    """
    if not is_same_product(chosen, other):
        return False
    return words(chosen[0]) == words(other[0]) or 2 * shared >= total > 0


def is_described_as(alone, named, analyzed):
    """(certain, perhaps): is it the name that the authors give to a chosen product?

    `analyzed`: number of CVEs that the authors describe with this name only, and that the NVD
    analyzed. The NVD gives `named` of them to the chosen product, and `alone` to nothing else.
    `mariadb / server` is MariaDB, but `nextcloud / security-advisories` is several products.
    """
    is_certain = alone >= 5 and 10 * named >= 9 * analyzed
    return is_certain, alone >= 3 and 2 * named >= analyzed


def is_same_product(first, second):
    """Of two (vendor, product) for one CVE: `apache / http_server`, or `apache http server`.

    A doubt is a "no": a client is not its server.
    """
    return not short_names(*first).isdisjoint(short_names(*second))


def looks_like_part(own, family):
    """Of two (vendor, product): `oracle corporation / mysql shell` for `oracle / mysql`.

    Another product, whose name starts with the one of the family, from the same vendor.
    """
    vendor, family_vendor = words(own[0]), words(family[0])
    is_same_vendor = is_vendor_known(own[0]) and vendor[: len(family_vendor)] == family_vendor
    # `apache tomcat native` for `tomcat`: with, then without the name of the vendor.
    names, starts = (
        (words(one[1]), [word for word in words(one[1]) if word not in vendor])
        for one in (own, family)
    )
    is_longer = any(
        start and name[: len(start)] == start and len(name) > len(start)
        for name, start in zip(names, starts, strict=True)
    )
    return is_same_vendor and is_longer and not is_same_product(own, family)


def is_vendor_only(own, name, others):
    """Did an author without a vendor write the one of `name` as its product?

    `[UNKNOWN] / golang` for `golang / go`. `others`: every product that the NVD names for this CVE.
    With several products of this vendor, nobody knows which one the author means.
    """
    vendor, product = own
    if is_vendor_known(vendor) or not words(product) or words(product) != words(name[0]):
        return False
    return {other for other in others if words(other[0]) == words(name[0])} == {name}


def short_names(vendor, product):
    """The product with and without the name of its vendor."""
    own = re.findall(r"[a-z0-9]+|[+#]+", without_edition(product))  # C++ is not C
    own = [word for word in own if word != "server"] or own
    short = [word for word in own if word not in words(vendor)]
    return {"".join(own), "".join(short)} - {""}
