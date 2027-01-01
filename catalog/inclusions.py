"""Code of another software in a component: `mysql_server: InnoDB, C API`. Pure functions."""

MAX_LENGTH = 300


def parse_inclusion(text):
    """[component, or `vendor / product`; [words of the CVEs about this code]]"""
    name, _, words = text.strip().partition(": ")
    name = name.strip().removesuffix(":").strip()
    about = [word.strip() for word in words.split(",") if word.strip()]
    if not name or len(text) > MAX_LENGTH or (words and not about):
        raise ValueError(f"{text[:MAX_LENGTH]!r}: enter a component, or `vendor / product`")
    if product := product_of(name):
        if not all(product):
            raise ValueError(f"{name!r}: enter `vendor / product`")
        name = " / ".join(product)
    return [name, about]


def product_of(name):
    """(vendor, product), or None for the name of a component."""
    if " / " not in f" {name} ":
        return None
    vendor, _, product = f" {name.lower()} ".partition(" / ")
    return vendor.strip(), product.strip()


def inclusion_text(row):
    name, about = row
    return f"{name}: {', '.join(about)}" if about else name
