import re

import pytest
from django.conf import settings
from django.contrib.staticfiles import finders

STATIC = settings.BASE_DIR / "static"
CSS = (STATIC / "style.css").read_text() + (STATIC / "dark.css").read_text()
ROOTS = re.findall(r":root \{(.*?)\}", CSS, re.DOTALL)


def test_login_page_has_the_icons_and_both_logos(client, db):
    content = client.get("/login/").content.decode()
    images = re.findall(r'"/static/(brand/[^"]+)"', content)
    assert sorted(images) == [
        "brand/apple-touch-icon.png",
        "brand/favicon.ico",
        "brand/favicon.svg",
        "brand/logo-dark.svg",
        "brand/logo.svg",
    ]
    assert all(finders.find(image) for image in images)
    assert 'alt="LifecycleGuard"' in content


def test_readme_images_exist():
    text = (settings.BASE_DIR / "README.md").read_text()
    images = re.findall(r'(?:src|srcset)="([^"]+)"', text)
    assert len(images) == 2
    assert all((settings.BASE_DIR / image).is_file() for image in images)


def variables(theme):
    light, dark = (dict(re.findall(r"--([\w-]+): ([^;]+);", root)) for root in ROOTS)
    return light if theme == "light" else light | dark


def luminance(values, name):
    value = values[name]
    if match := re.fullmatch(r"var\(--([\w-]+)\)", value):
        return luminance(values, match[1])
    digits = value.removeprefix("#")
    if len(digits) == 3:
        digits = "".join(digit * 2 for digit in digits)
    channels = [int(digits[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    red, green, blue = (
        c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels
    )
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


TEXT = [
    *((text, back) for text in ("text", "muted", "accent", "danger") for back in ("bg", "panel")),
    ("text", "notice"),
    ("text", "warning"),
    ("accent", "notice"),
    ("accent", "warning"),
    ("on-accent", "accent"),
    ("on-accent", "danger"),
]
GRAPHICS = [(front, back) for front in ("field", "accent", "brand") for back in ("bg", "panel")]


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize(
    ("front", "back", "minimum"), [(*p, 4.5) for p in TEXT] + [(*p, 3) for p in GRAPHICS]
)
def test_contrast(theme, front, back, minimum):
    values = variables(theme)
    low, high = sorted((luminance(values, front), luminance(values, back)))
    assert (high + 0.05) / (low + 0.05) >= minimum
