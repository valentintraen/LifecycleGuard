"""Pictures of the demonstration, always the same size: see demo/README.md.

    uv run --with pillow==12.1.0 python demo/captures.py FOLDER [name...]

Without a name: every picture. `tour`: the animated one, for the top of the README.
Only the demonstration can be pictured: anything else is refused.
"""

import io
import os
import re
import sys
from collections import Counter
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

WIDTH, HEIGHT, SCALE = 1600, 900, 1.2  # 1920 x 1080 in the file
SITE = f"https://localhost:{os.environ.get('DEMO_PORT', '8443')}"
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "lifecycleguard-demo"
SERVER = "web-paris-01.example.com"

# {name: (account, page, what to put at the top: a title, a CSS selector or "")}
PAGES = {
    "home": ("admin", "/", ".tiles"),
    "warnings": ("admin", "/", "Waiting for your decision"),
    "home-cves": ("admin", "/", "Open CVEs by priority"),
    "server": ("admin", "/dashboards/server/?server={server}", ".tiles"),
    "server-page": ("admin", "/servers/{server}/", ""),
    "servers": ("admin", "/servers/", ""),
    "cves": ("admin", "/cves/", ".tiles"),
    "cves-urgent": ("admin", "/cves/?priority=1", ".tiles"),
    "cve": ("admin", "{first_cve}", ""),
    "eol": ("admin", "/dashboards/eol/", ""),
    "calendar": ("admin", "/calendar/?months=24", ""),
    "software": ("admin", "/software/", ".table"),
    "places": ("admin", "/dashboards/places/", ".table"),
    "history": ("admin", "/dashboards/history/?server={server}", ""),
    "pins": ("admin", "/dashboards/pins/", ""),
    "changes": ("admin", "/changes/", ""),
    "jobs": ("admin", "/jobs/", ""),
    "suggestions": ("admin", "/suggestions/", ""),
    "components": ("admin", "/components/", ""),
    "eol-products": ("admin", "/eol/", ""),
    "cve-products": ("admin", "/cves/products/", ""),
    "nvd": ("admin", "/cves/data/", ""),
    "schedules": ("admin", "/schedules/", ""),
    "notifications": ("admin", "/webhooks/", ""),
    "messages": ("admin", "/webhooks/messages/", ""),
    "users": ("admin", "/users/", ""),
    "tags": ("admin", "/tags/", ""),
    "system": ("admin", "/system/", ""),
    "backups": ("admin", "/system/backups/", ""),
    "api": ("admin", "/api-tokens/", ""),
    "no-tag": ("kim", "/", ""),
}

# The same picture in the other theme: NAME-light.png.
LIGHT = ["calendar"]

TO_TOP = "node => window.scrollTo(0, node.getBoundingClientRect().top + scrollY - 14)"


def password():
    found = re.search(r"^DEMO_PASSWORD=(.+)$", (CACHE / "env").read_text(), re.MULTILINE)
    return found[1]


class Browser:
    """One session for each account and theme, in English, without animation."""

    def __init__(self, browser):
        self.browser, self.pages, self.values = browser, {}, {}

    def page(self, account, theme="dark"):
        if (account, theme) not in self.pages:
            context = self.browser.new_context(
                viewport={"width": WIDTH, "height": HEIGHT},
                device_scale_factor=SCALE,
                locale="en-GB",
                timezone_id="UTC",
                color_scheme=theme,
                reduced_motion="reduce",
                ignore_https_errors=True,  # the certificate of localhost
            )
            page = self.pages[account, theme] = context.new_page()
            page.goto(f"{SITE}/login/")
            page.fill("[name=username]", account)
            page.fill("[name=password]", password())
            page.keyboard.press("Enter")
            page.wait_for_url(f"{SITE}/")
            page.click("button[name=language][value=en]")
            page.wait_for_load_state()
        return self.pages[account, theme]

    def address(self, path):
        page = self.page("admin")
        if "{server}" in path and "server" not in self.values:
            page.goto(f"{SITE}/servers/?q={SERVER}")
            href = page.get_by_role("link", name=SERVER, exact=True).first.get_attribute("href")
            self.values["server"] = href.strip("/").rsplit("/", 1)[-1].rpartition("=")[2]
        if "{first_cve}" in path and "first_cve" not in self.values:
            page.goto(f"{SITE}/cves/?priority=1")
            link = page.locator("tbody a[href^='/cves/CVE-']").first
            self.values["first_cve"] = link.get_attribute("href")
        return path.format(**self.values)

    def open(self, account, path, title="", theme="dark"):
        path, page = self.address(path), self.page(account, theme)
        answer = page.goto(f"{SITE}{path}")
        if answer.status != 200:
            raise RuntimeError(f"{path}: {answer.status}")
        if title:
            is_css = title.startswith(".")
            top = page.locator(title) if is_css else page.get_by_role("heading", name=title)
            top.first.evaluate(TO_TOP)
        return page


def check_demonstration(browser):
    """Every server must be fictional."""
    page = browser.open("admin", "/servers/")
    names = page.locator("tbody th a").all_inner_texts()
    if not names or not all(name.endswith(".example.com") for name in names):
        raise SystemExit("Refused: this is not the demonstration.")


def picture(page):
    return Image.open(io.BytesIO(page.screenshot())).convert("RGB")


def save(image, path):
    """The exact colors: their meaning is in the text. Fewer would be smaller, and wrong."""
    image.save(path, optimize=True)
    with Image.open(path) as saved:
        if saved.convert("RGB").tobytes() != image.tobytes():
            raise SystemExit(f"{path}: not the colors of the page")
    print(f"{path}: {image.width} x {image.height}, {path.stat().st_size // 1024} kB")


# Animated picture
#
# A GIF has 256 colors at most. Those of the areas are the most frequent ones: they are kept as they
# are. Only the edges of the letters, between two of them, take the nearest color.
EXACT = 200


def pixels(image):
    """One number for each pixel. The first three bytes of each one are its color."""
    return memoryview(image.convert("RGBX").tobytes()).cast("I")


def palette_of(images):
    """[number]: the most frequent colors, then some that are spread over all the others."""
    numbers = Counter()
    for image in images:
        numbers.update(pixels(image))
    exact = [color for color, _ in numbers.most_common(EXACT)]
    spread = Image.new("RGBX", (len(numbers), 1))
    spread.putdata([rgb(color) + (255,) for color in numbers])
    spread = spread.convert("RGB").quantize(256 - len(exact), dither=Image.Dither.NONE)
    values = spread.getpalette()[: 3 * (256 - len(exact))]
    others = [
        int.from_bytes((*values[i : i + 3], 255), sys.byteorder) for i in range(0, len(values), 3)
    ]
    return list(dict.fromkeys(exact + others)), numbers


def rgb(color):
    return tuple(color.to_bytes(4, sys.byteorder)[:3])


def with_palette(images):
    palette, numbers = palette_of(images)
    values = [rgb(color) for color in palette]
    places = {color: place for place, color in enumerate(palette)}
    for color in numbers:
        if color not in places:
            red, green, blue = rgb(color)
            places[color] = min(
                range(len(values)),
                key=lambda place: (
                    (values[place][0] - red) ** 2
                    + (values[place][1] - green) ** 2
                    + (values[place][2] - blue) ** 2
                ),
            )
    found = []
    for image in images:
        copy = Image.frombytes("P", image.size, bytes(map(places.__getitem__, pixels(image))))
        copy.putpalette([part for value in values for part in value])
        found.append(copy)
    kept = sum(numbers[color] for color in palette) / sum(numbers.values())
    print(f"{kept:.1%} of the animated picture has its exact color")
    return found


def tour(browser, folder):
    """20 seconds: home, urgent CVEs, servers of one of them, and one of these servers."""
    frames = []  # [(picture, milliseconds)]

    def show(page, seconds):
        frames.append((small(picture(page)), int(seconds * 1000)))

    def scroll(page, distance, steps=6):
        for _ in range(steps):
            page.evaluate("distance => window.scrollBy(0, distance)", distance / steps)
            show(page, 0.1)

    page = browser.open("admin", "/")
    show(page, 2.4)
    top = page.locator(".tiles").first.evaluate("node => node.getBoundingClientRect().top")
    scroll(page, top - 14)
    show(page, 1.6)
    title = page.get_by_role("heading", name="Open CVEs by priority", exact=True)
    top = title.evaluate("node => node.getBoundingClientRect().top")
    page.evaluate("distance => window.scrollBy(0, distance)", top - 14)
    show(page, 2.8)
    page = browser.open("admin", "/cves/?priority=1")
    show(page, 1.4)
    top = page.locator("table").first.evaluate("node => node.getBoundingClientRect().top")
    scroll(page, top - 14)
    show(page, 2.6)
    page = browser.open("admin", "{first_cve}")
    show(page, 2.2)
    top = page.get_by_role("heading", name=re.compile("^Servers concerned")).evaluate(
        "node => node.getBoundingClientRect().top"
    )
    scroll(page, top - 14)
    show(page, 2.4)
    # One of these servers, whose collections work.
    rows = page.locator("tbody tr", has=page.locator("a[href^='/servers/']"))
    rows = rows.filter(has_not_text="Not collected")
    link = rows.first.locator("a[href^='/servers/']").first.get_attribute("href")
    key = re.fullmatch(r"/servers/(\d+)/", link)[1]
    page = browser.open("admin", f"/dashboards/server/?server={key}")
    show(page, 2.6)
    top = page.locator(".tiles").first.evaluate("node => node.getBoundingClientRect().top")
    scroll(page, top - 14)
    show(page, 2.4)
    images = [image for image, _ in frames]
    # The same colors for all: else each picture would be sent whole, and the colors would blink.
    images = with_palette(images)
    path = folder / "tour.gif"
    durations = [duration for _, duration in frames]
    images[0].save(
        path, save_all=True, append_images=images[1:], duration=durations, loop=0, optimize=False
    )
    size = path.stat().st_size / 1_000_000
    print(f"{path}: {images[0].size}, {sum(durations) / 1000:.1f} s, {size:.2f} MB")
    if size > 5:
        raise SystemExit("Too large: 5 MB at most.")


def small(image):
    return image.resize((WIDTH, HEIGHT), Image.Resampling.LANCZOS)


def main(folder, *names):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    light = [f"{name}-light" for name in LIGHT]
    known = [*PAGES, *light, "tour"]
    if unknown := set(names) - set(known):
        raise SystemExit(f"Unknown: {', '.join(sorted(unknown))}")
    with sync_playwright() as playwright:
        browser = Browser(playwright.chromium.launch())
        check_demonstration(browser)
        for name in names or known:
            if name == "tour":
                tour(browser, folder)
            else:
                theme = "light" if name in light else "dark"
                page = browser.open(*PAGES[name.removesuffix("-light")], theme=theme)
                save(picture(page), folder / f"{name}.png")


if __name__ == "__main__":
    main(*sys.argv[1:])
