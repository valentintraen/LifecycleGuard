"""The button beside the languages changes the colors, whatever the system asks."""

import pytest

from accounts.roles import Role

COLORS = "() => getComputedStyle(document.body).backgroundColor"
LOGO = "() => document.querySelector('.logo img').currentSrc"
LIGHT, DARK = "rgb(246, 247, 249)", "rgb(8, 26, 49)"


@pytest.mark.parametrize("system", ["light", "dark"])
def test_from_one_theme_to_the_other_and_back(person, transactional_db, system):
    page = person(Role.VIEWER).page
    page.emulate_media(color_scheme=system)
    page.goto("/servers/")
    dark = system == "dark"
    for _ in range(3):
        assert page.evaluate(COLORS) == (DARK if dark else LIGHT)
        assert ("logo-dark" in page.evaluate(LOGO)) == dark
        # Only the one of the other theme is there, for a screen reader too.
        [name] = [n for n in ("Light", "Dark") if page.get_by_role("button", name=n).count()]
        assert name == ("Light" if dark else "Dark")
        page.get_by_role("button", name=f"{name} theme").press("Enter")
        page.wait_for_load_state()
        dark = not dark
    assert page.url.endswith("/servers/")
