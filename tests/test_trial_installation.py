"""A trial installation never reaches another one: demo/trial.py."""

import copy

import pytest
from django.conf import settings

from demo.trial import HTTPS, OVERRIDE, new, problems

NAME = "lifecycleguard-trial-one"


def config(folder):
    return {
        "name": NAME,
        "services": {
            "proxy": {
                "image": "caddy",
                "ports": [{"host_ip": "127.0.0.1", "published": str(HTTPS), "target": 443}],
                "volumes": [{"type": "bind", "source": str(folder / "certificates")}],
            },
            "worker": {
                "build": {"context": str(folder)},
                "image": NAME,
                "volumes": [
                    {"type": "bind", "source": "/dev/null"},
                    {"type": "volume", "source": "worker-tmp"},
                ],
            },
        },
        "volumes": {"db-data": {"name": f"{NAME}_db-data"}},
        "networks": {"back": {"name": f"{NAME}_back"}},
    }


def test_a_trial_that_is_apart(tmp_path):
    assert problems(config(tmp_path), tmp_path) == []


CHANGES = {
    "the name of a real installation": lambda c: c.update(name="lifecycleguard"),
    "the name of the demonstration": lambda c: c.update(name="lifecycleguard-demo"),
    "no name": lambda c: c.pop("name"),
    "volume of another": lambda c: c["volumes"]["db-data"].update(name="lifecycleguard_db-data"),
    "external volume": lambda c: c["volumes"]["db-data"].update(external=True),
    "network of another": lambda c: c["networks"]["back"].update(name="lifecycleguard_back"),
    "image of another": lambda c: c["services"]["worker"].update(image="lifecycleguard"),
    "fixed container": lambda c: c["services"]["worker"].update(container_name="web"),
    "usual port": lambda c: c["services"]["proxy"]["ports"][0].update(published="443"),
    # Caddy answers there with a redirect to https://localhost/, without any port.
    "HTTP": lambda c: c["services"]["proxy"]["ports"][0].update(published="18880", target=80),
    "open port": lambda c: c["services"]["proxy"]["ports"][0].pop("host_ip"),
    "folder of the machine": lambda c: c["services"]["proxy"]["volumes"][0].update(source="/srv"),
}


@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES)
def test_what_would_reach_something_else_is_refused(tmp_path, change):
    changed = copy.deepcopy(config(tmp_path))
    change(changed)
    assert problems(changed, tmp_path)


def test_a_trial_is_never_made_in_an_existing_folder(tmp_path):
    with pytest.raises(SystemExit, match="already exists"):
        new(tmp_path)
    assert not list(tmp_path.iterdir())


def test_nothing_leads_to_a_real_installation():
    """https://localhost/ is a real one, if there is one on this machine."""
    text = OVERRIDE.format(name=NAME, https=HTTPS)
    assert f'"127.0.0.1:{HTTPS}:443"' in text and ":80" not in text
    script = (settings.BASE_DIR / "deploy/smoke-test.sh").read_text()
    assert "https://localhost/" not in script.replace('"308 https://localhost/health/"', "")
    assert "port proxy 443" in script  # the one of the folder where it runs
