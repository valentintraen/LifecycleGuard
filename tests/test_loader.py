import subprocess
from fnmatch import fnmatchcase
from io import StringIO

import pytest
from django.conf import settings
from django.core.management import CommandError, call_command
from django.utils import timezone

from audit.models import AuditEntry
from catalog.commands import Container, container_version, find_version
from catalog.detection import Found
from catalog.loader import is_searched, load, load_defaults, parse
from catalog.models import Component, Detector
from catalog.packages import matching
from lifecycle.models import Product, ProductMatch

STARTER = settings.BASE_DIR / "catalog" / "starter.toml"
APP = """
[app]
eol = "nodejs"
detectors = [{ package = "app" }, { docker = "app", container_command = "app --version" }]
"""


def names():
    return set(Component.objects.values_list("name", flat=True))


def test_starter_catalog_is_valid_and_public():
    text = STARTER.read_text()
    entries = parse(text)
    assert len(entries) > 100
    # Anything specific to an organization belongs in private/.
    assert "/opt/" not in text and "/home/" not in text


@pytest.mark.django_db
def test_loading_twice_changes_nothing():
    assert load(parse(APP)) == ["app"]
    [package, docker] = Detector.objects.all()
    assert (package.type, package.target) == ("package", "app")
    assert (docker.type, docker.container_command) == ("docker", "app --version")
    entry = AuditEntry.objects.get(action="component created")
    assert entry.object_name == "app"
    assert load(parse(APP)) == []
    assert Detector.objects.count() == 2


@pytest.mark.django_db
def test_changed_renamed_and_deleted_components_are_left_alone():
    more = APP + '[b]\ndetectors = [{ package = "b" }]\n[c]\ndetectors = [{ package = "c" }]\n'
    load(parse(more))
    Component.objects.get(name="app").detectors.all().delete()
    Component.objects.filter(name="b").update(name="renamed")
    Component.objects.get(name="c").delete()
    added = load(parse(more + '[d]\ndetectors = [{ package = "d" }]\n'))
    assert added == ["d"]
    assert names() == {"app", "renamed", "d"}
    assert not Component.objects.get(name="app").detectors.exists()


@pytest.mark.django_db
def test_component_created_by_hand_is_kept():
    Component.objects.create(name="App")
    assert load(parse(APP)) == []
    assert names() == {"App"} and not Detector.objects.exists()


@pytest.mark.parametrize(
    "text",
    [
        "[a",
        "a = 1",
        "[a]",
        "[a]\ndetectors = []",
        "[a]\ndetectors = [1]",
        "[a]\ndetectors = [{}]",
        '[a]\ndetectors = [{ package = "a", docker = "a" }]',
        '[a]\ndetectors = [{ package = "a", other = "a" }]',
        "[a]\ndetectors = [{ package = 1 }]",
        '[a]\ndetectors = [{ package = "a;id" }]',
        '[a]\ndetectors = [{ command = "a", pattern = "(" }]',
        '[a]\ndetectors = [{ http = "http://localhost" }]',
        '[a]\ndetectors = [{ package = "a" }, { package = "a" }]',
        '[a]\neol = 1\ndetectors = [{ package = "a" }]',
        '[a]\nother = 1\ndetectors = [{ package = "a" }]',
        '[a]\ndetectors = [{ package = "a" }]\n[A]\ndetectors = [{ package = "a" }]',
    ],
)
def test_invalid_file_is_refused(text):
    with pytest.raises(ValueError):
        parse(text)


@pytest.mark.django_db
def test_command_loads_the_starter_then_the_private_files(tmp_path, settings):
    (tmp_path / "catalog").mkdir()
    (tmp_path / "private").mkdir()
    (tmp_path / "catalog" / "starter.toml").write_text(APP)
    (tmp_path / "private" / "mine.toml").write_text('[mine]\ndetectors = [{ package = "mine" }]')
    (tmp_path / "catalog" / "products.toml").write_text('[other]\ndetectors = [{ package = "x" }]')
    settings.BASE_DIR = tmp_path
    output = StringIO()
    call_command("load_catalog", stdout=output)
    assert "added: 3" in output.getvalue() and names() == {"app", "mine", "other"}


@pytest.mark.django_db
def test_one_invalid_file_loads_nothing(tmp_path):
    good, bad = tmp_path / "good.toml", tmp_path / "bad.toml"
    good.write_text(APP)
    bad.write_text("[broken]")
    with pytest.raises(CommandError, match="broken: at least one detector"):
        call_command("load_catalog", str(good), str(bad))
    with pytest.raises(CommandError):
        call_command("load_catalog", str(tmp_path / "missing.toml"))
    assert not names()


HIDDEN = """
[mysql]
ignored_if_present = "mariadb"
detectors = [{ package = "mysql" }]
[mariadb]
detectors = [{ package = "mariadb" }]
"""


@pytest.mark.django_db
def test_ignored_if_present_is_loaded():
    load(parse(HIDDEN))
    assert Component.objects.get(name="mysql").ignored_if_present.name == "mariadb"
    entry = AuditEntry.objects.get(object_name="mysql")
    assert entry.details["ignored if present"] == "mariadb"


@pytest.mark.django_db
def test_ignored_if_present_when_the_other_component_was_deleted():
    load(parse(HIDDEN.partition("[mariadb]")[2].join(["[mariadb]", ""])))
    Component.objects.all().delete()
    assert load(parse(HIDDEN)) == ["mysql"]
    assert Component.objects.get().ignored_if_present is None


@pytest.mark.django_db
@pytest.mark.parametrize(
    "text",
    [
        HIDDEN.replace('"mariadb"\ndetectors', '"missing"\ndetectors', 1),
        HIDDEN.replace('"mariadb"\ndetectors', '"mysql"\ndetectors', 1),
        HIDDEN + 'ignored_if_present = "mysql"\n',
    ],
)
def test_wrong_reference_loads_nothing(tmp_path, text):
    (tmp_path / "a.toml").write_text(text)
    with pytest.raises(CommandError, match="ignored"):
        call_command("load_catalog", str(tmp_path / "a.toml"))
    assert not names()


@pytest.mark.parametrize(
    ("component", "package"),
    [
        # Debian and Ubuntu, when the name differs from the Red Hat family
        ("valkey", "valkey-server"),
        ("systemd", "systemd"),  # same name in both families
        ("nginx", "nginx"),
        ("nginx", "nginx-light"),  # before Debian 12, `nginx` can be missing
        # Red Hat family and EPEL
        ("valkey", "valkey"),
        ("django-admin", "python3-django4.2"),
        ("ffmpeg", "ffmpeg-free"),
        ("prometheus_node_exporter", "node-exporter"),
        ("roundcube", "roundcubemail"),
    ],
)
def test_starter_catalog_knows_the_names_of_each_family(component, package):
    installed = [Found(package, "1.0", "1.0-1", package)]
    detectors = parse(STARTER.read_text())[component].detectors
    targets = [detector.target for detector in detectors if detector.type == "package"]
    assert any(matching(installed, target) for target in targets)


def test_starter_catalog_ignores_packages_with_a_similar_name():
    entries = parse(STARTER.read_text())
    names = ["python3-django-allauth", "python-django4.2-bash-completion", "valkey-tools"]
    names += ["nginx-common", "nginx-filesystem", "libsystemd0", "systemd-sysv", "systemd-libs"]
    installed = [Found(name, "1.0", "1.0-1", name) for name in names]
    for component in ("django-admin", "valkey", "nginx", "systemd"):
        for detector in entries[component].detectors:
            assert detector.type != "package" or not matching(installed, detector.target)


# Default products

PRODUCTS = parse(STARTER.with_name("products.toml").read_text())
CADDY = {"caddy": PRODUCTS["caddy"]}


def test_the_default_products_never_repeat_the_starter():
    starter = parse(STARTER.read_text())
    names = {name.lower() for name in starter}
    products = {entry.eol for entry in starter.values()}
    detectors = [(row.type, row.target) for entry in starter.values() for row in entry.detectors]
    for name, entry in PRODUCTS.items():
        assert entry.eol and name not in names and entry.eol not in products, name
        assert not any(is_searched(own, detectors) for own in entry.detectors), name
    for name, entry in PRODUCTS.items():
        others = [
            (row.type, row.target)
            for other, one in PRODUCTS.items()
            for row in one.detectors
            if other != name and row.type != "command"
        ]
        assert not any(is_searched(own, others) for own in entry.detectors), name


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("name", "type_", "target", "is_added"),
    [
        ("other", "package", "other", True),
        ("Caddy", "command", "x", False),
        ("CADDY_", "package", "other", False),
        ("web", "command", "caddy", True),
    ],
)
def test_a_default_product_leaves_what_exists(name, type_, target, is_added):
    own = Component.objects.create(name=name)
    own.detectors.create(type=type_, target=target)
    before = own.audit_fields()
    assert load_defaults(CADDY) == ((["caddy"], []) if is_added else ([], ["caddy"]))
    own = Component.objects.get(pk=own.pk)
    assert own.audit_fields() == before and own.eol_hint == ""
    # The person deletes their component: this one does not appear instead.
    own.delete()
    Component.objects.all().delete()
    assert load_defaults(CADDY) == ([], [])


@pytest.mark.django_db
def test_a_private_file_can_use_the_name_of_a_default_product():
    own = Component.objects.create(name="web")
    for type_ in ("package", "docker"):
        own.detectors.create(type=type_, target="caddy")
    assert load_defaults(CADDY) == ([], ["caddy"])
    own.delete()
    assert load(parse('[caddy]\ndetectors = [{ command = "caddy version" }]')) == ["caddy"]


NEW_NAMES = parse(
    '[caddy]\neol = "caddy"\ncve = ["caddyserver / caddy"]\nincludes = ["example / core"]\n'
    'detectors = [{ package = "caddy" }]'
)


@pytest.mark.django_db
def test_the_names_of_the_cves_of_a_default_product_follow_the_file():
    """Else a name added to the catalog would only help the new installations."""
    load_defaults(CADDY)
    own = Component.objects.get(name="caddy")
    before = own.audit_fields()
    assert own.cve_names == [] and load_defaults(NEW_NAMES) == ([], [])
    own = Component.objects.get(name="caddy")
    assert own.cve_names == [["caddyserver", "caddy"]] and own.includes == [["example / core", []]]
    assert own.name == before["name"]
    load_defaults(CADDY)
    own = Component.objects.get(name="caddy")
    assert own.cve_names == [] and own.includes == []
    # What a person chose stays.
    Component.objects.update(includes_by_hand=True)
    load_defaults(NEW_NAMES)
    assert Component.objects.get(name="caddy").includes == []


@pytest.mark.django_db
@pytest.mark.parametrize("by_file", [False, True])
def test_the_names_never_reach_a_component_that_is_not_the_default_one(by_file):
    if by_file:
        load(parse('[caddy]\neol = "caddy"\ndetectors = [{ command = "caddy version" }]'))
    else:
        Component.objects.create(name="caddy").detectors.create(type="package", target="caddy")
    load_defaults(CADDY)
    load_defaults(NEW_NAMES)
    own = Component.objects.get(name="caddy")
    assert own.cve_names == [] and own.includes == []


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("type_", "target", "rest"),
    [
        ("package", "caddy", ["docker: caddy"]),
        ("package", "cad*", ["docker: caddy"]),
        ("docker", "caddy", ["package: caddy"]),
        ("docker", "registry.example.com/caddy", ["package: caddy"]),
        ("docker", "*", ["package: caddy"]),
    ],
)
def test_what_nobody_searches_for_is_added(type_, target, rest):
    Component.objects.create(name="web").detectors.create(type=type_, target=target)
    assert load_defaults(CADDY) == (["caddy"], [])
    found = Component.objects.get(name="caddy").detectors.all()
    assert [str(detector) for detector in found] == rest


def test_two_patterns_that_share_names():
    [detector] = PRODUCTS["dotnet"].detectors
    assert is_searched(detector, [("package", "dotnet-runtime-[0-9].[0-9]")])
    assert not is_searched(detector, [("package", "dotnet-sdk-*")])


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("name", "is_left_out"), [("caddy-server", True), ("front", False), ("acme-plugin", False)]
)
def test_a_product_is_covered_by_its_own_component_only(name, is_left_out):
    """A component can only use the dates of a product: this one is still searched for."""
    product = Product.objects.create(name="caddy", label="Caddy", confirmed_at=timezone.now())
    own = Component.objects.create(name=name, eol_hint="caddy")
    ProductMatch.objects.create(component=own, product=product)
    assert load_defaults(CADDY) == (([], ["caddy"]) if is_left_out else (["caddy"], []))


@pytest.mark.django_db
def test_the_default_products_come_after_the_private_files(tmp_path, settings):
    """What a person declares wins, and what is left out is written."""
    for folder in ("catalog", "private"):
        (tmp_path / folder).mkdir()
    (tmp_path / "catalog/starter.toml").write_text('[tool]\ndetectors = [{ package = "tool" }]')
    entry = '[caddy]\neol = "caddy"\ndetectors = [{ package = "caddy" }]'
    (tmp_path / "catalog/products.toml").write_text(entry)
    (tmp_path / "private/own.toml").write_text('[front]\ndetectors = [{ package = "caddy" }]')
    settings.BASE_DIR, output = tmp_path, StringIO()
    call_command("load_catalog", stdout=output)
    assert set(Component.objects.values_list("name", flat=True)) == {"tool", "front"}
    assert "already covers them: caddy." in output.getvalue()


def test_no_default_image_takes_the_version_of_something_else():
    tags = ["php8.2-apache", "6-php8.2-fpm", "21-alpine3.19", "scala_2.12-java17", "cli-2.10"]
    detectors = [row for entry in PRODUCTS.values() for row in entry.detectors]
    images = [row for row in detectors if row.type == "docker"]
    assert len(images) > 70
    for row in images:
        for tag in tags:
            assert container_version(Container("a" * 64, "x", tag, ""), row.pattern) is None


@pytest.mark.parametrize(
    ("release", "expected"),
    [
        ('ID="amzn"\nNAME="Amazon Linux"\nVERSION_ID="2023"', {"amazon_linux": "2023"}),
        ('ID="centos"\nNAME="CentOS Linux"\nVERSION_ID="7"', {"centos": "7"}),
        ('ID="centos"\nNAME="CentOS Stream"\nVERSION_ID="9"', {"centos_stream": "9"}),
        ('ID="ol"\nNAME="Oracle Linux Server"\nVERSION_ID="8.10"', {"oracle_linux": "8.10"}),
        ("ID=debian\nVERSION_ID=12", {}),
        ("ID=arch", {}),
    ],
)
def test_the_systems(tmp_path, release, expected):
    file = tmp_path / "os-release"
    file.write_text(release)
    found = {}
    for name in ("amazon_linux", "centos", "centos_stream", "oracle_linux"):
        [detector] = PRODUCTS[name].detectors
        command = detector.target.replace("/etc/os-release", str(file))
        result = subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True)
        if result.stdout.strip():
            found[name] = find_version(detector.pattern, result.stdout)
    assert found == expected


def test_only_the_runtime_of_dotnet():
    [detector] = PRODUCTS["dotnet"].detectors
    names = ["dotnet-runtime-8.0", "dotnet-runtime-deps-8.0", "dotnet-sdk-8.0", "dotnet-host"]
    assert [name for name in names if fnmatchcase(name, detector.target)] == names[:1]
