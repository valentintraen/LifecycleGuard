"""Languages of the interface: every text is translated, and nothing else."""

import ast
import html
import re
import time
from datetime import date
from functools import lru_cache

import pytest
from babel.messages import mofile, pofile
from django import forms
from django.apps import apps
from django.conf import settings
from django.template import Context, Template
from django.test import Client
from django.urls import reverse
from django.utils import translation
from django.utils.html import format_html

from accounts.models import User
from audit.models import AuditEntry
from config import navigation
from config.language import LONGEST, language_of, tr
from config.sentences import SENTENCES
from inventory.models import Server, Tag
from jobs.models import Job
from notify.models import Contact

from . import texts
from .browser.test_pages import ACTIONS, args, url_of  # noqa: F401
from .conftest import PASSWORD
from .test_api import make_token  # noqa: F401
from .test_exemptions import mark  # noqa: F401
from .test_nvd_import import clock, imported, site  # noqa: F401
from .test_permissions import ACCESS

LANGUAGES = ["fr", "es"]
FOLDER = settings.BASE_DIR / "locale"
VALUE = re.compile(r"%\(\w+\)s|(?<!{){\*?\w+}(?!})|{{ \w+ }}|https?://(?:[\w./:-]*\w)?|`[^`]*`")


def catalog(language):
    with open(FOLDER / language / "LC_MESSAGES" / "django.po", "rb") as file:
        return pofile.read_po(file, locale=language)


CATALOGS = {language: catalog(language) for language in LANGUAGES}


@pytest.fixture
def viewer_client(client, make_user):
    client.force_login(make_user("viewer"))
    return client


def strings(messages):
    """{texts: translations}, each one with or without a plural."""
    found = {}
    for message in messages:
        if message.id:
            texts_ = message.string
            found[text_of(message)] = [texts_] if isinstance(texts_, str) else list(texts_)
    return found


def text_of(message):
    return (message.id,) if isinstance(message.id, str) else tuple(message.id)


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_translation_is_complete(language):
    for message in CATALOGS[language]:
        if not message.id:
            continue
        ids = text_of(message)
        strings = message.string if isinstance(message.id, tuple) else (message.string,)
        assert all(strings) and not message.fuzzy, ids
        for one, string in zip(ids, strings, strict=True):
            assert sorted(VALUE.findall(one)) == sorted(VALUE.findall(string)), one
            # A page writes some of them as they are, in an attribute too.
            for mark_ in '<>"':
                assert string.count(mark_) <= one.count(mark_), one


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_compiled_file_is_the_one_of_the_texts(language):
    """If it fails: uv run pybabel compile -d locale -D django"""
    with open(FOLDER / language / "LC_MESSAGES" / "django.mo", "rb") as file:
        compiled = strings(mofile.read_mo(file))
    assert compiled == strings(CATALOGS[language])


def test_the_languages_have_the_same_texts():
    french, spanish = ({message.id for message in CATALOGS[name]} for name in LANGUAGES)
    assert french == spanish


def known():
    return {text for message in CATALOGS["fr"] for text in text_of(message)}


def test_every_text_of_the_pages_is_translated():
    found = texts.of_templates()
    assert len(found) > 800
    missing = [text for text in found if not {text, text.replace("%", "%%")} & known()]
    assert missing == []


def test_no_text_of_a_page_is_forgotten():
    """A word outside a tag of translation is displayed in English whatever the language."""
    allowed = {"UTC", "LifecycleGuard", "days", "ntfy", "GB", "MB"}
    for file in texts.TEMPLATES:
        source = file.read_text()
        for pattern in (
            r"{#.*?#}",
            r"{% include .*?%}",
            r"{% comment %}.*?{% endcomment %}",
            r"{% blocktranslate.*?{% endblocktranslate %}",
            r"<(code|pre|style)\b.*?</\1>",
        ):
            source = re.sub(pattern, " ", source, flags=re.DOTALL)
        attributes = re.findall(
            r'(?:aria-label|data-label|title|alt|placeholder)="((?:{%.*?%}|{{.*?}}|[^"{])*)"',
            source,
        )
        source = re.sub(r"{%.*?%}|{{.*?}}", " ", source, flags=re.DOTALL)
        source = re.sub(r"<[^>]*>", " ", source)
        for text in [source, *(re.sub(r"{%.*?%}|{{.*?}}", " ", one) for one in attributes)]:
            words = set(re.findall(r"[A-Za-z]{2,}", html.unescape(text)))
            assert words - allowed == set(), file


def labels():
    """Every text of the forms and of the choices, with the menus."""
    for entries in (navigation.DASHBOARDS, navigation.ADMINISTRATION):
        for category, pages in entries:
            yield category
            yield from (page[0] for page in pages)
    for model in apps.get_models():
        for field in model._meta.get_fields():
            if model.__module__.split(".")[0] != "django":
                yield from (str(label) for _, label in getattr(field, "flatchoices", []))
    for app in {model.__module__.split(".")[0] for model in apps.get_models()} | {"config_store"}:
        if not (settings.BASE_DIR / app / "forms.py").exists():
            continue
        module = __import__(f"{app}.forms", fromlist=["forms"])
        for form in vars(module).values():
            if not (isinstance(form, type) and issubclass(form, forms.BaseForm)):
                continue
            for name, field in form.base_fields.items():
                if not field.widget.is_hidden:
                    yield str(field.label or name.replace("_", " ").capitalize())
                yield str(field.help_text or "")
                yield str(getattr(field, "empty_label", "") or "")
                if not hasattr(field, "queryset"):
                    for _, label in getattr(field, "choices", []):
                        yield from [one for _, one in label] if isinstance(label, list) else [label]


SAME = {"JSON", "POST", "PUT", "UTC", "---------"}


def test_every_label_is_translated():
    found = {str(label) for label in labels() if label}
    assert len(found) > 200
    with translation.override("fr"):
        missing = {text for text in found if tr(text) == text and text not in known() | SAME}
    # Names of the time zones, and what Django translates by itself.
    assert {text for text in missing if "/" not in text and not text.startswith("<ul>")} == set()


def test_every_sentence_is_still_in_the_code():
    """A sentence that changed in the code would stay in English without this test."""
    source = [text for _, _, text in texts.of_code()]
    joined = "\0".join(source)
    for sentence in SENTENCES:
        assert sentence in known()
        fixed = [part for part in re.split(r"{\*?\w+}", sentence) if len(part) > 12]
        pieces = [piece for part in fixed for piece in re.split(r"(?<=[.,:]) ", part)]
        for piece in pieces:
            words = piece.strip(" .,:()")
            assert words in joined or all(word in joined for word in words.split(" ", 1)), sentence


# Read by applications, sent outside, or displayed by a command: always in English.
ENGLISH = {
    "demo",  # in English only, and not in the image
    "api",
    "events.py",
    "watch.py",
    "loader.py",
    "settings.py",
    "crypto.py",
}
# Parts of a sentence. The whole ones are in EXAMPLES, or in the catalog.
PARTS = {
    "The server is {}: it is not contacted.",
    "{} is {}: it is not contacted.",
    "This server was {}. It is counted nowhere.",
    "{} {} on {}.",
    "{}, collection requested.",
    "{}{} {} deleted.",
    "{}{} {} saved.",
    "{} The complete files are checked again first.",
    "{} The former data is kept, and no CVE was closed.",
    "{} The message was perhaps received.",
    "{} requested{}. The results will be in the job runs.",
    "{}, whose products are not known: its CVEs are not looked for.",
    "{}. A collection was already queued: it will use the new values.",
    "{}: its CVEs{} are to review.",
    "A {} with that name already exists.",
    "Connection refused.",  # read in the answer of a server
    "The project ended{}, but another party may still maintain this software.",
    "The project itself {} on {} ({}).",
    "The contact point {} works. Nothing has to be done.",  # sent
    "Example, sent by a person: nothing below is real.",  # sent
    "{} These notifications are deleted too: {}.",
    "{} Check the token: it may have expired.",
    "The {} could not be reached.",
    "The {} did not answer in time.",
    "No date is published for: {}.",
}


def test_every_sentence_of_the_code_is_translated():
    """A new message, error, reason or help text is found here when nobody translated it."""
    missing = set()
    with translation.override("fr"):
        for file, _, text in texts.of_code():
            text = text.strip()
            is_sentence = re.fullmatch(r"(?:[A-Z]|{}).* [a-z].*\.", text)
            if not is_sentence or {file.name, file.parent.name} & ENGLISH or text in PARTS:
                continue
            example = text.replace("{}", "7")
            if tr(example) == example and not any(example in doc for doc in documentation()):
                missing.add(text)
    assert {text for text in missing if not text.startswith("{}. ")} == set()


def test_every_reason_is_translated():
    """What the code raises is displayed after the name of what was read."""
    missing = set()
    with translation.override("fr"):
        for file in texts.ROOT.glob("[!.]*/*.py"):
            if {file.name, file.parent.name} & (
                ENGLISH | {"tests", "access.py", "verdict.py", "versions.py"}
            ):
                continue
            for node in ast.walk(ast.parse(file.read_text())):
                call = node.exc if isinstance(node, ast.Raise) else None
                given = call.args[:1] if isinstance(call, ast.Call) else []
                if given and isinstance(given[0], ast.Constant) and " " in str(given[0].value):
                    text = given[0].value
                    missing |= {(file.name, text)} if tr(text) == text else set()
    assert missing == set()


@lru_cache
def documentation():
    return [
        ast.get_docstring(node, clean=False) or ""
        for file in texts.ROOT.glob("[!.]*/*.py")
        for node in ast.walk(ast.parse(file.read_text()))
        if isinstance(node, ast.Module | ast.FunctionDef | ast.ClassDef)
    ]


EXAMPLES = {
    # Several sentences: each one is translated, and no value goes over the next one.
    "Install a version with the fix: the fix is in 8.4.2. Not checked.": (
        "Installez une version avec le correctif : le correctif est dans 8.4.2. Non vérifié."
    ),
    "Check by hand if this version is affected; the fix is in 8.4. The versions named x.": (
        "Vérifiez à la main si cette version est affectée ; le correctif est dans 8.4. "
        "The versions named x."
    ),
    "Debian: 5 entries. Rocky Linux: 7 entries.": "Debian : 5 entrées. Rocky Linux : 7 entrées.",
    "Debian: The file is too large. Its former data is kept, and no CVE was closed. "
    "Ubuntu: 7 entries.": (
        "Debian : Le fichier est trop grand. Ses anciennes données sont gardées, et aucune CVE "
        "n'a été close. Ubuntu : 7 entrées."
    ),
    "Products: 5, cycles: 9. Products not updated: 2. The former dates are kept.": (
        "Produits : 5, cycles : 9. Produits non mis à jour : 2. Les anciennes dates sont gardées."
    ),
    "The site answered with the status 503. The former data is kept.": (
        "Le site a répondu avec le code 503. Les anciennes données sont gardées."
    ),
    "It contains code of a: its CVEs are to review. It contains code of b, whose products are not "
    "known: its CVEs are not looked for.": (
        "Il contient du code de a : ses CVE sont à vérifier. Il contient du code de b, dont les "
        "produits ne sont pas connus : ses CVE ne sont pas cherchées."
    ),
    "Support ends on 2027-01-01.": "Support se termine le 2027-01-01.",
    "It can also be: x / y (same package); unknown vendor / z (same name, but not certain).": (
        "Il peut aussi s'agir de : x / y (même paquet) ; éditeur inconnu / z "
        "(même nom, mais pas certain)."
    ),
    "The project itself ended on 2026-01-01 (dates of example).": (
        "Le projet lui-même s'est terminé le 2026-01-01 (dates de example)."
    ),
    "The proxy could not be reached.": "Le proxy n'a pas pu être joint.",
    "Collection requested for 3 servers. The results will be in the job runs.": (
        "Collecte : demande enregistrée pour 3 serveurs. Les résultats seront dans les exécutions."
    ),
    "Server web-1 saved.": "Serveur web-1 enregistré.",
    "Server Home saved.": "Serveur Home enregistré.",
    "Name:": "Nom\N{NO-BREAK SPACE}:".replace("\N{NO-BREAK SPACE}", ""),
    "Dec 2026": "déc. 2026",
    "06 Dec": "06 déc.",
    "To decide: No product is certain.": "À décider : Aucun produit n'est certain.",
    "Line 2: the port must be between 1 and 65535; same name as line 1.": (
        "Ligne 2 : le port doit être compris entre 1 et 65535 ; même nom que la ligne 1."
    ),
    "2024: The file is damaged. The former data is kept.": (
        "2024 : Le fichier est abîmé. Les anciennes données sont gardées."
    ),
    "web-1: connection not established, Timed out.": (
        "web-1 : connexion non établie, Délai dépassé."
    ),
    "Support ended on 2026-01-01.": "Support terminé le 2026-01-01.",
    "something nobody wrote": "something nobody wrote",
    "": "",
}


@pytest.mark.parametrize("text", EXAMPLES)
def test_the_values_of_a_sentence_are_kept(text):
    with translation.override("fr"):
        assert tr(text).replace("\N{NO-BREAK SPACE}", " ") == EXAMPLES[text]
    assert tr(text) == text


def test_a_value_is_still_escaped():
    page = Template("{{ text|tr }}")
    with translation.override("fr"):
        assert "<b>" not in page.render(Context({"text": "Server <b> saved."}))
        known_html = format_html("Given by the name: {}.", "<b>")
        assert page.render(Context({"text": known_html})).endswith("&lt;b&gt;.")


@pytest.mark.parametrize("language", ["en", *LANGUAGES])
def test_a_help_text_is_not_html(language):
    """Django displays it as HTML, and forgets to escape a value written in it."""

    class Form(forms.Form):
        name = forms.CharField(help_text="Edit <b>x</b>")

    with translation.override(language):
        assert "<b>" not in str(Form()["name"].as_field_group())
        help_text = format_html("<i>{}</i>", "x")
        Form.base_fields["name"].help_text = help_text
        assert "<i>x</i>" in str(Form()["name"].as_field_group())


@pytest.mark.parametrize(
    "text",
    [":" * 2500, ": " * 1200 + "x", "To decide: " * 270, "; " * 1400, "." * 2500],
)
def test_a_text_that_repeats_does_not_fail(admin_client, text):
    with translation.override("fr"):
        tr(text)
    choose(admin_client, "fr")
    assert admin_client.get("/servers/", {"state": text}).status_code == 200


def test_a_longer_text_is_not_read():
    name = "x" * LONGEST
    with translation.override("fr"):
        assert tr(f"Server {name} saved.") == f"Server {name} saved."


def test_a_long_text_does_not_block():
    started = time.monotonic()
    with translation.override("fr"):
        tr("a: from b, until " * (LONGEST // 17))
        assert tr("x " * LONGEST) == "x " * LONGEST
    assert time.monotonic() - started < 1


# Choice of the language


def choose(client, language, back="/"):
    return client.post("/language/", {"language": language, "next": back})


def test_english_is_the_default(db):
    page = Client(headers={"accept-language": "fr"}).get("/login/").content.decode()
    assert '<html lang="en">' in page and "Log in" in page


def test_the_choice_is_kept_in_the_account(viewer_client, make_user):
    response = choose(viewer_client, "fr", "/servers/?q=web")
    assert response["Location"] == "/servers/?q=web"
    page = viewer_client.get("/servers/").content.decode()
    assert '<html lang="fr">' in page and "Tous les serveurs" in page
    assert User.objects.filter(language="fr").count() == 1
    # The one of the account counts, not the one of the browser.
    viewer_client.cookies["language"] = "es"
    assert '<html lang="fr">' in viewer_client.get("/").content.decode()
    choose(viewer_client, "en")
    assert '<html lang="en">' in viewer_client.get("/").content.decode()


def test_the_page_of_the_login(db, make_user):
    client = Client()
    response = choose(client, "es", "/login/?next=/servers/")
    assert response["Location"] == "/login/?next=/servers/"
    cookie = response.cookies["language"]
    assert (cookie["secure"], cookie["httponly"], cookie["samesite"]) == (True, True, "Lax")
    assert "Iniciar sesión" in client.get("/login/").content.decode()
    user = make_user("bob")
    client.post("/login/", {"username": user.username, "password": PASSWORD})
    assert '<html lang="es">' in client.get("/").content.decode()


@pytest.mark.parametrize(
    "back", ["https://example.com/", "//example.com/", "/\\example.com", "javascript:x", "", "x:y"]
)
def test_it_never_sends_to_another_site(viewer_client, back):
    assert choose(viewer_client, "fr", back)["Location"] == "/"


@pytest.mark.parametrize("language", ["", "de", "../fr", "fr-FR", "x" * 500])
def test_an_unknown_language_changes_nothing(viewer_client, language):
    response = choose(viewer_client, language)
    assert response.status_code == 302 and "language" not in response.cookies
    assert not User.objects.exclude(language="").exists()
    viewer_client.cookies["language"] = language
    assert '<html lang="en">' in viewer_client.get("/").content.decode()


def test_the_choice_made_before_the_login_is_kept(db, make_user):
    for name, language, kept in (("bob", "", "es"), ("ann", "fr", "fr")):
        user = make_user(name, language=language)
        client = Client()
        choose(client, "es", "/login/")
        client.post("/login/", {"username": name, "password": PASSWORD})
        user.refresh_from_db()
        assert user.language == kept


def test_no_choice_where_something_would_be_lost(admin_client):
    """A token is displayed once: a click on a language would make it disappear."""
    choices = 'name="language"'
    assert choices in admin_client.get("/api-tokens/new/").content.decode()
    data = {"name": "Tool", "role": "viewer", "expires_on": "2020-01-01"}
    assert choices not in admin_client.post("/api-tokens/new/", data).content.decode()
    refused = Client().post("/login/", {"username": "x", "password": "y"})
    assert refused.status_code == 200 and choices in refused.content.decode()


def test_the_choice_is_a_form_with_its_token(db, make_user):
    client = Client(enforce_csrf_checks=True)
    assert choose(client, "fr").status_code == 403
    assert client.get("/language/").status_code == 405


def test_with_a_temporary_password(make_user):
    user = make_user("bob")
    User.objects.filter(pk=user.pk).update(must_change_password=True)
    client = Client()
    client.force_login(user)
    choose(client, "fr", "/password/")
    assert User.objects.get(pk=user.pk).language == "fr"


@pytest.fixture
def french(admin_client):
    choose(admin_client, "fr")
    return admin_client


@pytest.fixture
def visitor(args, admin_client, admin):  # noqa: F811
    """An admin who can open every page, with an object of each kind."""
    admin_client.force_login(admin)  # the fixtures used the client for somebody else
    return admin_client


def test_what_is_stored_or_sent_stays_in_english(french):
    data = {"name": "web-1", "address": "192.0.2.1", "port": 22, "action": "save"}
    page = french.post("/servers/new/", data, follow=True).content.decode()
    assert "Serveur web-1 enregistré." in page
    server = Server.objects.get()
    entry = AuditEntry.objects.first()
    assert entry.action == "server created"
    tag = {"name": "Web", "color": "teal", "expression": "^web", "checked": "^web"}
    french.post("/tags/new/", tag)
    assert AuditEntry.objects.first().details["given to"] == "web-1"
    french.post(f"/servers/{server.pk}/delete/")
    assert AuditEntry.objects.first().action == "server deleted"
    french.post("/eol/import/")
    assert str(Job.objects.first()) == "EOL import"


def test_the_api_stays_in_english(french, make_token):  # noqa: F811
    Server.objects.create(name="web-1", address="192.0.2.1")
    french.cookies["language"] = "fr"
    headers = {"Authorization": f"Bearer {make_token()}"}
    answer = french.get("/api/v1/servers/", headers=headers)
    assert answer.status_code == 200
    request = answer.wsgi_request
    assert language_of(request) == "en"
    request.path = "/servers/"
    assert language_of(request) == "fr"


def test_dates_and_numbers_do_not_change(visitor):
    """A field of a date only reads one format, and a drawing only reads a point."""
    choose(visitor, "fr")
    french = visitor
    pages = [french.get(url).content.decode() for url in ("/calendar/?months=0", "/", "/cves/")]
    drawn = re.findall(r'\b(?:x|y|x1|x2|y1|y2|width|height)="([^"]*)"', "".join(pages))
    assert len(drawn) > 50 and not [value for value in drawn if "," in value]
    page = french.get(reverse("schedule_edit", args=["collect"])).content.decode()
    assert 'type="time"' in page
    with translation.override("fr"):
        widget = forms.DateInput(attrs={"type": "date"})
        assert 'value="2026-12-28"' in widget.render("day", date(2026, 12, 28))


def visible(page):
    """Each piece of text of a page, with the labels that are only read aloud."""
    page = re.sub(r"<(script|style|code|pre)\b.*?</\1>", " ", page, flags=re.DOTALL)
    labels = re.findall(r'(?:aria-label|data-label|title|alt|placeholder)="([^"]*)"', page)
    return {html.unescape(text).strip() for text in [*re.split(r"<[^>]*>", page), *labels]}


def words(text):
    return text.replace("\N{NO-BREAK SPACE}", "")


def urls(args):  # noqa: F811
    names = [name for name in ACCESS if name not in ACTIONS]
    return [url_of(name, args) for name in names] + args["more"]


# The name of a language is in that language, and this message comes from before the choice.
WRITTEN = {"English", "Marked as not concerned: 1."}


@pytest.mark.parametrize("language", LANGUAGES)
def test_no_page_keeps_an_english_text(visitor, args, language):  # noqa: F811
    choose(visitor, language)
    problems = {}
    for url in urls(args):
        page = visitor.get(url)
        assert page.status_code == 200, url
        content = page.content.decode()
        assert f'<html lang="{language}">' in content
        with translation.override(language):
            # A text that can still be translated is a text that was not.
            left = {text for text in visible(content) if words(tr(text)) != words(text)}
        if left := left - WRITTEN:
            problems[url] = left
    assert problems == {}


def test_a_name_that_is_a_kind_of_job(french):
    """`Edit Collection` is not the page of a schedule when it is the one of a server."""
    server = Server.objects.create(name="Collection", address="192.0.2.1")
    page = french.get(f"/servers/{server.pk}/edit/").content.decode()
    assert "<h1>Modifier Collection</h1>" in page
    page = french.get(reverse("schedule_edit", args=["collect"])).content.decode()
    assert "Modifier la planification\N{NO-BREAK SPACE}: Collecte</h1>" in page
    tag = Tag.objects.create(name="Unknown")
    webhook = Contact.objects.create(name="Chat").notifications.create(
        name="Schedule: Unknown", template="cve", is_limited=True
    )
    webhook.tags.add(tag)
    data = {"name": "Unknown", "color": "teal", "expression": "^web"}
    for page in (french.get(f"/tags/{tag.pk}/delete/"), french.post(f"/tags/{tag.pk}/", data)):
        assert "Notification Schedule: Unknown" in page.content.decode()


def test_what_a_person_wrote_is_never_translated(visitor, args):  # noqa: F811
    """Everything here is named as a text of the application is."""
    word, french = "Plum", "Prune"  # a color, only displayed in the form of a tag
    for model in apps.get_models():
        fields = {field.name for field in model._meta.get_fields()}
        if model._meta.app_label in ("inventory", "catalog", "notify", "api") and "name" in fields:
            for number, one in enumerate(model.objects.order_by("pk")):
                model.objects.filter(pk=one.pk).update(name=word if not number else f"{word} b")
    choose(visitor, "fr")
    seen = 0
    for url in urls(args):
        page = visitor.get(url)
        assert page.status_code == 200, url
        content = page.content.decode()
        seen += word in content
        if not url.startswith("/tags/"):
            assert not re.search(rf"\b{french}\b", content), url
    assert seen > 20


def test_every_action_of_the_audit_log_is_translated():
    actions = set()
    for file, _, text in texts.of_code():
        if file.name != "log.py" and re.fullmatch(r"[A-Za-z][\w ]+ requested", text):
            actions.add(text)
    for model in apps.get_models():
        if hasattr(model, "audit_fields"):
            name = model._meta.verbose_name
            actions |= {f"{name} {what}" for what in ("created", "updated", "deleted")}
    actions |= {f"{label} requested" for label in Job.Type.labels}
    actions |= {f"{Job.Type(type_).label.lower()} requested" for type_ in Job.BY_SERVER}
    assert len(actions) > 30
    assert actions - known() - {"NVD complete file requested"} == set()
