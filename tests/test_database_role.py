"""The role of PostgreSQL that the application uses (SEC-12)."""

import re

import psycopg
import pytest
from django.core.management import CommandError, call_command
from django.db import connection
from psycopg import sql

from system import database
from system.database import grant

PASSWORD = "fictional-password-of-the-role"  # noqa: S105


@pytest.fixture
def role(transactional_db):
    """Its own name: several tests can use the same server at the same time."""
    name = f"app_{connection.settings_dict['NAME']}"[:60]
    # What a first version, or a person, could have given.
    with connection.cursor() as cursor:
        cursor.execute(f'CREATE ROLE "{name}" SUPERUSER CREATEROLE')
        cursor.execute(f'GRANT pg_read_server_files TO "{name}"')
        cursor.execute(f'GRANT ALL ON ALL TABLES IN SCHEMA public TO "{name}" WITH GRANT OPTION')
        cursor.execute(f'GRANT CREATE ON SCHEMA public TO "{name}"')
        cursor.execute(f'ALTER ROLE "{name}" SET default_transaction_read_only = on')
        cursor.execute(f"ALTER ROLE \"{name}\" CONNECTION LIMIT 0 VALID UNTIL '2020-01-01'")
        cursor.execute(
            f'CREATE TABLE owned_by_the_role (); ALTER TABLE owned_by_the_role OWNER TO "{name}"'
        )
    # The other databases of the server of the tests are not ours.
    yield name
    with connection.cursor() as cursor:
        cursor.execute("DROP TABLE IF EXISTS owned_by_the_role")
        cursor.execute(f'DROP OWNED BY "{name}"')
        cursor.execute(f'DROP ROLE "{name}"')


@pytest.fixture
def connected(role, monkeypatch):
    def only_ours(cursor, run):
        name = sql.Identifier(connection.settings_dict["NAME"])
        run("REVOKE ALL ON DATABASE {name} FROM PUBLIC, {role}", name=name)
        run("GRANT CONNECT ON DATABASE {name} TO {role}", name=name)

    monkeypatch.setattr(database, "_databases", only_ours)
    grant(PASSWORD, role)
    grant(PASSWORD, role)  # at each start
    own = connection.get_connection_params() | {"user": role, "password": PASSWORD}
    own = {key: own[key] for key in ("dbname", "user", "password", "host", "port") if key in own}
    with psycopg.connect(**own, autocommit=True) as opened:
        yield opened


def test_the_application_reads_and_writes_rows(connected):
    connected.execute(
        "INSERT INTO system_backupsettings (id, days, folder, keep, problem) "
        "VALUES (1, 3, '', 7, '')"
    )
    connected.execute("UPDATE system_backupsettings SET days = 4")
    assert connected.execute("SELECT days FROM system_backupsettings").fetchone() == (4,)
    connected.execute("DELETE FROM system_backupsettings")
    connected.execute("SELECT nextval('jobs_job_id_seq')")
    assert connected.execute("SELECT count(*) FROM django_migrations").fetchone()[0]


REFUSED = [
    "CREATE TABLE x ()",
    "CREATE TEMPORARY TABLE x ()",
    "CREATE SCHEMA x",
    "CREATE ROLE x",
    "CREATE DATABASE x",
    "DROP TABLE system_backup",
    "TRUNCATE system_backup",
    "ALTER TABLE system_backup ADD x int",
    "DELETE FROM django_migrations",
    "SELECT pg_read_file('postgresql.conf')",
    "COPY system_backup TO '/tmp/x'",
    "COPY system_backup FROM PROGRAM 'cat'",
    "SELECT * FROM pg_authid",
    "SET ROLE pg_read_server_files",
    "ALTER ROLE CURRENT_USER SUPERUSER",
    # A large object that the account of the backups cannot read stopped every scheduled backup.
    "SELECT lo_create(0)",
    "SELECT lo_creat(-1)",
    "SELECT lo_from_bytea(0, 'x')",
]


def test_the_application_can_do_nothing_else(connected):
    for text in REFUSED:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connected.execute(text)
            pytest.fail(f"accepted: {text}")


def test_the_role_of_the_backups_only_reads(role, monkeypatch):
    monkeypatch.setattr(database, "_databases", lambda cursor, run: None)
    grant(PASSWORD, role)  # it could write before
    grant(PASSWORD, role, writes=False)
    rights = "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT count(*), count(*) FILTER (WHERE has_table_privilege(%s, oid, 'SELECT')),"
            " count(*) FILTER (WHERE has_table_privilege(%s, oid, %s))"
            " FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace",
            [role, role, ", ".join(rights)],
        )
        tables, read, written = cursor.fetchone()
        assert tables == read > 20 and written == 0
        cursor.execute(
            "SELECT count(*) FROM pg_class WHERE CASE relkind WHEN 'S' THEN"
            " has_sequence_privilege(%s, oid, 'USAGE, UPDATE') ELSE false END",
            [role],
        )
        assert cursor.fetchone() == (0,)
        database.close(role)
        cursor.execute("SELECT rolcanlogin, rolsuper FROM pg_roles WHERE rolname = %s", [role])
        assert cursor.fetchone() == (False, False)


def test_the_password_is_not_written_in_the_logs(role):
    texts = []

    def keep(execute, text, params, many, context):
        texts.append(text.as_string() if hasattr(text, "as_string") else str(text))
        if "ON DATABASE" not in texts[-1]:
            return execute(text, params, many, context)

    with connection.execute_wrapper(keep):
        grant(PASSWORD, role)
    assert any("SCRAM-SHA-256$" in text for text in texts)
    assert not any(PASSWORD in text for text in texts)


@pytest.mark.parametrize("password", ["", "short", "the-same-as-the-other-one"])
def test_a_password_that_protects_nothing_is_refused(settings, monkeypatch, password):
    settings.APP_DB_PASSWORD = password
    monkeypatch.setitem(settings.DATABASES["default"], "PASSWORD", "the-same-as-the-other-one")
    with pytest.raises(CommandError, match="APP_DB_PASSWORD"):
        call_command("grant_access")


def test_web_and_worker_do_not_have_the_password_of_the_administration(settings):
    text = (settings.BASE_DIR / "compose.yaml").read_text()
    parts = dict(re.findall(r"^(?:  )?([\w-]+):.*\n((?:(?:    .*)?\n|  [ #].*\n)*)", text, re.M))
    with_it = {name for name, part in parts.items() if "${DB_PASSWORD" in part}
    assert with_it == {"migrate", "db"} and {"web", "worker"} <= set(parts)
    common = text.partition("x-app:")[2].partition("\nx-contacts")[0]
    assert "DB_USER: lifecycleguard_app\n" in common and "${APP_DB_PASSWORD" in common
    assert "${DB_PASSWORD" not in common


def test_only_the_current_database_is_open(role):
    """The copies kept by the scripts have the data of before. The real statements, never run:
    the other databases of the server of the tests are not ours."""
    done = []
    with connection.cursor() as cursor:
        database._databases(cursor, lambda text, **parts: done.append((text, parts["database"])))
        cursor.execute("SELECT datname FROM pg_database")
        names = {name for (name,) in cursor.fetchall()}
    current = sql.Identifier(connection.settings_dict["NAME"])
    closed = [name for text, name in done if text.startswith("REVOKE ALL ON DATABASE")]
    assert {name.as_string() for name in closed} == {f'"{name}"' for name in names}
    assert [name for text, name in done if text.startswith("GRANT")] == [current]


@pytest.mark.parametrize("password", ["abc$def-123456789", "abc def-123456789", "é" * 20])
def test_a_password_that_compose_would_change_is_refused(settings, monkeypatch, password):
    settings.APP_DB_PASSWORD = password
    with pytest.raises(CommandError, match="letters"):
        call_command("grant_access")
