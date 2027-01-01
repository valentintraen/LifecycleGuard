import psycopg
import pytest
from django.core.management import CommandError, call_command
from django.db import connection
from django.db.migrations.recorder import MigrationRecorder

from system import foreign_code


def test_a_more_recent_database_is_refused(db):
    call_command("check_backup")
    MigrationRecorder(connection).record_applied("inventory", "9999_future")
    with pytest.raises(CommandError, match="more recent version: inventory 9999_future"):
        call_command("check_backup")


FUNCTION = "CREATE FUNCTION public.f(i int) RETURNS bool LANGUAGE sql IMMUTABLE AS 'SELECT true'"
TRIGGER = "CREATE FUNCTION public.f() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'"
TABLE = "CREATE TABLE x (i int, t text)"
# What could run something, one day, with the rights of who reads or changes the restored data.
CODE = {
    "function": [FUNCTION],
    "trigger": [
        TRIGGER,
        "CREATE TRIGGER t AFTER INSERT ON jobs_job FOR EACH ROW EXECUTE FUNCTION f()",
    ],
    "event trigger": [
        "CREATE FUNCTION public.f() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'",
        "CREATE EVENT TRIGGER t ON ddl_command_end EXECUTE FUNCTION f()",
    ],
    "view": ["CREATE VIEW x AS SELECT pg_read_file('postgresql.conf')"],
    "materialized view": ["CREATE MATERIALIZED VIEW x AS SELECT 1"],
    "rule": [TABLE, "CREATE RULE r AS ON INSERT TO x DO ALSO DELETE FROM x"],
    "check": ["CREATE TABLE x (i text CHECK (query_to_xml(i, true, true, '') IS NOT NULL))"],
    "default": ["CREATE TABLE x (i text DEFAULT pg_read_file('postgresql.conf'))"],
    "generated": ["CREATE TABLE x (i text, j text GENERATED ALWAYS AS (md5(i)) STORED)"],
    "index": [TABLE, "CREATE INDEX ON x (md5(t))"],
    "partial index": [TABLE, "CREATE INDEX ON x (i) WHERE md5(t) = 'x'"],
    "hidden call": [
        """CREATE TABLE x ("a'" text CHECK ("a'" <> pg_read_file('x') OR "a'" <> 'b'))"""
    ],
    "domain": ["CREATE DOMAIN x AS text CHECK (pg_read_file(VALUE) IS NOT NULL)"],
    "type": ["CREATE TYPE x AS ENUM ('a')"],
    "row type": ["CREATE TYPE x AS (i int)"],
    "operator": [
        "CREATE OPERATOR public.@@@@ (LEFTARG = int, RIGHTARG = int, FUNCTION = int4pl)",
    ],
    "cast": ["CREATE CAST (int AS inet) WITH INOUT AS IMPLICIT"],
    "policy": [TABLE, "CREATE POLICY p ON x USING (true)"],
    "hidden rows": ["ALTER TABLE inventory_server ENABLE ROW LEVEL SECURITY"],
    "schema": ["CREATE SCHEMA other"],
    "partition": ["CREATE TABLE x (i int) PARTITION BY RANGE (i)"],
    "statistics": [TABLE, "CREATE STATISTICS s ON (md5(t)) FROM x"],
    "extension": ["CREATE EXTENSION file_fdw"],
}


@pytest.mark.parametrize("name", CODE)
def test_a_backup_that_has_code_is_refused(db, name):
    with connection.cursor() as cursor:
        for text in CODE[name]:
            try:
                cursor.execute(text)
            except Exception as error:
                if isinstance(
                    error.__cause__,
                    psycopg.errors.FeatureNotSupported | psycopg.errors.UndefinedFile,
                ):
                    pytest.skip("not in the PostgreSQL of the tests")
                raise
    with pytest.raises(CommandError, match="not made by LifecycleGuard"):
        call_command("check_backup")


def test_a_function_that_hides_the_others_is_not_believed(db):
    """A search path left in the session, with an own `count`."""
    with connection.cursor() as cursor:
        cursor.execute(FUNCTION)
        cursor.execute("CREATE TABLE public.pg_proc (oid oid)")
        cursor.execute("SET LOCAL search_path = public, pg_catalog")
    with pytest.raises(CommandError, match="not made by LifecycleGuard"):
        call_command("check_backup")


def test_a_simple_table_of_a_person_is_accepted(db):
    with connection.cursor() as cursor:
        cursor.execute(
            "CREATE TABLE x (i int PRIMARY KEY CHECK (i > 0), t varchar(9) DEFAULT 'a(b)')"
        )
    call_command("check_backup")


# One object for each line of the list: a line that no longer works is seen here.
ALONE = {
    "function": FUNCTION,
    "operator": "CREATE OPERATOR public.@@@@ (LEFTARG = int, RIGHTARG = int, FUNCTION = int4pl)",
    "cast": "CREATE CAST (int AS inet) WITH INOUT",
    "operator class": "CREATE OPERATOR CLASS x FOR TYPE int USING btree"
    " AS FUNCTION 1 btint4cmp(int, int)",
    "operator family": "CREATE OPERATOR FAMILY x USING btree",
    "access method": "CREATE ACCESS METHOD x TYPE INDEX HANDLER bthandler",
    "language": "CREATE LANGUAGE x HANDLER plpgsql_call_handler",
    "foreign data wrapper": "CREATE FOREIGN DATA WRAPPER x",
    "foreign server": "CREATE FOREIGN DATA WRAPPER x; CREATE SERVER x FOREIGN DATA WRAPPER x",
    "event trigger": "CREATE FUNCTION f() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END';"
    " CREATE EVENT TRIGGER x ON ddl_command_end EXECUTE FUNCTION f()",
    "publication": "CREATE PUBLICATION x",
    "collation": """CREATE COLLATION x FROM "C" """,
    "text search configuration": "CREATE TEXT SEARCH CONFIGURATION x (COPY = simple)",
    "text search dictionary": "CREATE TEXT SEARCH DICTIONARY x (TEMPLATE = simple)",
    "text search parser": "CREATE TEXT SEARCH PARSER x (START = prsd_start,"
    " GETTOKEN = prsd_nexttoken, END = prsd_end, LEXTYPES = prsd_lextype)",
    "text search template": "CREATE TEXT SEARCH TEMPLATE x (LEXIZE = dsimple_lexize)",
    "conversion": "CREATE CONVERSION x FOR 'LATIN1' TO 'UTF8' FROM iso8859_1_to_utf8",
    "transform": "CREATE TRANSFORM FOR int LANGUAGE sql (FROM SQL WITH FUNCTION"
    " varchar_support(internal))",
    "schema": "CREATE SCHEMA x",
    "policy": "CREATE TABLE x (i int); CREATE POLICY p ON x USING (true)",
    "statistics": "CREATE TABLE x (i int, j int); CREATE STATISTICS s ON i, j FROM x",
    "rule or view": "CREATE VIEW x AS SELECT 1",
    "trigger": "CREATE TRIGGER x BEFORE UPDATE ON jobs_job FOR EACH ROW"
    " EXECUTE FUNCTION suppress_redundant_updates_trigger()",
    "kind of table": "CREATE TABLE x (i int) PARTITION BY RANGE (i)",
    "row level security": "ALTER TABLE jobs_job ENABLE ROW LEVEL SECURITY",
    "type": "CREATE TYPE x AS (i int)",
}


@pytest.mark.parametrize("name", ALONE)
def test_each_line_of_the_list_finds_its_object(db, name):
    with connection.cursor() as cursor:
        cursor.execute(ALONE[name])
    assert name in foreign_code.foreign_code(connection)


def test_every_line_of_the_list_is_tried():
    # The PostgreSQL of the tests has no extension to create.
    assert set(foreign_code._NEVER) - {"extension"} == set(ALONE)
