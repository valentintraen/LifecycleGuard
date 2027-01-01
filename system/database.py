"""The role of PostgreSQL that `web` and `worker` use: it only reads and writes rows (SEC-12).

The scripts of `deploy/` and the migrations use the role that created the database.
"""

from django.db import connection, transaction
from psycopg import sql

ROLE = "lifecycleguard_app"
BACKUP_ROLE = "lifecycleguard_backup"  # of the job of the backups: it only reads (OPS-6)
_NOTHING_ELSE = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
_NOTHING_ELSE += " CONNECTION LIMIT -1 VALID UNTIL 'infinity'"
# Only the migrations write here.
_READ_ONLY = ("django_migrations",)
# What creates a large object, that PostgreSQL gives to everybody.
_LARGE_OBJECTS = ("lo_create(oid)", "lo_creat(integer)", "lo_from_bytea(oid, bytea)")


@transaction.atomic
def grant(password, role=ROLE, writes=True):
    """Creates the role if needed, and gives it its exact rights: run after each migration."""
    name = sql.Identifier(role)
    with connection.cursor() as cursor:

        def run(text, **parts):
            cursor.execute(sql.SQL(text).format(role=name, **parts))

        cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [role])
        if not cursor.fetchone():
            run("CREATE ROLE {role}")
        # Its hash: the password itself could be written in the logs of PostgreSQL.
        hashed = connection.connection.pgconn.encrypt_password(
            password.encode(), role.encode(), b"scram-sha-256"
        ).decode()
        run("ALTER ROLE {role} " + _NOTHING_ELSE + " PASSWORD {hash}", hash=sql.Literal(hashed))
        cursor.execute(
            "SELECT roleid::regrole::text, grantor::regrole::text"
            " FROM pg_auth_members WHERE member = %s::regrole",
            [name.as_string()],
        )
        for group, grantor in cursor.fetchall():  # already quoted by regrole
            parts = {"group": sql.SQL(group), "grantor": sql.SQL(grantor)}
            run("REVOKE {group} FROM {role} GRANTED BY {grantor} CASCADE", **parts)
        # A role can change its own settings, such as "read only": they would stay for ever.
        cursor.execute("SELECT current_database()")
        database = sql.Identifier(cursor.fetchone()[0])
        run("ALTER ROLE {role} RESET ALL")
        run("ALTER ROLE {role} IN DATABASE {database} RESET ALL", database=database)
        run("REASSIGN OWNED BY {role} TO CURRENT_USER")
        _databases(cursor, run)
        run("REVOKE ALL ON SCHEMA public FROM PUBLIC, {role} CASCADE")
        run("GRANT USAGE ON SCHEMA public TO {role}")
        run("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, {role} CASCADE")
        run("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, {role} CASCADE")
        # Out of the tables, and only read by who created it: one of them stopped every backup.
        for function in _LARGE_OBJECTS:
            run(f"REVOKE EXECUTE ON FUNCTION pg_catalog.{function} FROM PUBLIC, {{role}} CASCADE")
        run("GRANT SELECT ON ALL TABLES IN SCHEMA public TO {role}")
        run("GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}")
        if not writes:
            return
        run("GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}")
        run("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {role}")
        for table in _READ_ONLY:
            run("REVOKE INSERT, UPDATE, DELETE ON {table} FROM {role}", table=sql.Identifier(table))


def close(role):
    """An account that is no longer wanted: its password stops working."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [role])
        if cursor.fetchone():
            cursor.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))


def _databases(cursor, run):
    """The copies kept by the scripts have the data of before: only the current one is open."""
    cursor.execute("SELECT datname, datname = current_database() FROM pg_database")
    for name, is_current in cursor.fetchall():
        database = sql.Identifier(name)
        run("REVOKE ALL ON DATABASE {database} FROM PUBLIC, {role} CASCADE", database=database)
        if is_current:
            run("GRANT CONNECT ON DATABASE {database} TO {role}", database=database)
