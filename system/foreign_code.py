"""What a database can have that runs by itself: a backup that has any of it is refused (OPS-3).

The file can come from another machine, or from a worker that was taken over. Its tables are used
later by the role that administers PostgreSQL: a function, a trigger or an expression in them would
then run with its rights. The application creates none, so nothing has to be judged: only what is
listed here as harmless is accepted.
"""

import re

from django.db import transaction

# What PostgreSQL gives to an object that it did not create itself.
_FIRST = 16384
# Never created by the application. The internal triggers are those of the foreign keys.
_NEVER = {
    "function": "pg_proc",
    "operator": "pg_operator",
    "cast": "pg_cast",
    "operator class": "pg_opclass",
    "operator family": "pg_opfamily",
    "access method": "pg_am",
    "language": "pg_language",
    "foreign data wrapper": "pg_foreign_data_wrapper",
    "foreign server": "pg_foreign_server",
    "event trigger": "pg_event_trigger",
    "publication": "pg_publication",
    "extension": "pg_extension",
    "collation": "pg_collation",
    "text search configuration": "pg_ts_config",
    "text search dictionary": "pg_ts_dict",
    "text search parser": "pg_ts_parser",
    "text search template": "pg_ts_template",
    "conversion": "pg_conversion",
    "transform": "pg_transform",
    "schema": "pg_namespace",
    "policy": "pg_policy",
    "statistics": "pg_statistic_ext",
    "rule or view": "pg_rewrite",
    "trigger": "pg_trigger WHERE NOT tgisinternal AND",
    # Tables, indexes, sequences, and the tables of the long values.
    "kind of table": "pg_class WHERE relkind NOT IN ('r', 'i', 'S', 't') AND",
    # Rows that nobody would see.
    "row level security": "pg_class WHERE (relrowsecurity OR relforcerowsecurity) AND",
    # The type of the rows of a table, and lists of a type.
    "type": "pg_type WHERE NOT (typtype = 'b' AND typcategory = 'A')"
    " AND NOT (typtype = 'c' AND typrelid IN (SELECT oid FROM pg_class WHERE relkind = 'r')) AND",
}
_EXPRESSIONS = f"""
    SELECT pg_get_expr(adbin, adrelid) FROM pg_attrdef WHERE oid >= {_FIRST}
    UNION SELECT pg_get_constraintdef(oid) FROM pg_constraint
        WHERE contype NOT IN ('p', 'u', 'f', 'n') AND oid >= {_FIRST}
    UNION SELECT pg_get_expr(indexprs, indrelid) FROM pg_index
        WHERE indexprs IS NOT NULL AND indexrelid >= {_FIRST}
    UNION SELECT pg_get_expr(indpred, indrelid) FROM pg_index
        WHERE indpred IS NOT NULL AND indexrelid >= {_FIRST}
"""  # noqa: S608 - only a number of this file
# Read together, in their order: a quote in the name of a column does not start a text.
_QUOTED = re.compile(r"""'(?:[^']|'')*'|"(?:[^"]|"")*\"""")
# PostgreSQL writes a call without a space before the parenthesis, and `ANY (` or `AND (` with one.
_CALL = re.compile(r'([\w$."]+)\(')
# The last ones are types with a length, such as `character varying(10)`.
_HARMLESS = {"lower", "upper", "varying", "character", "numeric"}


def calls(expression):
    """Names of the functions of an expression, as PostgreSQL writes it, but the harmless ones."""
    without = _QUOTED.sub(lambda match: match[0][0] * 2, expression)
    return {name for name in _CALL.findall(without) if name not in _HARMLESS}


def foreign_code(connection):
    """[what was found], empty for a database made by the application."""
    found = []
    with transaction.atomic(using=connection.alias), connection.cursor() as cursor:
        # The names below are those of PostgreSQL, whatever the backup created or set.
        cursor.execute("SET LOCAL search_path = pg_catalog")
        for name, table in _NEVER.items():
            where = "" if table.endswith("AND") else " WHERE"
            query = f"SELECT 1 FROM {table}{where} oid >= {_FIRST} LIMIT 1"  # noqa: S608
            cursor.execute(query)
            if cursor.fetchone():
                found.append(name)
        cursor.execute(_EXPRESSIONS)
        if any(calls(text) for (text,) in cursor.fetchall()):
            found.append("expression")
        cursor.execute("SET LOCAL search_path TO DEFAULT")
    return found
