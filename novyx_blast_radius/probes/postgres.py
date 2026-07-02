"""Live Postgres SchemaProbe.

Smoke-validated against a real database, not unit-tested — the analyzer's logic is
covered against the fake probe. Pass a DB-API 2.0 connection (e.g. psycopg);
install with the ``postgres`` extra.

Note: for very large tables, ``count(*)`` is exact but slow; production should
offer a ``pg_class.reltuples`` estimate mode. Identifiers come from parsed
migration SQL (semi-trusted) and are double-quote escaped before interpolation.
"""

from __future__ import annotations

from ..probe import ColumnStats, TableStats


def _q(identifier: str) -> str:
    # Quote each part of a possibly schema-qualified identifier so that
    # ``archive.events`` becomes ``"archive"."events"`` (one quoted identifier
    # would look for a table literally named "archive.events").
    return ".".join('"' + part.replace('"', '""') + '"' for part in identifier.split("."))


def _split_schema(table: str) -> tuple[str | None, str]:
    parts = table.split(".")
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return None, parts[-1]


class PostgresSchemaProbe:
    def __init__(self, connection) -> None:
        self._conn = connection

    def column_stats(self, table: str, column: str) -> ColumnStats:
        schema, table_name = _split_schema(table)
        with self._conn.cursor() as cur:
            if schema is not None:
                cur.execute(
                    "SELECT data_type FROM information_schema.columns "
                    "WHERE table_schema = %s AND table_name = %s AND column_name = %s",
                    (schema, table_name, column),
                )
            else:
                cur.execute(
                    "SELECT data_type FROM information_schema.columns "
                    "WHERE table_name = %s AND column_name = %s",
                    (table_name, column),
                )
            row = cur.fetchone()
            if row is None:
                return ColumnStats(table, column, 0, 0, "", False)
            data_type = row[0]
            cur.execute(f"SELECT count(*), count({_q(column)}) FROM {_q(table)}")
            total, non_null = cur.fetchone()
            return ColumnStats(table, column, int(non_null), int(total), data_type, True)

    def table_stats(self, table: str) -> TableStats:
        with self._conn.cursor() as cur:
            cur.execute("SELECT to_regclass(%s)", (table,))
            if cur.fetchone()[0] is None:
                return TableStats(table, 0, False)
            cur.execute(f"SELECT count(*) FROM {_q(table)}")
            return TableStats(table, int(cur.fetchone()[0]), True)
