"""Test doubles for schema facts."""

from __future__ import annotations

from novyx_blast_radius.probe import ColumnStats, TableStats


class FakeSchemaProbe:
    def __init__(self, columns: dict | None = None, tables: dict | None = None) -> None:
        # columns: {(table, column): non_null_count}, tables: {table: row_count}
        self._columns = dict(columns or {})
        self._tables = dict(tables or {})

    def column_stats(self, table: str, column: str) -> ColumnStats:
        key = (table, column)
        non_null = self._columns.get(key, 0)
        return ColumnStats(
            table=table,
            column=column,
            non_null_count=non_null,
            row_count=non_null,
            data_type="text",
            exists=key in self._columns,
        )

    def table_stats(self, table: str) -> TableStats:
        rows = self._tables.get(table, 0)
        return TableStats(table=table, row_count=rows, exists=table in self._tables)
