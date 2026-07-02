"""In-memory schema facts for local demos and PR checks without a database."""

from __future__ import annotations

from .probe import ColumnStats, TableStats


class SeededProbe:
    def __init__(self, columns: dict[tuple[str, str], int], tables: dict[str, int]) -> None:
        self._columns = columns
        self._tables = tables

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
