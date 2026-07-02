"""Live schema facts the gate joins against. Injected (fake in tests, Postgres
in prod) so the analyzer's intelligence runs without a database in unit tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass
class ColumnStats:
    table: str
    column: str
    non_null_count: int
    row_count: int
    data_type: str
    exists: bool


@dataclass
class TableStats:
    table: str
    row_count: int
    exists: bool


class SchemaProbe(Protocol):
    def column_stats(self, table: str, column: str) -> ColumnStats: ...

    def table_stats(self, table: str) -> TableStats: ...
