"""Statement classification — the structural axis, fail-closed.

Three buckets: ADDITIVE (reversible, no data loss), IRREVERSIBLE (graded on live
blast radius), and UNKNOWN (unparseable OR parsed-but-unrecognized) which fails
closed. Anything we don't explicitly recognize gates — a gate that treated
unknown SQL as additive would silently pass dangerous statements.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

ADDITIVE = "additive"
IRREVERSIBLE = "irreversible"
UNKNOWN = "unknown"


@dataclass
class Intent:
    kind: str
    bucket: str
    table: Optional[str] = None
    column: Optional[str] = None


def split_statements(migration_sql: str) -> List[str]:
    # MVP: naive split on ';'. DDL migrations don't embed statement-terminating
    # semicolons; production should use a statement-aware tokenizer.
    return [part.strip() for part in migration_sql.split(";") if part.strip()]


def classify_statement(statement_sql: str) -> Intent:
    try:
        parsed = sqlglot.parse_one(statement_sql, read="postgres")
    except SqlglotError:
        return Intent("unparseable", UNKNOWN)
    if parsed is None:
        return Intent("empty", UNKNOWN)

    if isinstance(parsed, exp.Create):
        kind = (parsed.args.get("kind") or "object").lower()
        return Intent(f"create_{kind}", ADDITIVE)

    if isinstance(parsed, exp.Drop):
        kind = (parsed.args.get("kind") or "").upper()
        if kind == "TABLE":
            return Intent("drop_table", IRREVERSIBLE, table=_qualified_table(parsed.this))
        if kind == "INDEX":
            return Intent("drop_index", ADDITIVE)  # no row data lost
        return Intent(f"drop_{kind.lower() or 'object'}", UNKNOWN)

    if type(parsed).__name__ == "TruncateTable":
        tables = parsed.args.get("expressions") or []
        # A single TRUNCATE statement can target multiple tables. We can only
        # model one blast radius per statement, so fail closed on multi-target
        # rather than silently assessing the first table and ignoring the rest.
        if len(tables) > 1:
            return Intent("truncate_multi", UNKNOWN)
        return Intent(
            "truncate", IRREVERSIBLE, table=_qualified_table(tables[0]) if tables else None
        )

    if isinstance(parsed, exp.Alter):
        table = _qualified_table(parsed.this)
        actions = parsed.args.get("actions") or []
        if len(actions) == 1:
            action = actions[0]
            if isinstance(action, exp.ColumnDef):
                return Intent("add_column", ADDITIVE, table=table, column=action.name)
            if isinstance(action, exp.Drop) and (action.args.get("kind") or "").upper() == "COLUMN":
                return Intent("drop_column", IRREVERSIBLE, table=table, column=_name(action.this))
        # Any other ALTER (e.g. narrowing ALTER COLUMN ... TYPE) is data-risky and
        # not yet modeled -> fail closed.
        return Intent("alter_other", UNKNOWN, table=table)

    return Intent("unknown", UNKNOWN)


def _name(node) -> Optional[str]:
    if node is None:
        return None
    return getattr(node, "name", None) or None


def _qualified_table(node) -> Optional[str]:
    """Schema-qualified table name (e.g. ``archive.events``).

    Dropping the schema lets ``DROP TABLE archive.events`` be probed against an
    empty ``public.events``, which can auto-allow a catastrophic drop. Preserve
    every identifier part so the probe queries the real target.
    """
    if node is None:
        return None
    parts = [getattr(node, attr, None) for attr in ("catalog", "db", "name")]
    qualified = ".".join(part for part in parts if part)
    return qualified or None
