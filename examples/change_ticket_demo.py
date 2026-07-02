"""One-screen Novyx Change Ticket demo.

Run: PYTHONPATH=. python examples/change_ticket_demo.py
"""

from __future__ import annotations

import json

from novyx_blast_radius import BlastRadiusAnalyzer, build_change_ticket
from novyx_blast_radius.probe import ColumnStats, TableStats

MIGRATION = """
CREATE TABLE feature_flags (id bigint, name text);
ALTER TABLE users ADD COLUMN last_seen_at timestamptz;
ALTER TABLE users ADD COLUMN referral_code text;
CREATE INDEX idx_users_last_seen ON users (last_seen_at);
ALTER TABLE orders ADD COLUMN coupon_id bigint;
ALTER TABLE users DROP COLUMN legacy_password_hash;
ALTER TABLE events ALTER COLUMN payload TYPE varchar(255);
DROP TABLE audit_events_2019;
"""

COLUMNS = {("users", "legacy_password_hash"): 2_300_000}
TABLES = {"audit_events_2019": 84_000_000}


class SeededProbe:
    def column_stats(self, table, column):
        nn = COLUMNS.get((table, column), 0)
        return ColumnStats(table, column, nn, nn, "text", (table, column) in COLUMNS)

    def table_stats(self, table):
        rc = TABLES.get(table, 0)
        return TableStats(table, rc, table in TABLES)


def main() -> None:
    report = BlastRadiusAnalyzer(SeededProbe()).analyze(MIGRATION)
    ticket = build_change_ticket(
        report,
        ticket_id="chg_agent_migration_001",
        tenant_id="ten_acme_platform",
        agent_id="cursor-prod-migration-agent",
        generated_at="2026-06-24T12:00:00Z",
    )

    print(ticket.render_text())
    print("\nJSON")
    print(json.dumps(ticket.to_dict(), indent=2))


if __name__ == "__main__":
    main()
