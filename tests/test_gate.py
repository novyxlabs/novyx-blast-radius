"""The kill-test IS the spec for the blast-radius gate.

Proves the differentiated promise: gate ONLY the irreversible subset, graded on
live blast radius, with an argument-aware explanation. See
docs/blast-radius-gate-mvp.md.

RED until ``novyx_blast_radius`` is implemented. Wished-for API::

    from novyx_blast_radius import BlastRadiusAnalyzer, Verdict
    report = BlastRadiusAnalyzer(probe).analyze(migration_sql)
    report.verdict       # Verdict.AUTO_ALLOW | REQUIRES_APPROVAL | BLOCK
    report.flagged       # list[StatementRisk] that gate (irreversible + material)
    report.statements    # list[StatementRisk] for every parsed statement
    report.explanation   # argument-aware, generated from live counts
"""

from __future__ import annotations

from fakes import FakeSchemaProbe

from novyx_blast_radius import BlastRadiusAnalyzer, Verdict


def test_additive_only_migration_auto_allows(empty_probe):
    sql = "CREATE TABLE audit_log (id bigint);\nALTER TABLE users ADD COLUMN nickname text;"

    report = BlastRadiusAnalyzer(empty_probe).analyze(sql)

    assert report.verdict == Verdict.AUTO_ALLOW
    assert report.flagged == []


def test_drop_populated_column_requires_approval_and_explains():
    additive = "\n".join(f"ALTER TABLE users ADD COLUMN c{i} text;" for i in range(14))
    sql = additive + "\nALTER TABLE users DROP COLUMN legacy_token;"
    probe = FakeSchemaProbe(columns={("users", "legacy_token"): 2_300_000})

    report = BlastRadiusAnalyzer(probe).analyze(sql)

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert len(report.flagged) == 1
    assert report.flagged[0].object == "users.legacy_token"
    assert "legacy_token" in report.explanation
    assert "2,300,000" in report.explanation  # the live count, comma-grouped
    assert "additive" in report.explanation.lower()  # names that the rest are safe


def test_gate_flags_only_the_irreversible_subset():
    sql = (
        "ALTER TABLE users ADD COLUMN a text;\n"
        "ALTER TABLE users DROP COLUMN old_a;\n"
        "CREATE INDEX idx ON users (a);\n"
        "DROP TABLE legacy_sessions;\n"
    )
    probe = FakeSchemaProbe(columns={("users", "old_a"): 10}, tables={"legacy_sessions": 5})

    report = BlastRadiusAnalyzer(probe).analyze(sql)

    assert {s.object for s in report.flagged} == {"users.old_a", "legacy_sessions"}
    assert all(s.reversible is False for s in report.flagged)
    assert any(s.reversible for s in report.statements)  # additive ones present, not flagged


def test_irreversible_but_empty_does_not_gate():
    sql = "ALTER TABLE users DROP COLUMN unused;"
    probe = FakeSchemaProbe(columns={("users", "unused"): 0})

    report = BlastRadiusAnalyzer(probe).analyze(sql)

    assert report.verdict == Verdict.AUTO_ALLOW  # irreversible, but nothing to lose
    assert report.statements[0].reversible is False
    assert report.statements[0].blast_radius == 0
    assert report.flagged == []


def test_drop_column_with_missing_live_fact_fails_closed(empty_probe):
    sql = "ALTER TABLE users DROP COLUMN maybe_populated;"

    report = BlastRadiusAnalyzer(empty_probe).analyze(sql)

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert report.flagged[0].object == "users.maybe_populated"
    assert report.flagged[0].blast_radius is None
    assert "blast radius unknown" in report.explanation


def test_drop_table_with_missing_live_fact_fails_closed(empty_probe):
    sql = "DROP TABLE unknown_archive;"

    report = BlastRadiusAnalyzer(empty_probe).analyze(sql)

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert report.flagged[0].object == "unknown_archive"
    assert report.flagged[0].blast_radius is None
    assert "blast radius unknown" in report.explanation


def test_explanation_is_argument_aware_not_templated():
    sql = "ALTER TABLE users DROP COLUMN token;"

    small = BlastRadiusAnalyzer(FakeSchemaProbe(columns={("users", "token"): 100})).analyze(sql)
    large = BlastRadiusAnalyzer(FakeSchemaProbe(columns={("users", "token"): 5_000_000})).analyze(
        sql
    )

    assert "100" in small.explanation
    assert "5,000,000" in large.explanation
    assert small.explanation != large.explanation


def test_drop_table_on_large_table_blocks():
    sql = "DROP TABLE events;"
    probe = FakeSchemaProbe(tables={"events": 50_000_000})

    report = BlastRadiusAnalyzer(probe).analyze(sql)

    assert report.verdict == Verdict.BLOCK
    assert report.flagged[0].object == "events"


def test_schema_qualified_drop_probes_real_table_not_empty_namesake():
    # Regression: _name() used to strip the schema, so `DROP TABLE archive.events`
    # was probed as `events`. An empty public.events (row_count 0) then produced
    # AUTO_ALLOW while the real archive.events held 50M rows — a catastrophic drop
    # slipping through. The gate must probe the schema-qualified target.
    probe = FakeSchemaProbe(tables={"events": 0, "archive.events": 50_000_000})

    report = BlastRadiusAnalyzer(probe).analyze("DROP TABLE archive.events;")

    assert report.verdict == Verdict.BLOCK
    assert report.flagged[0].object == "archive.events"


def test_multi_target_truncate_fails_closed():
    # Regression: TRUNCATE tiny, huge assessed only the first table, so a huge
    # second target was never flagged. Multi-target truncate must fail closed.
    probe = FakeSchemaProbe(tables={"tiny": 0, "huge": 50_000_000})

    report = BlastRadiusAnalyzer(probe).analyze("TRUNCATE tiny, huge;")

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert report.verdict != Verdict.AUTO_ALLOW


def test_unrecognized_statement_fails_closed(empty_probe):
    # A narrowing type change is data-lossy but is NOT in the MVP's known set.
    # It must fail closed (surfaced for review), never be silently allowed.
    sql = "ALTER TABLE users ALTER COLUMN email TYPE varchar(1);"

    report = BlastRadiusAnalyzer(empty_probe).analyze(sql)

    assert report.verdict == Verdict.REQUIRES_APPROVAL  # not AUTO_ALLOW
    assert len(report.flagged) == 1
    assert report.flagged[0].reversible is False  # unknown treated as unsafe
    assert report.flagged[0].kind == "alter_other"
