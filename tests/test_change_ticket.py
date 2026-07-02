from __future__ import annotations

from fakes import FakeSchemaProbe

from novyx_blast_radius import BlastRadiusAnalyzer, Verdict, build_change_ticket, verify_ticket_hash


def test_change_ticket_blocks_catastrophic_migration():
    report = BlastRadiusAnalyzer(
        FakeSchemaProbe(
            columns={("users", "legacy_password_hash"): 2_300_000},
            tables={"audit_events_2019": 84_000_000},
        )
    ).analyze(
        """
        ALTER TABLE users ADD COLUMN last_seen_at timestamptz;
        ALTER TABLE users DROP COLUMN legacy_password_hash;
        DROP TABLE audit_events_2019;
        """
    )

    ticket = build_change_ticket(report).to_dict()

    assert ticket["ticket_version"] == "novyx.change_ticket.v1"
    assert ticket["impact"]["verdict"] == Verdict.BLOCK.value
    assert ticket["action"]["can_execute"] is False
    assert ticket["approval"]["status"] == "blocked_by_policy"
    assert ticket["operator_review"]["decision"] == "revise_required"
    assert ticket["operator_review"]["approval_blockers"]
    assert ticket["recovery"]["strategy"] == "revise_change"
    assert ticket["repair"]["status"] == "revise_required"
    assert ticket["repair"]["blocked_statements"] == [3]
    assert any("archive/rename" in alt for alt in ticket["repair"]["safer_alternatives"])
    assert any(s["object"] == "audit_events_2019" for s in ticket["impact"]["flagged_statements"])


def test_change_ticket_requires_approval_for_material_drop():
    report = BlastRadiusAnalyzer(
        FakeSchemaProbe(columns={("users", "legacy_token"): 2_300_000})
    ).analyze("ALTER TABLE users DROP COLUMN legacy_token;")

    ticket = build_change_ticket(report, approval_role="platform-lead").to_dict()

    assert ticket["impact"]["verdict"] == Verdict.REQUIRES_APPROVAL.value
    assert ticket["action"]["can_execute"] is False
    assert ticket["action"]["requires_approval"] is True
    assert ticket["approval"]["status"] == "required"
    assert ticket["approval"]["required_role"] == "platform-lead"
    assert ticket["operator_review"]["decision"] == "approve_or_revise"
    assert ticket["operator_review"]["owner_role"] == "platform-lead"
    assert (
        "approval reason cites the concrete blast radius"
        in ticket["operator_review"]["must_verify"]
    )
    assert ticket["impact"]["flagged_statements"][0]["blast_radius"] == 2_300_000
    assert ticket["repair"]["status"] == "approval_or_revise"
    assert "backup or rollback reference" in ticket["repair"]["evidence_required"]


def test_change_ticket_auto_allows_additive_only():
    report = BlastRadiusAnalyzer(FakeSchemaProbe()).analyze(
        "CREATE TABLE audit_log (id bigint); ALTER TABLE users ADD COLUMN nickname text;"
    )

    ticket = build_change_ticket(report).to_dict()

    assert ticket["impact"]["verdict"] == Verdict.AUTO_ALLOW.value
    assert ticket["action"]["can_execute"] is True
    assert ticket["approval"]["status"] == "not_required"
    assert ticket["operator_review"]["decision"] == "no_review_required"
    assert ticket["impact"]["flagged_statements"] == []


def test_change_ticket_preview_evidence_does_not_overclaim():
    report = BlastRadiusAnalyzer(FakeSchemaProbe(columns={("users", "legacy_token"): 10})).analyze(
        "ALTER TABLE users DROP COLUMN legacy_token;"
    )

    ticket = build_change_ticket(report).to_dict()

    assert ticket["evidence"]["status"] == "preview_not_recorded"
    assert ticket["evidence"]["certificate_status"] == "not_yet_generated"
    assert "signed_trace_certificate" in ticket["evidence"]["required_before_execution"]


def test_change_ticket_hash_verifies_and_detects_tampering():
    report = BlastRadiusAnalyzer(FakeSchemaProbe(columns={("users", "legacy_token"): 10})).analyze(
        "ALTER TABLE users DROP COLUMN legacy_token;"
    )

    ticket = build_change_ticket(report).to_dict()

    assert verify_ticket_hash(ticket) is True
    ticket["impact"]["flagged_statements"][0]["blast_radius"] = 0
    assert verify_ticket_hash(ticket) is False


def test_change_ticket_text_is_buyer_readable():
    report = BlastRadiusAnalyzer(
        FakeSchemaProbe(columns={("users", "legacy_token"): 2_300_000})
    ).analyze("ALTER TABLE users DROP COLUMN legacy_token;")

    text = build_change_ticket(report, ticket_id="chg_1").render_text()

    assert "NOVYX CHANGE TICKET" in text
    assert "Verdict: REQUIRES_APPROVAL" in text
    assert "users.legacy_token" in text
    assert "2,300,000 rows" in text
    assert "required approver: platform-lead" in text
    assert "Operator Review" in text
    assert "verify: approval reason cites the concrete blast radius" in text
    assert "Repair Prompt" in text
    assert "safer alternative" in text


def test_change_ticket_markdown_is_pr_ready():
    report = BlastRadiusAnalyzer(
        FakeSchemaProbe(
            columns={("users", "legacy_token"): 2_300_000},
            tables={"audit_events_2019": 84_000_000},
        )
    ).analyze(
        """
        ALTER TABLE users DROP COLUMN legacy_token;
        DROP TABLE audit_events_2019;
        """
    )

    markdown = build_change_ticket(report, ticket_id="chg_pr_1").render_markdown()

    assert "# Novyx Change Ticket" in markdown
    assert "**Verdict:** `block`" in markdown
    assert "**Hash:** `sha256:" in markdown
    assert "| Statement | Decision | Kind | Target | Impact |" in markdown
    assert "## Operator Review" in markdown
    assert "### Approval Blockers" in markdown
    assert "`users.legacy_token`" in markdown
    assert "84,000,000 rows" in markdown
    assert "## Repair Prompt" in markdown
    assert "### Safer Alternatives" in markdown
