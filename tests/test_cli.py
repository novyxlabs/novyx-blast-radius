from __future__ import annotations

import json

from novyx_blast_radius.cli import main


def test_cli_json_blocks_and_writes_ticket(tmp_path):
    sql = tmp_path / "migration.sql"
    out = tmp_path / "ticket.json"
    sql.write_text("DROP TABLE audit_events_2019;", encoding="utf-8")

    code = main(
        [
            str(sql),
            "--format",
            "json",
            "--out",
            str(out),
            "--table",
            "audit_events_2019=84000000",
            "--ticket-id",
            "chg_test",
        ]
    )

    assert code == 3
    ticket = json.loads(out.read_text(encoding="utf-8"))
    assert ticket["ticket_id"] == "chg_test"
    assert ticket["ticket_hash"].startswith("sha256:")
    assert ticket["impact"]["verdict"] == "block"


def test_cli_requires_approval_exit_code(tmp_path, capsys):
    sql = tmp_path / "migration.sql"
    sql.write_text("ALTER TABLE users DROP COLUMN legacy_token;", encoding="utf-8")

    code = main([str(sql), "--column", "users.legacy_token=10"])

    captured = capsys.readouterr()
    assert code == 2
    assert "NOVYX CHANGE TICKET" in captured.out
    assert "Verdict: REQUIRES_APPROVAL" in captured.out


def test_cli_auto_allow_exit_code(tmp_path, capsys):
    sql = tmp_path / "migration.sql"
    sql.write_text("ALTER TABLE users ADD COLUMN nickname text;", encoding="utf-8")

    code = main([str(sql)])

    captured = capsys.readouterr()
    assert code == 0
    assert "Verdict: AUTO_ALLOW" in captured.out


def test_cli_markdown_writes_pr_ready_report(tmp_path):
    sql = tmp_path / "migration.sql"
    out = tmp_path / "ticket.md"
    sql.write_text("DROP TABLE audit_events_2019;", encoding="utf-8")

    code = main(
        [
            str(sql),
            "--format",
            "markdown",
            "--out",
            str(out),
            "--table",
            "audit_events_2019=84000000",
            "--no-fail",
        ]
    )

    markdown = out.read_text(encoding="utf-8")
    assert code == 0
    assert "# Novyx Change Ticket" in markdown
    assert "**Verdict:** `block`" in markdown
    assert "| Statement | Decision | Kind | Target | Impact |" in markdown
    assert "## Repair Prompt" in markdown


def test_cli_generates_github_workflow_ticket(tmp_path):
    workflow = tmp_path / "deploy.yml"
    out = tmp_path / "ticket.json"
    workflow.write_text(
        """
        name: deploy
        on: [pull_request]
        jobs:
          deploy:
            runs-on: ubuntu-latest
            environment: production
            steps:
              - run: kubectl apply -f k8s/
        """,
        encoding="utf-8",
    )

    code = main([str(workflow), "--kind", "github-workflow", "--format", "json", "--out", str(out)])

    ticket = json.loads(out.read_text(encoding="utf-8"))
    assert code == 3
    assert ticket["action"]["name"] == "github.workflow.update"
    assert ticket["impact"]["verdict"] == "block"
    assert ticket["impact"]["flagged_statements"][0]["impact_unit"] == "sensitive workflow surfaces"


def test_cli_generates_terraform_plan_ticket(tmp_path):
    plan = tmp_path / "terraform.tfplan.json"
    out = tmp_path / "ticket.json"
    plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_db_instance.prod",
                        "type": "aws_db_instance",
                        "change": {"actions": ["delete"], "before": {}, "after": {}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    code = main([str(plan), "--format", "json", "--out", str(out)])

    ticket = json.loads(out.read_text(encoding="utf-8"))
    assert code == 3
    assert ticket["action"]["name"] == "terraform.plan.apply"
    assert ticket["impact"]["verdict"] == "block"
    assert ticket["impact"]["flagged_statements"][0]["impact_unit"] == (
        "sensitive infrastructure surfaces"
    )


def test_cli_fails_closed_when_destructive_fact_is_missing(tmp_path, capsys):
    sql = tmp_path / "migration.sql"
    sql.write_text("DROP TABLE audit_events_2019;", encoding="utf-8")

    code = main([str(sql)])

    captured = capsys.readouterr()
    assert code == 2
    assert "unknown impact" in captured.out


def test_cli_no_fail_for_demo_mode(tmp_path):
    sql = tmp_path / "migration.sql"
    sql.write_text("DROP TABLE audit_events_2019;", encoding="utf-8")

    code = main([str(sql), "--table", "audit_events_2019=84000000", "--no-fail"])

    assert code == 0


def test_cli_rejects_bad_seed(tmp_path, capsys):
    sql = tmp_path / "migration.sql"
    sql.write_text("DROP TABLE audit_events_2019;", encoding="utf-8")

    code = main([str(sql), "--table", "audit_events_2019=not-a-number"])

    captured = capsys.readouterr()
    assert code == 64
    assert "count must be an integer" in captured.err


def test_cli_verify_ticket_accepts_valid_ticket(tmp_path, capsys):
    sql = tmp_path / "migration.sql"
    out = tmp_path / "ticket.json"
    sql.write_text("ALTER TABLE users ADD COLUMN nickname text;", encoding="utf-8")
    assert main([str(sql), "--format", "json", "--out", str(out)]) == 0

    code = main(["--verify-ticket", str(out)])

    captured = capsys.readouterr()
    assert code == 0
    assert "hash-consistent sha256:" in captured.out


def test_cli_verify_ticket_rejects_tampering(tmp_path, capsys):
    sql = tmp_path / "migration.sql"
    out = tmp_path / "ticket.json"
    sql.write_text("ALTER TABLE users ADD COLUMN nickname text;", encoding="utf-8")
    assert main([str(sql), "--format", "json", "--out", str(out)]) == 0
    ticket = json.loads(out.read_text(encoding="utf-8"))
    ticket["impact"]["verdict"] = "block"
    out.write_text(json.dumps(ticket), encoding="utf-8")

    code = main(["--verify-ticket", str(out)])

    captured = capsys.readouterr()
    assert code == 65
    assert "hash-mismatch" in captured.err
