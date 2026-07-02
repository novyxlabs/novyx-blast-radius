from __future__ import annotations

import json

from novyx_blast_radius import Verdict, analyze_pr_changes
from novyx_blast_radius.pr_check import main


def test_pr_check_aggregates_sql_workflow_and_terraform(tmp_path):
    migration = tmp_path / "db" / "drop.sql"
    workflow = tmp_path / ".github" / "workflows" / "deploy.yml"
    plan = tmp_path / "terraform.tfplan.json"
    migration.parent.mkdir()
    workflow.parent.mkdir(parents=True)

    migration.write_text("ALTER TABLE users DROP COLUMN legacy_token;", encoding="utf-8")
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
    plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_iam_policy.agent_admin",
                        "type": "aws_iam_policy",
                        "change": {
                            "actions": ["create"],
                            "after": {
                                "policy": {
                                    "Statement": {
                                        "Effect": "Allow",
                                        "Action": "*",
                                        "Resource": "*",
                                    }
                                }
                            },
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    report = analyze_pr_changes(
        [str(migration), str(workflow), str(plan)],
        columns={("users", "legacy_token"): 2_300_000},
    )

    assert report.verdict == Verdict.BLOCK
    assert {risk.kind for risk in report.flagged} == {
        "drop_column",
        "workflow_pr_deploy",
        "terraform_iam_admin_policy",
    }
    assert any("db/drop.sql:users.legacy_token" in risk.object for risk in report.flagged)


def test_pr_check_fails_closed_on_terraform_source_without_plan(tmp_path):
    source = tmp_path / "main.tf"
    source.write_text('resource "aws_iam_policy" "x" {}', encoding="utf-8")

    report = analyze_pr_changes([str(source)])

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert report.flagged[0].kind == "terraform_plan_required"


def test_pr_check_ignores_terraform_source_when_plan_is_present(tmp_path):
    source = tmp_path / "main.tf"
    plan = tmp_path / "terraform.tfplan.json"
    source.write_text('resource "aws_instance" "web" {}', encoding="utf-8")
    plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": "aws_instance.web",
                        "type": "aws_instance",
                        "change": {"actions": ["update"], "after": {"tags": {"Owner": "platform"}}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    report = analyze_pr_changes([str(source), str(plan)])

    assert report.verdict == Verdict.AUTO_ALLOW
    assert report.flagged == []


def test_pr_check_cli_writes_one_markdown_ticket(tmp_path):
    changed = tmp_path / "changed.txt"
    workflow = tmp_path / ".github" / "workflows" / "deploy.yml"
    out = tmp_path / "ticket.md"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        """
        name: deploy
        on: [pull_request]
        jobs:
          deploy:
            runs-on: ubuntu-latest
            environment: production
            steps:
              - run: fly deploy --remote-only
        """,
        encoding="utf-8",
    )
    changed.write_text(f"{workflow}\n", encoding="utf-8")

    code = main(["--changed-files", str(changed), "--out", str(out)])

    markdown = out.read_text(encoding="utf-8")
    assert code == 3
    assert "# Novyx Change Ticket" in markdown
    assert "**Action:** `pull_request.change`" in markdown
    assert "workflow_pr_deploy" in markdown
    assert "sensitive workflow surfaces" in markdown


def test_pr_check_cli_auto_allows_when_no_supported_files(tmp_path, capsys):
    readme = tmp_path / "README.md"
    readme.write_text("docs", encoding="utf-8")

    code = main([str(readme)])

    captured = capsys.readouterr()
    assert code == 0
    assert "No supported SQL, GitHub workflow, or Terraform plan changes" in captured.out
