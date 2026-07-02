from __future__ import annotations

import json

from novyx_blast_radius import TerraformPlanAnalyzer, Verdict, build_change_ticket


def _plan(*resource_changes):
    return json.dumps({"format_version": "1.2", "resource_changes": list(resource_changes)})


def _change(address, resource_type, actions, after=None, before=None):
    return {
        "address": address,
        "type": resource_type,
        "change": {
            "actions": actions,
            "before": before or {},
            "after": after or {},
        },
    }


def test_terraform_allows_low_risk_update():
    report = TerraformPlanAnalyzer().analyze(
        _plan(
            _change(
                "aws_instance.web",
                "aws_instance",
                ["update"],
                after={"tags": {"Owner": "platform"}},
            )
        )
    )

    assert report.verdict == Verdict.AUTO_ALLOW
    assert report.flagged == []


def test_terraform_blocks_admin_iam_policy():
    report = TerraformPlanAnalyzer().analyze(
        _plan(
            _change(
                "aws_iam_policy.agent_admin",
                "aws_iam_policy",
                ["create"],
                after={
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "*",
                                    "Resource": "*",
                                }
                            ],
                        }
                    )
                },
            )
        )
    )

    assert report.verdict == Verdict.BLOCK
    assert report.flagged[0].kind == "terraform_iam_admin_policy"
    assert report.flagged[0].impact_unit == "sensitive infrastructure surfaces"


def test_terraform_blocks_public_sensitive_ingress():
    report = TerraformPlanAnalyzer().analyze(
        _plan(
            _change(
                "aws_security_group_rule.ssh_world",
                "aws_security_group_rule",
                ["create"],
                after={
                    "type": "ingress",
                    "from_port": 22,
                    "to_port": 22,
                    "cidr_blocks": ["0.0.0.0/0"],
                },
            )
        )
    )

    assert report.verdict == Verdict.BLOCK
    assert report.flagged[0].kind == "terraform_public_ingress"


def test_terraform_blocks_all_traffic_public_ingress():
    # Regression: protocol "-1" (all traffic) uses from_port=to_port=0, so the
    # `from_port <= port <= to_port` check was False for every sensitive port and
    # a wide-open rule slipped through unflagged.
    report = TerraformPlanAnalyzer().analyze(
        _plan(
            _change(
                "aws_security_group_rule.world_all",
                "aws_security_group_rule",
                ["create"],
                after={
                    "type": "ingress",
                    "protocol": "-1",
                    "from_port": 0,
                    "to_port": 0,
                    "cidr_blocks": ["0.0.0.0/0"],
                },
            )
        )
    )

    assert report.verdict == Verdict.BLOCK
    assert report.flagged[0].kind == "terraform_public_ingress"


def test_terraform_blocks_rds_destroy():
    report = TerraformPlanAnalyzer().analyze(
        _plan(_change("aws_db_instance.prod", "aws_db_instance", ["delete"]))
    )

    assert report.verdict == Verdict.BLOCK
    assert report.flagged[0].kind == "terraform_sensitive_destroy"


def test_terraform_plan_ticket_has_infra_repair_guidance():
    report = TerraformPlanAnalyzer().analyze(
        _plan(
            _change(
                "aws_iam_role_policy.agent_admin",
                "aws_iam_role_policy",
                ["create"],
                after={
                    "policy": {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    }
                },
            )
        )
    )

    ticket = build_change_ticket(report, action_name="terraform.plan.apply")
    markdown = ticket.render_markdown()

    assert ticket.to_dict()["impact"]["verdict"] == Verdict.BLOCK.value
    assert "sensitive infrastructure surfaces" in markdown
    assert "least-privilege IAM actions" in markdown


def test_terraform_unparseable_plan_fails_closed():
    report = TerraformPlanAnalyzer().analyze("{not-json")

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert report.flagged[0].kind == "terraform_unparseable_plan"
    assert report.flagged[0].blast_radius is None
