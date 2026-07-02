"""Demo: Novyx Change Ticket for an AI-authored Terraform plan."""

from __future__ import annotations

import json

from novyx_blast_radius import TerraformPlanAnalyzer, build_change_ticket


PLAN = json.dumps(
    {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": "aws_iam_policy.agent_admin",
                "type": "aws_iam_policy",
                "change": {
                    "actions": ["create"],
                    "after": {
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
                },
            },
            {
                "address": "aws_security_group_rule.ssh_world",
                "type": "aws_security_group_rule",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "type": "ingress",
                        "from_port": 22,
                        "to_port": 22,
                        "cidr_blocks": ["0.0.0.0/0"],
                    },
                },
            },
            {
                "address": "aws_db_instance.prod",
                "type": "aws_db_instance",
                "change": {
                    "actions": ["delete"],
                    "before": {"identifier": "prod"},
                    "after": {},
                },
            },
        ],
    }
)


def main() -> None:
    report = TerraformPlanAnalyzer().analyze(PLAN, path="terraform.tfplan.json")
    ticket = build_change_ticket(
        report,
        ticket_id="chg_terraform_demo_001",
        action_name="terraform.plan.apply",
        agent_id="coding-agent",
    )
    print(ticket.render_text())


if __name__ == "__main__":
    main()
