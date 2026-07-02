"""Change Ticket artifact for presenting a gated production mutation.

This module intentionally stays local-preview only. It packages the RiskReport
with the approval/evidence/recovery fields Novyx already owns elsewhere, without
claiming those production systems have been invoked yet.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .types import RiskReport, StatementRisk, Verdict


TICKET_VERSION = "novyx.change_ticket.v1"


@dataclass(frozen=True)
class ChangeTicket:
    ticket: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return self.ticket

    def render_text(self) -> str:
        action = self.ticket["action"]
        impact = self.ticket["impact"]
        approval = self.ticket["approval"]
        evidence = self.ticket["evidence"]
        recovery = self.ticket["recovery"]
        operator_review = self.ticket["operator_review"]

        lines = [
            "NOVYX CHANGE TICKET",
            f"Ticket: {self.ticket['ticket_id']}",
            f"Verdict: {impact['verdict'].upper()}",
            f"Action: {action['name']} ({action['environment']}) by {action['agent_id']}",
            "",
            "Impact",
        ]

        flagged = impact["flagged_statements"]
        if flagged:
            for statement in flagged:
                lines.append(
                    f"- statement {statement['position']}: {statement['decision'].upper()} "
                    f"{statement['kind']} {statement['object'] or 'unknown target'} "
                    f"({_impact_text(statement)})"
                )
        else:
            lines.append("- no statements gated")

        lines.extend(
            [
                f"- auto-allowed statements: {impact['auto_allowed_statements']}",
                f"- summary: {impact['summary']}",
                "",
                "Decision",
                f"- can execute now: {str(action['can_execute']).lower()}",
                f"- approval status: {approval['status']}",
                f"- required approver: {approval['required_role'] or 'none'}",
                "",
                "Operator Review",
                f"- decision: {operator_review['decision']}",
                f"- owner role: {operator_review['owner_role'] or 'none'}",
            ]
        )
        for item in operator_review["must_verify"]:
            lines.append(f"- verify: {item}")
        for blocker in operator_review["approval_blockers"]:
            lines.append(f"- blocker: {blocker}")
        lines.extend(
            [
                "",
                "Evidence",
                f"- status: {evidence['status']}",
                f"- certificate: {evidence['certificate_status']}",
                "",
                "Recovery",
                f"- strategy: {recovery['strategy']}",
                f"- note: {recovery['note']}",
            ]
        )
        repair = self.ticket.get("repair")
        if repair and repair["status"] != "not_required":
            lines.extend(
                [
                    "",
                    "Repair Prompt",
                    repair["prompt"],
                ]
            )
            for constraint in repair["constraints"]:
                lines.append(f"- constraint: {constraint}")
            for alternative in repair["safer_alternatives"]:
                lines.append(f"- safer alternative: {alternative}")
        return "\n".join(lines)

    def render_markdown(self) -> str:
        action = self.ticket["action"]
        impact = self.ticket["impact"]
        approval = self.ticket["approval"]
        evidence = self.ticket["evidence"]
        recovery = self.ticket["recovery"]
        operator_review = self.ticket["operator_review"]
        repair = self.ticket.get("repair")

        lines = [
            "# Novyx Change Ticket",
            "",
            f"**Verdict:** `{impact['verdict']}`",
            f"**Ticket:** `{self.ticket['ticket_id']}`",
            f"**Hash:** `{self.ticket['ticket_hash']}`",
            f"**Action:** `{action['name']}` in `{action['environment']}` by `{action['agent_id']}`",
            "",
            "## Impact",
            "",
            f"{impact['summary']}",
            "",
        ]

        flagged = impact["flagged_statements"]
        if flagged:
            lines.extend(
                [
                    "| Statement | Decision | Kind | Target | Impact |",
                    "| ---: | --- | --- | --- | --- |",
                ]
            )
            for statement in flagged:
                lines.append(
                    "| "
                    f"{statement['position']} | "
                    f"`{statement['decision']}` | "
                    f"`{statement['kind']}` | "
                    f"`{statement['object'] or 'unknown target'}` | "
                    f"{_impact_text(statement)} |"
                )
        else:
            lines.append("No statements gated.")

        lines.extend(
            [
                "",
                "## Decision",
                "",
                f"- Can execute now: `{str(action['can_execute']).lower()}`",
                f"- Approval status: `{approval['status']}`",
                f"- Required approver: `{approval['required_role'] or 'none'}`",
                "",
                "## Operator Review",
                "",
                f"- Decision: `{operator_review['decision']}`",
                f"- Owner role: `{operator_review['owner_role'] or 'none'}`",
                "",
                "### Must Verify",
            ]
        )
        for item in operator_review["must_verify"]:
            lines.append(f"- {item}")
        if operator_review["approval_blockers"]:
            lines.extend(["", "### Approval Blockers"])
            for blocker in operator_review["approval_blockers"]:
                lines.append(f"- {blocker}")
        lines.extend(
            [
                "",
                "## Evidence",
                "",
                f"- Status: `{evidence['status']}`",
                f"- Certificate: `{evidence['certificate_status']}`",
                "",
                "## Recovery",
                "",
                f"- Strategy: `{recovery['strategy']}`",
                f"- Note: {recovery['note']}",
            ]
        )

        if repair and repair["status"] != "not_required":
            lines.extend(
                [
                    "",
                    "## Repair Prompt",
                    "",
                    repair["prompt"],
                    "",
                    "### Constraints",
                ]
            )
            for constraint in repair["constraints"]:
                lines.append(f"- {constraint}")
            lines.extend(["", "### Safer Alternatives"])
            for alternative in repair["safer_alternatives"]:
                lines.append(f"- {alternative}")
            if repair["evidence_required"]:
                lines.extend(["", "### Evidence Required"])
                for item in repair["evidence_required"]:
                    lines.append(f"- {item}")

        return "\n".join(lines)


def verify_ticket_hash(ticket: dict[str, Any]) -> bool:
    expected = ticket.get("ticket_hash")
    if not isinstance(expected, str) or not expected.startswith("sha256:"):
        return False
    return _ticket_hash(ticket) == expected


def build_change_ticket(
    report: RiskReport,
    *,
    ticket_id: str = "chg_preview_001",
    tenant_id: str = "ten_platform_demo",
    agent_id: str = "coding-agent",
    action_name: str = "database.migration.apply",
    environment: str = "production",
    generated_at: str | None = None,
    approval_role: str = "platform-lead",
) -> ChangeTicket:
    """Build a preview Change Ticket from a blast-radius RiskReport."""

    generated_at = generated_at or datetime.now(timezone.utc).isoformat()
    verdict = report.verdict
    requires_approval = verdict == Verdict.REQUIRES_APPROVAL
    blocked = verdict == Verdict.BLOCK

    ticket = {
        "ticket_version": TICKET_VERSION,
        "ticket_id": ticket_id,
        "generated_at": generated_at,
        "tenant_id": tenant_id,
        "action": {
            "name": action_name,
            "environment": environment,
            "agent_id": agent_id,
            "status": _action_status(verdict),
            "can_execute": verdict == Verdict.AUTO_ALLOW,
            "requires_approval": requires_approval,
        },
        "impact": {
            "verdict": verdict.value,
            "summary": _plain(report.explanation),
            "total_statements": report.total,
            "auto_allowed_statements": report.total - len(report.flagged),
            "flagged_statements": [_statement_to_dict(s) for s in report.flagged],
        },
        "approval": _approval(verdict, approval_role),
        "operator_review": _operator_review(report, verdict, approval_role),
        "repair": _repair(report, verdict),
        "evidence": {
            "status": "preview_not_recorded",
            "certificate_status": "not_yet_generated",
            "required_before_execution": [
                "governed_action_record",
                "policy_decision",
                "approval_decision_if_required",
                "signed_trace_certificate",
            ],
            "note": "Local preview only; production evidence is created after Control wiring.",
        },
        "recovery": _recovery(verdict, blocked),
    }
    ticket["ticket_hash"] = _ticket_hash(ticket)
    return ChangeTicket(ticket)


def _statement_to_dict(statement: StatementRisk) -> dict[str, Any]:
    return {
        "position": statement.position,
        "sql": statement.sql,
        "kind": statement.kind,
        "object": statement.object,
        "reversible": statement.reversible,
        "blast_radius": statement.blast_radius,
        "impact_unit": statement.impact_unit,
        "decision": statement.verdict.value,
        "rationale": _plain(statement.rationale),
    }


def _impact_text(statement: dict[str, Any]) -> str:
    radius = statement["blast_radius"]
    unit = statement.get("impact_unit") or "rows"
    if radius is None:
        return "unknown impact"
    return f"{radius:,} {unit}"


def _plain(value: str) -> str:
    return (
        value.replace("\u2014", "-")
        .replace("\u2013", "-")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
    )


def _ticket_hash(ticket: dict[str, Any]) -> str:
    payload = {key: value for key, value in ticket.items() if key != "ticket_hash"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _action_status(verdict: Verdict) -> str:
    if verdict == Verdict.BLOCK:
        return "blocked"
    if verdict == Verdict.REQUIRES_APPROVAL:
        return "pending_approval"
    return "auto_allowed"


def _approval(verdict: Verdict, approval_role: str) -> dict[str, Any]:
    if verdict == Verdict.AUTO_ALLOW:
        return {
            "status": "not_required",
            "required_role": None,
            "reason": "No material irreversible impact was detected.",
        }
    if verdict == Verdict.BLOCK:
        return {
            "status": "blocked_by_policy",
            "required_role": None,
            "reason": "The change is catastrophic under current policy and must be revised.",
        }
    return {
        "status": "required",
        "required_role": approval_role,
        "reason": "Material irreversible impact requires human approval.",
    }


def _recovery(verdict: Verdict, blocked: bool) -> dict[str, Any]:
    if verdict == Verdict.AUTO_ALLOW:
        return {
            "strategy": "not_required",
            "note": "No material destructive change detected.",
        }
    if blocked:
        return {
            "strategy": "revise_change",
            "note": "Blocked before execution; no compensation should be needed.",
        }
    return {
        "strategy": "backup_or_compensating_migration",
        "note": "Attach rollback SQL, backup reference, or compensation plan before execution.",
    }


def _repair(report: RiskReport, verdict: Verdict) -> dict[str, Any]:
    if verdict == Verdict.AUTO_ALLOW:
        return {
            "status": "not_required",
            "prompt": "No repair required. The proposed change is auto-allowed.",
            "constraints": [],
            "safer_alternatives": [],
            "evidence_required": [],
            "blocked_statements": [],
        }

    blocked = [statement for statement in report.flagged if statement.verdict == Verdict.BLOCK]
    review = [
        statement for statement in report.flagged if statement.verdict == Verdict.REQUIRES_APPROVAL
    ]
    status = "revise_required" if blocked else "approval_or_revise"
    prompt = (
        "Revise this change before resubmitting. Keep the auto-allowed items, "
        "remove or replace blocked statements, and add evidence for any statement that "
        "still requires approval."
        if blocked
        else "This change can proceed only with approval or a safer revision. Keep the "
        "auto-allowed items and attach evidence for the gated statements."
    )
    return {
        "status": status,
        "prompt": prompt,
        "constraints": [_constraint(statement) for statement in report.flagged],
        "safer_alternatives": _safer_alternatives(report.flagged),
        "evidence_required": _evidence_required(review),
        "blocked_statements": [statement.position for statement in blocked],
    }


def _operator_review(report: RiskReport, verdict: Verdict, approval_role: str) -> dict[str, Any]:
    if verdict == Verdict.AUTO_ALLOW:
        return {
            "decision": "no_review_required",
            "owner_role": None,
            "must_verify": [
                "ticket_hash matches the attached Change Ticket payload",
                "action envelope still matches the reviewed change",
            ],
            "approval_blockers": [],
        }

    blocked = [statement for statement in report.flagged if statement.verdict == Verdict.BLOCK]
    review = [
        statement for statement in report.flagged if statement.verdict == Verdict.REQUIRES_APPROVAL
    ]

    if blocked:
        return {
            "decision": "revise_required",
            "owner_role": None,
            "must_verify": [
                "blocked statements are removed or replaced before execution",
                "a new Change Ticket is generated after revision",
                "the replacement ticket_hash matches the attached payload",
            ],
            "approval_blockers": [_constraint(statement) for statement in blocked],
        }

    return {
        "decision": "approve_or_revise",
        "owner_role": approval_role,
        "must_verify": [
            "ticket_hash matches the attached Change Ticket payload",
            "approval reason cites the concrete blast radius",
            *_evidence_required(review),
        ],
        "approval_blockers": [],
    }


def _constraint(statement: StatementRisk) -> str:
    target = statement.object or "unknown target"
    if statement.verdict == Verdict.BLOCK:
        if statement.impact_unit != "rows":
            return (
                f"statement {statement.position} is blocked: {statement.kind} {target} "
                f"affects {statement.blast_radius:,} {statement.impact_unit}"
            )
        return (
            f"statement {statement.position} is blocked: {statement.kind} {target} "
            f"would affect {statement.blast_radius:,} rows, at or above the block threshold"
        )
    if statement.blast_radius is None:
        return (
            f"statement {statement.position} requires review: {statement.kind} {target} "
            "has unknown impact because live facts were unavailable"
        )
    if statement.impact_unit != "rows":
        return (
            f"statement {statement.position} requires approval: {statement.kind} {target} "
            f"affects {statement.blast_radius:,} {statement.impact_unit}"
        )
    return (
        f"statement {statement.position} requires approval: {statement.kind} {target} "
        f"would affect {statement.blast_radius:,} rows"
    )


def _safer_alternatives(flagged: list[StatementRisk]) -> list[str]:
    alternatives: list[str] = []
    for statement in flagged:
        target = statement.object or "the target"
        if statement.kind == "drop_table":
            alternatives.append(
                f"replace statement {statement.position} with a staged archive/rename for {target}, "
                "then delete only after retention approval"
            )
        elif statement.kind == "drop_column":
            alternatives.append(
                f"replace statement {statement.position} with a nullable deprecation marker or staged "
                f"backfill plan before dropping {target}"
            )
        elif statement.kind == "truncate":
            alternatives.append(
                f"replace statement {statement.position} with a filtered delete, archive, or partition detach "
                f"for {target}"
            )
        elif statement.kind == "workflow_permission_escalation":
            alternatives.append(
                f"reduce statement {statement.position} to the minimum read-only permissions, then grant "
                "write scopes only in a trusted deploy workflow"
            )
        elif statement.kind == "workflow_secret_exposure":
            alternatives.append(
                f"move statement {statement.position} behind a trusted branch trigger or environment approval, "
                "and remove direct secret access from pull-request reachable steps"
            )
        elif statement.kind == "workflow_unpinned_action":
            alternatives.append(
                f"pin statement {statement.position} to a reviewed full commit SHA or replace it with a "
                "first-party action"
            )
        elif statement.kind == "workflow_pr_deploy":
            alternatives.append(
                f"replace statement {statement.position} with a build/test-only PR workflow and move deploy "
                "to a protected branch or manual environment gate"
            )
        elif statement.kind == "terraform_sensitive_destroy":
            alternatives.append(
                f"replace statement {statement.position} with a retention-safe migration, snapshot-backed "
                "replacement, or explicit break-glass approval"
            )
        elif statement.kind in {"terraform_iam_admin_policy", "terraform_iam_admin_attachment"}:
            alternatives.append(
                f"replace statement {statement.position} with least-privilege IAM actions and scoped resources; "
                "do not grant wildcard administrator access"
            )
        elif statement.kind == "terraform_public_ingress":
            alternatives.append(
                f"restrict statement {statement.position} to approved CIDR ranges or route access through VPN, "
                "bastion, or private networking"
            )
        elif statement.kind == "terraform_public_bucket_access":
            alternatives.append(
                f"keep statement {statement.position} private by preserving S3 public access blocks and using "
                "explicit signed access paths if public distribution is required"
            )
        else:
            alternatives.append(
                f"rewrite statement {statement.position} into a known safe change, or attach a dry-run "
                "impact report for review"
            )
    return alternatives


def _evidence_required(review: list[StatementRisk]) -> list[str]:
    if not review:
        return []
    if any(statement.impact_unit != "rows" for statement in review):
        return [
            "human approval reason",
            "diff or plan output showing the exact permission and exposure scope",
            "risk justification for each remaining gated production-capable change",
            "owner sign-off for each remaining production-capable change",
        ]
    return [
        "human approval reason",
        "backup or rollback reference",
        "dry-run output or live row-count evidence",
        "owner sign-off for each remaining destructive statement",
    ]
