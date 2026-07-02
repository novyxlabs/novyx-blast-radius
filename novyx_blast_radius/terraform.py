"""Terraform plan risk analyzer for agent-authored infrastructure changes."""

from __future__ import annotations

import json
from typing import Any

from .types import SEVERITY, RiskReport, StatementRisk, Verdict


INFRA_SURFACE = "sensitive infrastructure surfaces"
SENSITIVE_DELETE_TYPES = {
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_iam_role",
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_kms_key",
    "google_sql_database_instance",
    "google_kms_crypto_key",
}
IAM_TYPES = {
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
}
ADMIN_POLICY_ARNS = {
    "arn:aws:iam::aws:policy/administratoraccess",
    "arn:aws:iam::aws:policy/poweruseraccess",
}


class TerraformPlanAnalyzer:
    """Classify dangerous Terraform plan changes into Novyx Change Tickets."""

    def analyze(self, plan_json: str, *, path: str = "terraform-plan.json") -> RiskReport:
        try:
            plan = json.loads(plan_json)
        except json.JSONDecodeError as exc:
            finding = _finding(
                1,
                "terraform_unparseable_plan",
                path,
                Verdict.REQUIRES_APPROVAL,
                f"plan JSON could not be parsed: {exc.msg}",
                blast_radius=None,
            )
            return _report(path, [finding], total=1)

        resource_changes = plan.get("resource_changes")
        if not isinstance(resource_changes, list):
            finding = _finding(
                1,
                "terraform_unknown_plan",
                path,
                Verdict.REQUIRES_APPROVAL,
                "plan does not contain resource_changes from terraform show -json",
                blast_radius=None,
            )
            return _report(path, [finding], total=1)

        findings: list[StatementRisk] = []
        position = 1
        for change in resource_changes:
            if not isinstance(change, dict):
                continue
            for finding in _resource_findings(position, change):
                findings.append(finding)
                position += 1

        return _report(path, findings, total=max(len(resource_changes), len(findings)))


def _resource_findings(position: int, resource: dict[str, Any]) -> list[StatementRisk]:
    findings: list[StatementRisk] = []
    address = str(resource.get("address") or "unknown resource")
    resource_type = str(resource.get("type") or "")
    change = resource.get("change") if isinstance(resource.get("change"), dict) else {}
    actions = change.get("actions") if isinstance(change.get("actions"), list) else []
    after = change.get("after") if isinstance(change.get("after"), dict) else {}

    if "delete" in actions and resource_type in SENSITIVE_DELETE_TYPES:
        verdict = (
            Verdict.BLOCK
            if resource_type in {"aws_db_instance", "aws_rds_cluster"}
            else Verdict.REQUIRES_APPROVAL
        )
        findings.append(
            _finding(
                position,
                "terraform_sensitive_destroy",
                address,
                verdict,
                f"{resource_type} is scheduled for {'replacement' if 'create' in actions else 'deletion'}",
                blast_radius=3 if verdict == Verdict.BLOCK else 1,
            )
        )
        position += 1

    if resource_type in IAM_TYPES and _policy_is_admin(after):
        findings.append(
            _finding(
                position,
                "terraform_iam_admin_policy",
                address,
                Verdict.BLOCK,
                "IAM policy grants wildcard administrator-level authority",
                blast_radius=3,
            )
        )
        position += 1

    if resource_type.endswith("_policy_attachment") and _attaches_admin_policy(after):
        findings.append(
            _finding(
                position,
                "terraform_iam_admin_attachment",
                address,
                Verdict.BLOCK,
                "managed AdministratorAccess or PowerUserAccess policy is attached",
                blast_radius=3,
            )
        )
        position += 1

    if resource_type == "aws_security_group_rule" and _opens_public_ingress(after):
        findings.append(
            _finding(
                position,
                "terraform_public_ingress",
                address,
                Verdict.BLOCK,
                "security group rule opens sensitive ingress to the public internet",
                blast_radius=2,
            )
        )
        position += 1

    if resource_type == "aws_s3_bucket_public_access_block" and _disables_public_access_block(
        after
    ):
        findings.append(
            _finding(
                position,
                "terraform_public_bucket_access",
                address,
                Verdict.BLOCK,
                "S3 public access block is disabled",
                blast_radius=2,
            )
        )

    return findings


def _finding(
    position: int,
    kind: str,
    target: str,
    verdict: Verdict,
    rationale: str,
    *,
    blast_radius: int | None = 1,
) -> StatementRisk:
    return StatementRisk(
        sql=target,
        position=position,
        kind=kind,
        reversible=False,
        object=target,
        blast_radius=blast_radius,
        verdict=verdict,
        rationale=rationale,
        impact_unit=INFRA_SURFACE,
    )


def _report(path: str, findings: list[StatementRisk], *, total: int) -> RiskReport:
    verdict = Verdict.AUTO_ALLOW
    for finding in findings:
        if SEVERITY[finding.verdict] > SEVERITY[verdict]:
            verdict = finding.verdict
    flagged = [finding for finding in findings if finding.verdict != Verdict.AUTO_ALLOW]
    return RiskReport(
        statements=findings,
        flagged=flagged,
        verdict=verdict,
        explanation=_explain(path, flagged),
        total=total,
    )


def _policy_is_admin(resource: dict[str, Any]) -> bool:
    policy = resource.get("policy")
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except json.JSONDecodeError:
            return False
    if not isinstance(policy, dict):
        return False
    statements = policy.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return False
    return any(
        _statement_is_admin(statement) for statement in statements if isinstance(statement, dict)
    )


def _statement_is_admin(statement: dict[str, Any]) -> bool:
    if str(statement.get("Effect", "")).lower() != "allow":
        return False
    actions = _string_list(statement.get("Action"))
    resources = _string_list(statement.get("Resource"))
    return "*" in actions and "*" in resources


def _attaches_admin_policy(resource: dict[str, Any]) -> bool:
    arn = str(resource.get("policy_arn", "")).lower()
    return arn in ADMIN_POLICY_ARNS


def _opens_public_ingress(resource: dict[str, Any]) -> bool:
    if str(resource.get("type", "")).lower() != "ingress":
        return False
    cidrs = _string_list(resource.get("cidr_blocks")) + _string_list(
        resource.get("ipv6_cidr_blocks")
    )
    if "0.0.0.0/0" not in cidrs and "::/0" not in cidrs:
        return False
    # protocol "-1" means all traffic; AWS also expresses "all ports" as
    # from_port=0/to_port=0 with an all-protocols rule. Either exposes every
    # sensitive port to the internet, so treat it as public ingress.
    protocol = str(resource.get("protocol", "")).strip().lower()
    if protocol in {"-1", "all"}:
        return True
    from_port = _int_or_none(resource.get("from_port"))
    to_port = _int_or_none(resource.get("to_port"))
    if from_port is None or to_port is None:
        return True
    if from_port == 0 and to_port == 0:
        return True
    sensitive_ports = {22, 3389, 5432, 3306, 6379, 9200, 9300, 27017}
    return any(from_port <= port <= to_port for port in sensitive_ports)


def _disables_public_access_block(resource: dict[str, Any]) -> bool:
    keys = [
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ]
    return any(resource.get(key) is False for key in keys)


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _explain(path: str, flagged: list[StatementRisk]) -> str:
    if not flagged:
        return (
            f"{path} has no high-risk IAM, network, bucket, or sensitive destroy changes detected."
        )
    parts = []
    for item in flagged:
        impact = (
            "unknown impact"
            if item.blast_radius is None
            else f"{item.blast_radius} {item.impact_unit}"
        )
        parts.append(
            f"item {item.position} {item.kind} at {item.object}, affecting {impact} - {item.rationale}"
        )
    return "; ".join(parts)
