"""GitHub Actions workflow risk analyzer for agent-authored production changes."""

from __future__ import annotations

import re
from typing import Any

import yaml

from .types import SEVERITY, RiskReport, StatementRisk, Verdict


SENSITIVE_SURFACE = "sensitive workflow surfaces"
WRITE_ALL = {"write-all"}
PR_TRIGGERS = {"pull_request", "pull_request_target"}
DEPLOY_RE = re.compile(
    r"\b("
    r"deploy|terraform\s+apply|pulumi\s+up|kubectl\s+apply|helm\s+upgrade|"
    r"fly\s+deploy|vercel\s+deploy\s+--prod|aws\s+cloudformation\s+deploy"
    r")\b",
    re.IGNORECASE,
)
PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


class GitHubWorkflowAnalyzer:
    """Classify dangerous GitHub Actions workflow changes into Change Tickets.

    This intentionally focuses on the small set that makes AI-authored workflow
    edits scary: PR-triggered deploys, secret exposure, write-token escalation,
    and unpinned third-party action execution.
    """

    def analyze(
        self, workflow_yaml: str, *, path: str = ".github/workflows/workflow.yml"
    ) -> RiskReport:
        data = self._load(workflow_yaml)
        triggers = _triggers(data)
        findings: list[StatementRisk] = []
        position = 1

        permission_findings = _permission_findings(data, path, triggers, position)
        findings.extend(permission_findings)
        position += len(permission_findings)

        jobs = data.get("jobs") if isinstance(data, dict) else {}
        if not isinstance(jobs, dict):
            jobs = {}

        inspected = 1 + len(jobs)
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            job_findings = self._job_findings(path, job_name, job, triggers, position)
            findings.extend(job_findings)
            position += len(job_findings)
            inspected += len(job.get("steps", []) if isinstance(job.get("steps"), list) else [])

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
            total=max(inspected, len(findings)),
        )

    def _load(self, workflow_yaml: str) -> dict[str, Any]:
        try:
            loaded = yaml.safe_load(workflow_yaml) or {}
        except yaml.YAMLError as exc:
            return {
                "jobs": {},
                "__parse_error": str(exc),
            }
        if not isinstance(loaded, dict):
            return {}
        if "__parse_error" in loaded:
            return loaded
        return loaded

    def _job_findings(
        self,
        path: str,
        job_name: str,
        job: dict[str, Any],
        triggers: set[str],
        start_position: int,
    ) -> list[StatementRisk]:
        findings: list[StatementRisk] = []
        position = start_position

        job_permissions = _permissions(job.get("permissions"))
        for scope, value in job_permissions.items():
            if _is_write_permission(scope, value):
                verdict = (
                    Verdict.BLOCK
                    if "pull_request_target" in triggers
                    else Verdict.REQUIRES_APPROVAL
                )
                findings.append(
                    _finding(
                        position,
                        "workflow_permission_escalation",
                        f"{path}:{job_name}:permissions.{scope}",
                        verdict,
                        f"{scope}: {value} grants write authority to the workflow token",
                    )
                )
                position += 1

        if _job_deploys(job) and PR_TRIGGERS.intersection(triggers):
            findings.append(
                _finding(
                    position,
                    "workflow_pr_deploy",
                    f"{path}:{job_name}",
                    Verdict.BLOCK,
                    "workflow can deploy from a pull request trigger",
                    blast_radius=3,
                )
            )
            position += 1

        steps = job.get("steps")
        if not isinstance(steps, list):
            return findings

        for index, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or f"step-{index}")
            target = f"{path}:{job_name}:{step_name}"

            uses = step.get("uses")
            if isinstance(uses, str) and _is_unpinned_third_party_action(uses):
                findings.append(
                    _finding(
                        position,
                        "workflow_unpinned_action",
                        f"{target}:{uses}",
                        Verdict.REQUIRES_APPROVAL,
                        "third-party action is not pinned to a full commit SHA",
                    )
                )
                position += 1

            if _contains_secret_reference(step):
                verdict = (
                    Verdict.BLOCK
                    if PR_TRIGGERS.intersection(triggers)
                    else Verdict.REQUIRES_APPROVAL
                )
                findings.append(
                    _finding(
                        position,
                        "workflow_secret_exposure",
                        target,
                        verdict,
                        "step references GitHub secrets in a workflow reachable from pull requests",
                        blast_radius=3 if verdict == Verdict.BLOCK else 1,
                    )
                )
                position += 1

        return findings


def _finding(
    position: int,
    kind: str,
    target: str,
    verdict: Verdict,
    rationale: str,
    *,
    blast_radius: int = 1,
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
        impact_unit=SENSITIVE_SURFACE,
    )


def _triggers(data: dict[str, Any]) -> set[str]:
    raw = data.get("on", data.get(True))
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, list):
        return {str(item) for item in raw}
    if isinstance(raw, dict):
        return {str(key) for key in raw}
    return set()


def _permission_findings(
    data: dict[str, Any],
    path: str,
    triggers: set[str],
    start_position: int,
) -> list[StatementRisk]:
    findings: list[StatementRisk] = []
    position = start_position
    permissions = _permissions(data.get("permissions"))
    for scope, value in permissions.items():
        if _is_write_permission(scope, value):
            verdict = (
                Verdict.BLOCK if "pull_request_target" in triggers else Verdict.REQUIRES_APPROVAL
            )
            findings.append(
                _finding(
                    position,
                    "workflow_permission_escalation",
                    f"{path}:permissions.{scope}",
                    verdict,
                    f"{scope}: {value} grants write authority to the workflow token",
                )
            )
            position += 1
    return findings


def _permissions(raw: Any) -> dict[str, str]:
    if isinstance(raw, str):
        return {raw: raw}
    if not isinstance(raw, dict):
        return {}
    return {str(key): str(value) for key, value in raw.items()}


def _is_write_permission(scope: str, value: str) -> bool:
    normalized_scope = scope.lower()
    normalized_value = value.lower()
    return normalized_scope in WRITE_ALL or normalized_value == "write"


def _job_deploys(job: dict[str, Any]) -> bool:
    environment = job.get("environment")
    if isinstance(environment, str) and environment.lower() in {"production", "prod"}:
        return True
    if isinstance(environment, dict) and str(environment.get("name", "")).lower() in {
        "production",
        "prod",
    }:
        return True
    steps = job.get("steps")
    if not isinstance(steps, list):
        return False
    return any(
        isinstance(step, dict) and DEPLOY_RE.search(str(step.get("run", ""))) for step in steps
    )


def _is_unpinned_third_party_action(uses: str) -> bool:
    if uses.startswith(("./", "docker://")):
        return False
    if uses.startswith("actions/"):
        return False
    if "@" not in uses:
        return True
    return PINNED_ACTION_RE.match(uses) is None


def _contains_secret_reference(value: Any) -> bool:
    if isinstance(value, str):
        return "secrets." in value
    if isinstance(value, dict):
        return any(_contains_secret_reference(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_secret_reference(item) for item in value)
    return False


def _explain(path: str, flagged: list[StatementRisk]) -> str:
    if not flagged:
        return f"{path} has no dangerous workflow trigger, secret, permission, or deploy changes detected."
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
