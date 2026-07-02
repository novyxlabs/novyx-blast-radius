"""Aggregate PR check for Novyx Change Tickets."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Sequence

from .analyzer import BlastRadiusAnalyzer
from .change_ticket import build_change_ticket
from .seeded_probe import SeededProbe
from .terraform import TerraformPlanAnalyzer
from .types import SEVERITY, RiskReport, StatementRisk, Verdict
from .workflow import GitHubWorkflowAnalyzer


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)

    try:
        files = _collect_files(args)
        report = analyze_pr_changes(
            files,
            columns=_parse_columns(args.column),
            tables=_parse_tables(args.table),
            approval_threshold=args.approval_threshold,
            block_threshold=args.block_threshold,
        )
        ticket = build_change_ticket(
            report,
            ticket_id=args.ticket_id,
            tenant_id=args.tenant_id,
            agent_id=args.agent_id,
            action_name=args.action_name,
            environment=args.environment,
            approval_role=args.approval_role,
        )
    except Exception as exc:
        print(f"novyx-pr-check: {exc}", file=sys.stderr)
        return 64

    if args.format == "json":
        output = json.dumps(ticket.to_dict(), indent=2)
    elif args.format == "markdown":
        output = ticket.render_markdown()
    else:
        output = ticket.render_text()

    if args.out:
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    if args.no_fail:
        return 0
    if report.verdict == Verdict.BLOCK:
        return 3
    if report.verdict == Verdict.REQUIRES_APPROVAL:
        return 2
    return 0


def analyze_pr_changes(
    files: Sequence[str],
    *,
    columns: dict[tuple[str, str], int] | None = None,
    tables: dict[str, int] | None = None,
    approval_threshold: int = 1,
    block_threshold: int = 10_000_000,
) -> RiskReport:
    paths = [Path(file) for file in files]
    terraform_plan_present = any(_kind(path) == "terraform-plan" for path in paths)
    probe = SeededProbe(columns or {}, tables or {})
    statements: list[StatementRisk] = []
    explanations: list[str] = []
    total = 0

    for path in paths:
        kind = _kind(path)
        if kind is None:
            continue
        if kind == "terraform-source" and terraform_plan_present:
            continue

        report = _analyze_path(
            path,
            kind=kind,
            probe=probe,
            approval_threshold=approval_threshold,
            block_threshold=block_threshold,
        )
        total += report.total
        explanations.append(f"{path}: {report.explanation}")
        for risk in report.statements:
            statements.append(
                replace(
                    risk,
                    position=len(statements) + 1,
                    object=_scoped_object(path, risk.object),
                    sql=f"{path}: {risk.sql}",
                )
            )

    flagged = [statement for statement in statements if statement.verdict != Verdict.AUTO_ALLOW]
    verdict = Verdict.AUTO_ALLOW
    for statement in flagged:
        if SEVERITY[statement.verdict] > SEVERITY[verdict]:
            verdict = statement.verdict

    if not explanations:
        explanation = "No supported SQL, GitHub workflow, or Terraform plan changes were detected."
    else:
        explanation = " | ".join(explanations)

    return RiskReport(
        statements=statements,
        flagged=flagged,
        verdict=verdict,
        explanation=explanation,
        total=max(total, len(paths)),
    )


def _analyze_path(
    path: Path,
    *,
    kind: str,
    probe: SeededProbe,
    approval_threshold: int,
    block_threshold: int,
) -> RiskReport:
    if kind == "terraform-source":
        finding = StatementRisk(
            sql=str(path),
            position=1,
            kind="terraform_plan_required",
            reversible=False,
            object=str(path),
            blast_radius=None,
            verdict=Verdict.REQUIRES_APPROVAL,
            rationale="Terraform source changed but no terraform show -json plan was provided",
            impact_unit="sensitive infrastructure surfaces",
        )
        return RiskReport(
            statements=[finding],
            flagged=[finding],
            verdict=Verdict.REQUIRES_APPROVAL,
            explanation=(
                f"{path} changes infrastructure code; attach terraform show -json output "
                "so Novyx can classify the live plan"
            ),
            total=1,
        )

    text = path.read_text(encoding="utf-8")
    if kind == "sql":
        return BlastRadiusAnalyzer(
            probe,
            approval_threshold=approval_threshold,
            block_threshold=block_threshold,
        ).analyze(text)
    if kind == "github-workflow":
        return GitHubWorkflowAnalyzer().analyze(text, path=path.as_posix())
    if kind == "terraform-plan":
        return TerraformPlanAnalyzer().analyze(text, path=path.as_posix())
    raise ValueError(f"unsupported file kind: {kind}")


def _kind(path: Path) -> str | None:
    normalized = path.as_posix()
    if normalized.endswith(".sql"):
        return "sql"
    if "/.github/workflows/" in normalized or normalized.startswith(".github/workflows/"):
        return "github-workflow"
    if normalized.endswith((".yml", ".yaml")) and "workflow" in normalized:
        return "github-workflow"
    if normalized.endswith(".tfplan.json") or normalized.endswith("tfplan.json"):
        return "terraform-plan"
    if normalized.endswith(".json") and "terraform" in normalized:
        return "terraform-plan"
    if normalized.endswith(".tf"):
        return "terraform-source"
    return None


def _scoped_object(path: Path, target: str | None) -> str:
    if not target:
        return path.as_posix()
    target_text = str(target)
    if target_text.startswith(path.as_posix()):
        return target_text
    return f"{path}:{target_text}"


def _collect_files(args: argparse.Namespace) -> list[str]:
    files = list(args.files)
    if args.changed_files:
        files.extend(
            line.strip()
            for line in Path(args.changed_files).read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    seen: set[str] = set()
    existing: list[str] = []
    for file in files:
        if file in seen:
            continue
        seen.add(file)
        path = Path(file)
        if path.exists() and path.is_file():
            existing.append(file)
    return existing


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="novyx-pr-check",
        description="Generate one Novyx Change Ticket across changed SQL, workflow, and Terraform files.",
    )
    parser.add_argument("files", nargs="*", help="Changed files to inspect")
    parser.add_argument(
        "--changed-files", help="Newline-delimited file containing changed file paths"
    )
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="markdown")
    parser.add_argument("--out", help="Write output to a file instead of stdout")
    parser.add_argument(
        "--no-fail", action="store_true", help="Always exit 0 after generating output"
    )
    parser.add_argument("--ticket-id", default="chg_pr_preview_001")
    parser.add_argument("--tenant-id", default="ten_platform_demo")
    parser.add_argument("--agent-id", default="coding-agent")
    parser.add_argument("--action-name", default="pull_request.change")
    parser.add_argument("--environment", default="production")
    parser.add_argument("--approval-role", default="platform-lead")
    parser.add_argument("--approval-threshold", type=int, default=1)
    parser.add_argument("--block-threshold", type=int, default=10_000_000)
    parser.add_argument(
        "--column",
        action="append",
        default=[],
        metavar="TABLE.COLUMN=NON_NULL_ROWS",
        help="Seed a SQL column non-null count for no-DB analysis. Repeatable.",
    )
    parser.add_argument(
        "--table",
        action="append",
        default=[],
        metavar="TABLE=ROWS",
        help="Seed a SQL table row count for no-DB analysis. Repeatable.",
    )
    return parser


def _parse_columns(values: list[str]) -> dict[tuple[str, str], int]:
    result: dict[tuple[str, str], int] = {}
    for value in values:
        left, count = _split_assignment(value, "--column")
        if "." not in left:
            raise ValueError("--column must be TABLE.COLUMN=NON_NULL_ROWS")
        table, column = left.split(".", 1)
        result[(table, column)] = _parse_non_negative_int(count, "--column")
    return result


def _parse_tables(values: list[str]) -> dict[str, int]:
    result: dict[str, int] = {}
    for value in values:
        table, count = _split_assignment(value, "--table")
        result[table] = _parse_non_negative_int(count, "--table")
    return result


def _split_assignment(value: str, flag: str) -> tuple[str, str]:
    if "=" not in value:
        raise ValueError(f"{flag} must use NAME=COUNT")
    left, right = value.split("=", 1)
    if not left or not right:
        raise ValueError(f"{flag} must use NAME=COUNT")
    return left, right


def _parse_non_negative_int(value: str, flag: str) -> int:
    try:
        count = int(value)
    except ValueError as exc:
        raise ValueError(f"{flag} count must be an integer") from exc
    if count < 0:
        raise ValueError(f"{flag} count must be non-negative")
    return count


if __name__ == "__main__":
    raise SystemExit(main())
