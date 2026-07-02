"""CLI for generating Novyx Change Tickets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .analyzer import BlastRadiusAnalyzer
from .change_ticket import build_change_ticket, verify_ticket_hash
from .seeded_probe import SeededProbe
from .terraform import TerraformPlanAnalyzer
from .types import Verdict
from .workflow import GitHubWorkflowAnalyzer


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)

    if args.verify_ticket:
        return _verify_ticket(args.verify_ticket)

    try:
        if not args.change_file:
            raise ValueError("change_file is required unless --verify-ticket is used")
        change_text = Path(args.change_file).read_text(encoding="utf-8")
        kind = _resolve_kind(args.kind, args.change_file)
        if kind == "github-workflow":
            report = GitHubWorkflowAnalyzer().analyze(change_text, path=args.change_file)
            action_name = (
                "github.workflow.update"
                if args.action_name == "database.migration.apply"
                else args.action_name
            )
        elif kind == "terraform-plan":
            report = TerraformPlanAnalyzer().analyze(change_text, path=args.change_file)
            action_name = (
                "terraform.plan.apply"
                if args.action_name == "database.migration.apply"
                else args.action_name
            )
        else:
            probe = _build_probe(args)
            report = BlastRadiusAnalyzer(
                probe,
                approval_threshold=args.approval_threshold,
                block_threshold=args.block_threshold,
            ).analyze(change_text)
            action_name = args.action_name
        ticket = build_change_ticket(
            report,
            ticket_id=args.ticket_id,
            tenant_id=args.tenant_id,
            agent_id=args.agent_id,
            action_name=action_name,
            environment=args.environment,
            approval_role=args.approval_role,
        )
    except Exception as exc:
        print(f"novyx-change-ticket: {exc}", file=sys.stderr)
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
    verdict = report.verdict
    if verdict == Verdict.BLOCK:
        return 3
    if verdict == Verdict.REQUIRES_APPROVAL:
        return 2
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="novyx-change-ticket",
        description="Generate an impact-bound Novyx Change Ticket for an agent-authored change.",
    )
    parser.add_argument(
        "change_file", nargs="?", help="Path to a SQL migration or GitHub workflow file"
    )
    parser.add_argument(
        "--kind",
        choices=["auto", "sql", "github-workflow", "terraform-plan"],
        default="auto",
        help="Change type to analyze. Defaults to auto-detecting GitHub workflow paths, otherwise SQL.",
    )
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--out", help="Write output to a file instead of stdout")
    parser.add_argument("--verify-ticket", help="Verify a generated Change Ticket JSON file")
    parser.add_argument(
        "--no-fail", action="store_true", help="Always exit 0 after generating output"
    )
    parser.add_argument("--ticket-id", default="chg_preview_001")
    parser.add_argument("--tenant-id", default="ten_platform_demo")
    parser.add_argument("--agent-id", default="coding-agent")
    parser.add_argument("--action-name", default="database.migration.apply")
    parser.add_argument("--environment", default="production")
    parser.add_argument("--approval-role", default="platform-lead")
    parser.add_argument("--approval-threshold", type=int, default=1)
    parser.add_argument("--block-threshold", type=int, default=10_000_000)
    parser.add_argument(
        "--column",
        action="append",
        default=[],
        metavar="TABLE.COLUMN=NON_NULL_ROWS",
        help="Seed a column non-null count for no-DB analysis. Repeatable.",
    )
    parser.add_argument(
        "--table",
        action="append",
        default=[],
        metavar="TABLE=ROWS",
        help="Seed a table row count for no-DB analysis. Repeatable.",
    )
    parser.add_argument(
        "--postgres-dsn",
        help="Use a live Postgres connection for schema facts. Requires the postgres extra.",
    )
    return parser


def _resolve_kind(kind: str, path: str) -> str:
    if kind != "auto":
        return kind
    normalized = Path(path).as_posix()
    if "/.github/workflows/" in normalized or normalized.startswith(".github/workflows/"):
        return "github-workflow"
    if normalized.endswith((".yml", ".yaml")) and "workflow" in normalized:
        return "github-workflow"
    if normalized.endswith(".tfplan.json") or normalized.endswith("tfplan.json"):
        return "terraform-plan"
    if normalized.endswith(".json") and "terraform" in normalized:
        return "terraform-plan"
    return "sql"


def _verify_ticket(path: str) -> int:
    try:
        ticket = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"novyx-change-ticket: cannot read ticket: {exc}", file=sys.stderr)
        return 64
    if verify_ticket_hash(ticket):
        # "hash-consistent", not "valid": this checks the payload wasn't
        # corrupted, not that it is authentic/unforged (the hash is unsigned).
        print(f"hash-consistent {ticket.get('ticket_hash')}")
        return 0
    print("hash-mismatch: ticket_hash does not match payload", file=sys.stderr)
    return 65


def _build_probe(args):
    if args.postgres_dsn:
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError("psycopg is required for --postgres-dsn") from exc
        from .probes.postgres import PostgresSchemaProbe

        return PostgresSchemaProbe(psycopg.connect(args.postgres_dsn))

    return SeededProbe(columns=_parse_columns(args.column), tables=_parse_tables(args.table))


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
