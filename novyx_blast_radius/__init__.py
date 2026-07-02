"""Selective, self-explaining blast-radius gate for irreversible agent actions.

See docs/blast-radius-gate-mvp.md.
"""

from .analyzer import BlastRadiusAnalyzer
from .change_ticket import ChangeTicket, build_change_ticket, verify_ticket_hash
from .probe import ColumnStats, SchemaProbe, TableStats
from .pr_check import analyze_pr_changes
from .terraform import TerraformPlanAnalyzer
from .types import RiskReport, StatementRisk, Verdict
from .workflow import GitHubWorkflowAnalyzer

__all__ = [
    "BlastRadiusAnalyzer",
    "GitHubWorkflowAnalyzer",
    "TerraformPlanAnalyzer",
    "analyze_pr_changes",
    "ChangeTicket",
    "build_change_ticket",
    "verify_ticket_hash",
    "RiskReport",
    "StatementRisk",
    "Verdict",
    "SchemaProbe",
    "ColumnStats",
    "TableStats",
]
