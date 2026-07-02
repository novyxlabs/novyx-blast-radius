"""Result types for the blast-radius gate."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List, Optional


class Verdict(str, Enum):
    AUTO_ALLOW = "auto_allow"
    REQUIRES_APPROVAL = "requires_approval"
    BLOCK = "block"


SEVERITY = {Verdict.AUTO_ALLOW: 0, Verdict.REQUIRES_APPROVAL: 1, Verdict.BLOCK: 2}


@dataclass
class StatementRisk:
    sql: str
    position: int  # 1-based position in the migration
    kind: str  # add_column | drop_column | drop_table | truncate | create_table | unknown | ...
    reversible: bool
    object: Optional[str]  # "users.legacy_token" | "events" | None
    blast_radius: Optional[int]  # rows destroyed now; None when unknown/unparsed
    verdict: Verdict
    rationale: str
    impact_unit: str = "rows"


@dataclass
class RiskReport:
    statements: List[StatementRisk]
    flagged: List[StatementRisk]  # statements that gate (verdict != AUTO_ALLOW)
    verdict: Verdict  # max severity across statements
    explanation: str
    total: int
