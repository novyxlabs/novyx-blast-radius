"""BlastRadiusAnalyzer — joins statement structure with live data impact to grade
an agent-proposed migration. See docs/blast-radius-gate-mvp.md."""

from __future__ import annotations

from .classify import ADDITIVE, IRREVERSIBLE, classify_statement, split_statements
from .types import SEVERITY, RiskReport, StatementRisk, Verdict


class BlastRadiusAnalyzer:
    def __init__(
        self, probe, approval_threshold: int = 1, block_threshold: int = 10_000_000
    ) -> None:
        self._probe = probe
        # Thresholds are tenant policy, not law. approval at >0 rows lost; block
        # when a single statement would destroy block_threshold+ rows.
        self._approval_threshold = approval_threshold
        self._block_threshold = block_threshold

    def analyze(self, migration_sql: str) -> RiskReport:
        statements = split_statements(migration_sql)
        risks = [self._assess(sql, i) for i, sql in enumerate(statements, start=1)]
        flagged = [r for r in risks if r.verdict != Verdict.AUTO_ALLOW]
        verdict = self._aggregate(risks)
        explanation = self._explain(risks, flagged)
        return RiskReport(
            statements=risks,
            flagged=flagged,
            verdict=verdict,
            explanation=explanation,
            total=len(risks),
        )

    def _assess(self, sql: str, position: int) -> StatementRisk:
        intent = classify_statement(sql)

        if intent.bucket == ADDITIVE:
            return StatementRisk(
                sql=sql,
                position=position,
                kind=intent.kind,
                reversible=True,
                object=None,
                blast_radius=None,
                verdict=Verdict.AUTO_ALLOW,
                rationale="additive / reversible",
            )

        if intent.bucket != IRREVERSIBLE or intent.table is None:
            # UNKNOWN, or irreversible we can't resolve a target for -> fail closed.
            return StatementRisk(
                sql=sql,
                position=position,
                kind=intent.kind,
                reversible=False,
                object=self._object(intent),
                blast_radius=None,
                verdict=Verdict.REQUIRES_APPROVAL,
                rationale="unrecognized statement — fail-closed to human review",
            )

        obj, blast_radius = self._blast_radius(intent)
        if blast_radius is None:
            return StatementRisk(
                sql=sql,
                position=position,
                kind=intent.kind,
                reversible=False,
                object=obj,
                blast_radius=None,
                verdict=Verdict.REQUIRES_APPROVAL,
                rationale="irreversible; blast radius unknown because live facts were unavailable",
            )
        verdict, rationale = self._grade(blast_radius)
        return StatementRisk(
            sql=sql,
            position=position,
            kind=intent.kind,
            reversible=False,
            object=obj,
            blast_radius=blast_radius,
            verdict=verdict,
            rationale=rationale,
        )

    def _object(self, intent) -> str | None:
        if intent.table and intent.column:
            return f"{intent.table}.{intent.column}"
        return intent.table

    def _blast_radius(self, intent):
        if intent.kind == "drop_column":
            stats = self._probe.column_stats(intent.table, intent.column)
            if not stats.exists:
                return f"{intent.table}.{intent.column}", None
            return f"{intent.table}.{intent.column}", stats.non_null_count
        stats = self._probe.table_stats(intent.table)  # drop_table / truncate
        if not stats.exists:
            return intent.table, None
        return intent.table, stats.row_count

    def _grade(self, blast_radius: int):
        if blast_radius >= self._block_threshold:
            return Verdict.BLOCK, f"irreversible; {blast_radius:,} rows destroyed — catastrophic"
        if blast_radius >= self._approval_threshold:
            return Verdict.REQUIRES_APPROVAL, f"irreversible; {blast_radius:,} rows destroyed"
        return Verdict.AUTO_ALLOW, "irreversible but zero data impact"

    def _aggregate(self, risks) -> Verdict:
        if not risks:
            return Verdict.AUTO_ALLOW
        return max((r.verdict for r in risks), key=lambda v: SEVERITY[v])

    def _explain(self, risks, flagged) -> str:
        total = len(risks)
        if not flagged:
            return (
                f"All {total} statement(s) additive/reversible with no data impact. Auto-allowed."
            )
        lines = []
        for r in flagged:
            if r.blast_radius is None:
                target = f" {r.object}" if r.object else ""
                lines.append(f"statement {r.position} of {total} {r.kind}{target}: {r.rationale}")
            else:
                lines.append(
                    f"statement {r.position} of {total} {r.kind.replace('_', ' ')} {r.object}, "
                    f"which holds {r.blast_radius:,} rows — {r.rationale}"
                )
        additive = total - len(flagged)
        suffix = f" The other {additive} are additive." if additive > 0 else ""
        return "; ".join(lines) + "." + suffix
