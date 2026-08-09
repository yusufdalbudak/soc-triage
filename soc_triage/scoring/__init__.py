"""Scoring package — legacy analyze aggregation and investigation risk model."""

from soc_triage.scoring.aggregate import score_findings
from soc_triage.scoring.risk import (
    RiskScoreBreakdown,
    SuspiciousEntityRisk,
    label_for_score,
    score_suspicious_entities,
)

__all__ = [
    "score_findings",
    "RiskScoreBreakdown",
    "SuspiciousEntityRisk",
    "label_for_score",
    "score_suspicious_entities",
]
