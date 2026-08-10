"""Tests for explainable 0–100 investigation risk scoring."""

from datetime import datetime, timedelta

from soc_triage.config import TriageConfig
from soc_triage.models import EventType, Finding, LogEvent, Severity
from soc_triage.scoring.risk import label_for_score, score_suspicious_entities


def _finding(
    severity: Severity,
    ip: str = "192.0.2.10",
    detector: str = "BruteForceDetector",
) -> Finding:
    return Finding(
        severity=severity,
        detector_name=detector,
        source_ip=ip,
        description="test",
        evidence=[],
        recommendation="review",
    )


def _events(ip: str, count: int, users: list[str] | None = None) -> list[LogEvent]:
    users = users or ["root"]
    base = datetime(2024, 1, 15, 4, 15, 0)
    out = []
    for i in range(count):
        out.append(
            LogEvent(
                timestamp=base + timedelta(seconds=i),
                source_ip=ip,
                username=users[i % len(users)],
                event_type=EventType.FAILED_PASSWORD,
                raw_line="x",
            )
        )
    return out


def test_risk_score_never_exceeds_100():
    findings = [
        _finding(Severity.CRITICAL),
        _finding(Severity.CRITICAL, detector="RepeatedAuthDetector"),
        _finding(Severity.HIGH, detector="InvalidUserDetector"),
    ]
    events = _events("192.0.2.10", 200, users=[f"u{i}" for i in range(20)])
    scores = score_suspicious_entities(findings, events, TriageConfig())
    assert scores[0].risk_score <= 100
    assert scores[0].risk_score >= 0


def test_risk_score_is_deterministic():
    findings = [_finding(Severity.HIGH), _finding(Severity.MEDIUM, detector="RepeatedAuthDetector")]
    events = _events("192.0.2.10", 12, users=["root", "admin", "ubuntu"])
    cfg = TriageConfig()
    a = score_suspicious_entities(findings, events, cfg)
    b = score_suspicious_entities(findings, events, cfg)
    assert a[0].risk_score == b[0].risk_score
    assert a[0].score_breakdown == b[0].score_breakdown


def test_score_breakdown_matches_total():
    findings = [_finding(Severity.HIGH)]
    events = _events("192.0.2.10", 8, users=["root", "admin"])
    entity = score_suspicious_entities(findings, events, TriageConfig())[0]
    assert entity.score_breakdown.total() == entity.risk_score


def test_label_boundaries():
    cfg = TriageConfig()
    assert label_for_score(0, cfg) == "low"
    assert label_for_score(24, cfg) == "low"
    assert label_for_score(25, cfg) == "medium"
    assert label_for_score(49, cfg) == "medium"
    assert label_for_score(50, cfg) == "high"
    assert label_for_score(74, cfg) == "high"
    assert label_for_score(75, cfg) == "critical"
    assert label_for_score(100, cfg) == "critical"


def test_empty_findings_yields_no_entities():
    assert score_suspicious_entities([], [], TriageConfig()) == []


def test_analyst_note_not_probability():
    findings = [_finding(Severity.LOW)]
    events = _events("192.0.2.10", 1)
    entity = score_suspicious_entities(findings, events, TriageConfig())[0]
    assert (
        "probability" not in entity.analyst_note.lower()
        or "not a probability" in entity.analyst_note.lower()
    )
    assert "validation" in entity.analyst_note.lower()


def test_low_data_confidence_flag():
    findings = [_finding(Severity.LOW)]
    events = _events("192.0.2.10", 2)
    entity = score_suspicious_entities(findings, events, TriageConfig())[0]
    assert entity.low_data_confidence is True
