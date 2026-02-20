from soc_triage.config import TriageConfig
from soc_triage.models import Finding, Severity
from soc_triage.scoring import score_findings


def _f(severity: Severity, ip: str = "1.2.3.4") -> Finding:
    return Finding(
        severity=severity,
        detector_name="test",
        source_ip=ip,
        description="test finding",
        evidence=[],
        recommendation="test recommendation",
    )


# ---------------------------------------------------------------------------
# Weight correctness
# ---------------------------------------------------------------------------


def test_weight_low():
    assert score_findings([_f(Severity.LOW)], TriageConfig())[0].score == 1


def test_weight_medium():
    assert score_findings([_f(Severity.MEDIUM)], TriageConfig())[0].score == 3


def test_weight_high():
    assert score_findings([_f(Severity.HIGH)], TriageConfig())[0].score == 7


def test_weight_critical():
    assert score_findings([_f(Severity.CRITICAL)], TriageConfig())[0].score == 15


def test_weights_additive():
    findings = [_f(Severity.LOW), _f(Severity.MEDIUM), _f(Severity.HIGH), _f(Severity.CRITICAL)]
    assert score_findings(findings, TriageConfig())[0].score == 26  # 1+3+7+15


# ---------------------------------------------------------------------------
# Risk label boundaries
# ---------------------------------------------------------------------------


def test_label_low_score_below_5():
    # score = 1 → LOW
    scores = score_findings([_f(Severity.LOW)], TriageConfig())
    assert scores[0].risk_label == Severity.LOW


def test_label_medium_score_at_5():
    # 3+3 = 6 → MEDIUM (≥5)
    scores = score_findings([_f(Severity.MEDIUM), _f(Severity.MEDIUM)], TriageConfig())
    assert scores[0].risk_label == Severity.MEDIUM


def test_label_high_score_at_15():
    # 15 → HIGH (≥15, <30)
    scores = score_findings([_f(Severity.CRITICAL)], TriageConfig())
    assert scores[0].risk_label == Severity.HIGH


def test_label_critical_score_at_30():
    # 15+15 = 30 → CRITICAL (≥30)
    scores = score_findings([_f(Severity.CRITICAL), _f(Severity.CRITICAL)], TriageConfig())
    assert scores[0].risk_label == Severity.CRITICAL


# ---------------------------------------------------------------------------
# Multi-IP aggregation and ordering
# ---------------------------------------------------------------------------


def test_multiple_ips_sorted_descending():
    findings = [
        _f(Severity.CRITICAL, "1.1.1.1"),  # 15
        _f(Severity.LOW, "2.2.2.2"),  # 1
        _f(Severity.HIGH, "3.3.3.3"),  # 7
    ]
    scores = score_findings(findings, TriageConfig())
    assert [s.ip for s in scores] == ["1.1.1.1", "3.3.3.3", "2.2.2.2"]


def test_same_ip_findings_aggregated():
    # Both findings for same IP → single IPRiskScore, score=10
    findings = [_f(Severity.MEDIUM), _f(Severity.HIGH)]
    scores = score_findings(findings, TriageConfig())
    assert len(scores) == 1
    assert scores[0].score == 10  # 3 + 7


def test_contributing_findings_attached():
    findings = [_f(Severity.HIGH), _f(Severity.MEDIUM)]
    scores = score_findings(findings, TriageConfig())
    assert len(scores[0].contributing_findings) == 2


def test_empty_findings_returns_empty_list():
    assert score_findings([], TriageConfig()) == []


def test_custom_weights_applied():
    cfg = TriageConfig(score_weight_low=10)
    scores = score_findings([_f(Severity.LOW)], cfg)
    assert scores[0].score == 10


def test_custom_label_threshold_applied():
    # Lower the MEDIUM threshold to 1 so a LOW finding gets MEDIUM label
    cfg = TriageConfig(risk_label_medium_min=1)
    scores = score_findings([_f(Severity.LOW)], cfg)
    assert scores[0].risk_label == Severity.MEDIUM
