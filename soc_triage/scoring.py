from collections import defaultdict

from soc_triage.config import TriageConfig
from soc_triage.models import Finding, IPRiskScore, Severity


def _weight(severity: Severity, config: TriageConfig) -> int:
    return {
        Severity.LOW: config.score_weight_low,
        Severity.MEDIUM: config.score_weight_medium,
        Severity.HIGH: config.score_weight_high,
        Severity.CRITICAL: config.score_weight_critical,
    }[severity]


def _label(score: int, config: TriageConfig) -> Severity:
    if score >= config.risk_label_critical_min:
        return Severity.CRITICAL
    if score >= config.risk_label_high_min:
        return Severity.HIGH
    if score >= config.risk_label_medium_min:
        return Severity.MEDIUM
    return Severity.LOW


def score_findings(findings: list[Finding], config: TriageConfig) -> list[IPRiskScore]:
    """Aggregate findings per IP into risk scores sorted highest-first."""
    by_ip: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_ip[finding.source_ip].append(finding)

    scores = [
        IPRiskScore(
            ip=ip,
            score=sum(_weight(f.severity, config) for f in ip_findings),
            risk_label=_label(sum(_weight(f.severity, config) for f in ip_findings), config),
            contributing_findings=ip_findings,
        )
        for ip, ip_findings in by_ip.items()
    ]
    scores.sort(key=lambda s: s.score, reverse=True)
    return scores
