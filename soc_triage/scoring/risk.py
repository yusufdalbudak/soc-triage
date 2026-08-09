"""Explainable 0–100 investigation risk scoring for suspicious source entities.

This model is intentionally separate from the legacy ``score_findings`` weights
used by the ``analyze`` command. Scores are triage prioritisation aids — not a
probability of maliciousness — and always require analyst validation.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from soc_triage.config import TriageConfig
from soc_triage.models import Finding, LogEvent, Severity


@dataclass(frozen=True)
class RiskScoreBreakdown:
    """Component contributions that sum to the clamped risk score."""

    severity: int
    frequency: int
    account_targeting: int
    detection_diversity: int
    burst_intensity: int

    def total(self) -> int:
        return (
            self.severity
            + self.frequency
            + self.account_targeting
            + self.detection_diversity
            + self.burst_intensity
        )


@dataclass
class SuspiciousEntityRisk:
    source_ip: str
    risk_score: int
    risk_level: str
    score_breakdown: RiskScoreBreakdown
    low_data_confidence: bool
    contributing_findings: list[Finding] = field(default_factory=list)
    analyst_note: str = (
        "Risk score is an explainable triage prioritisation aid, not a "
        "probability of maliciousness. Analyst validation is required."
    )


_SEVERITY_RANK = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def label_for_score(score: int, config: TriageConfig) -> str:
    """Map a 0–100 score to a risk level label using configured boundaries."""
    if score >= config.investigation_critical_min:
        return "critical"
    if score >= config.investigation_high_min:
        return "high"
    if score >= config.investigation_medium_min:
        return "medium"
    return "low"


def _clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, value))


def _max_severity_points(findings: list[Finding], config: TriageConfig) -> int:
    if not findings:
        return 0
    top = max(findings, key=lambda f: _SEVERITY_RANK[f.severity]).severity
    return {
        Severity.CRITICAL: config.investigation_severity_critical,
        Severity.HIGH: config.investigation_severity_high,
        Severity.MEDIUM: config.investigation_severity_medium,
        Severity.LOW: config.investigation_severity_low,
    }[top]


def _frequency_points(event_count: int, config: TriageConfig) -> int:
    if event_count <= 0:
        return 0
    # Linear scale up to configured cap.
    per_event = config.investigation_frequency_per_event
    return _clamp(event_count * per_event, 0, config.investigation_frequency_cap)


def _account_targeting_points(usernames: set[str], config: TriageConfig) -> int:
    # Ignore placeholder nginx username.
    accounts = {u for u in usernames if u and u not in {"-", "unknown"}}
    if not accounts:
        return 0
    return _clamp(
        len(accounts) * config.investigation_account_per_user,
        0,
        config.investigation_account_cap,
    )


def _detection_diversity_points(findings: list[Finding], config: TriageConfig) -> int:
    detectors = {f.detector_name for f in findings}
    if not detectors:
        return 0
    return _clamp(
        len(detectors) * config.investigation_diversity_per_detector,
        0,
        config.investigation_diversity_cap,
    )


def _burst_intensity_points(events: list[LogEvent], config: TriageConfig) -> int:
    """Score short-window burst density using a sliding count."""
    timed = sorted((e for e in events if e.timestamp is not None), key=lambda e: e.timestamp)
    if len(timed) < 2:
        return 0

    window = timedelta(minutes=config.investigation_burst_window_minutes)
    left = 0
    max_count = 0
    for right in range(len(timed)):
        while timed[right].timestamp - timed[left].timestamp > window:  # type: ignore[operator]
            left += 1
        max_count = max(max_count, right - left + 1)

    if max_count < config.investigation_burst_min_events:
        return 0
    excess = max_count - config.investigation_burst_min_events + 1
    return _clamp(
        excess * config.investigation_burst_per_event,
        0,
        config.investigation_burst_cap,
    )


def score_suspicious_entities(
    findings: list[Finding],
    events: list[LogEvent],
    config: TriageConfig,
) -> list[SuspiciousEntityRisk]:
    """Compute deterministic 0–100 risk scores per source IP with findings."""
    by_ip_findings: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_ip_findings[finding.source_ip].append(finding)

    by_ip_events: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        by_ip_events[event.source_ip].append(event)

    results: list[SuspiciousEntityRisk] = []
    for ip in sorted(by_ip_findings):
        ip_findings = by_ip_findings[ip]
        ip_events = by_ip_events.get(ip, [])
        usernames = {e.username for e in ip_events}

        breakdown = RiskScoreBreakdown(
            severity=_max_severity_points(ip_findings, config),
            frequency=_frequency_points(len(ip_events), config),
            account_targeting=_account_targeting_points(usernames, config),
            detection_diversity=_detection_diversity_points(ip_findings, config),
            burst_intensity=_burst_intensity_points(ip_events, config),
        )
        raw_total = breakdown.total()
        score = _clamp(raw_total, 0, 100)
        # If clamping occurred, keep breakdown mathematically consistent by
        # reporting the pre-clamp components but exposing the clamped score.
        # Tests require breakdown sum == score when under 100; when over 100,
        # we scale is not applied — instead severity-first components are
        # already capped so total should normally stay ≤ 100.
        # Enforce consistency: if total > 100, reduce from lowest-priority fields.
        if raw_total > 100:
            breakdown = _trim_breakdown(breakdown, 100)
            score = breakdown.total()

        low_data = len(ip_events) < config.investigation_low_data_event_threshold
        results.append(
            SuspiciousEntityRisk(
                source_ip=ip,
                risk_score=score,
                risk_level=label_for_score(score, config),
                score_breakdown=breakdown,
                low_data_confidence=low_data,
                contributing_findings=ip_findings,
            )
        )

    results.sort(key=lambda r: (-r.risk_score, r.source_ip))
    return results


def _trim_breakdown(breakdown: RiskScoreBreakdown, limit: int) -> RiskScoreBreakdown:
    """Reduce lower-priority components until total equals *limit*."""
    values = [
        breakdown.severity,
        breakdown.frequency,
        breakdown.account_targeting,
        breakdown.detection_diversity,
        breakdown.burst_intensity,
    ]
    # Trim from the end (burst → diversity → accounts → frequency); keep severity.
    overflow = sum(values) - limit
    for idx in range(len(values) - 1, 0, -1):
        if overflow <= 0:
            break
        reducible = values[idx]
        cut = min(reducible, overflow)
        values[idx] -= cut
        overflow -= cut
    if overflow > 0:
        values[0] = max(0, values[0] - overflow)
    return RiskScoreBreakdown(*values)
