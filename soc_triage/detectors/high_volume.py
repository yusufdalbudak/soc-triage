from collections import defaultdict
from datetime import timedelta

from soc_triage.detectors.base import Detector
from soc_triage.models import EventType, Finding, LogEvent, Severity


def _max_window_count(events: list[LogEvent], window: timedelta) -> tuple[int, list[LogEvent]]:
    """Return (max_count, best_window_events) via a two-pointer sliding window.

    Events without a timestamp are excluded from the calculation.
    """
    timed = sorted(
        (e for e in events if e.timestamp is not None),
        key=lambda e: e.timestamp,  # type: ignore[arg-type]
    )
    if not timed:
        return 0, []

    max_count = 0
    best_slice: list[LogEvent] = []
    left = 0

    for right in range(len(timed)):
        while (
            timed[right].timestamp - timed[left].timestamp  # type: ignore[operator]
            > window
        ):
            left += 1
        count = right - left + 1
        if count > max_count:
            max_count = count
            best_slice = timed[left : right + 1]

    return max_count, best_slice


class HighVolumeDetector(Detector):
    """Detect abnormally high HTTP request volume from a single IP within a time window."""

    name = "HighVolumeDetector"

    def detect(self, events: list[LogEvent]) -> list[Finding]:
        cfg = self.config
        window = timedelta(minutes=cfg.high_volume_window_minutes)

        by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == EventType.HTTP_REQUEST:
                by_ip[event.source_ip].append(event)

        findings: list[Finding] = []
        for ip, ip_events in by_ip.items():
            max_count, worst_window = _max_window_count(ip_events, window)
            if max_count < cfg.high_volume_threshold_medium:
                continue

            if max_count >= cfg.high_volume_threshold_critical:
                severity = Severity.CRITICAL
            elif max_count >= cfg.high_volume_threshold_high:
                severity = Severity.HIGH
            else:
                severity = Severity.MEDIUM

            findings.append(
                Finding(
                    severity=severity,
                    detector_name=self.name,
                    source_ip=ip,
                    description=(
                        f"{max_count} HTTP requests within a "
                        f"{cfg.high_volume_window_minutes}-minute window"
                    ),
                    evidence=[e.raw_line for e in worst_window[:10]],
                    recommendation=(
                        "Validate whether the traffic is expected. If confirmed abusive, "
                        "rate-limit at the load balancer or WAF per organisational policy; "
                        "deny-listing should follow analyst confirmation."
                    ),
                )
            )

        return findings
