from collections import defaultdict

from soc_triage.detectors.base import Detector
from soc_triage.models import EventType, Finding, LogEvent, Severity

# All event types that represent an authentication failure of some kind.
_AUTH_EVENT_TYPES = {
    EventType.FAILED_PASSWORD,
    EventType.AUTH_FAILURE,
    EventType.INVALID_USER,
}


class RepeatedAuthDetector(Detector):
    """Detect IPs with a high lifetime count of authentication failures.

    Complements BruteForceDetector by catching slow, spread-out attacks that
    never exceed the burst window threshold.
    """

    name = "RepeatedAuthDetector"

    def detect(self, events: list[LogEvent]) -> list[Finding]:
        cfg = self.config
        threshold = cfg.repeated_auth_threshold

        by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            if event.event_type in _AUTH_EVENT_TYPES:
                by_ip[event.source_ip].append(event)

        findings: list[Finding] = []
        for ip, ip_events in by_ip.items():
            count = len(ip_events)
            if count < threshold:
                continue

            severity = Severity.HIGH if count >= threshold * 2 else Severity.MEDIUM

            findings.append(
                Finding(
                    severity=severity,
                    detector_name=self.name,
                    source_ip=ip,
                    description=f"{count} total authentication failures across the log period",
                    evidence=[e.raw_line for e in ip_events[:10]],
                    recommendation=(
                        "Validate the source before containment. If confirmed abusive, "
                        "apply a persistent blocklist per incident-response policy. "
                        "Review account lockout settings and key-only SSH "
                        "(`PasswordAuthentication no`) carefully to avoid operational lockouts."
                    ),
                )
            )

        return findings
