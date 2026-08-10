from collections import defaultdict

from soc_triage.detectors.base import Detector
from soc_triage.models import EventType, Finding, LogEvent, Severity


class InvalidUserDetector(Detector):
    """Detect authentication attempts targeting non-existent usernames.

    Any invalid-user attempt is inherently suspicious because it indicates the
    attacker is probing the system for valid account names.
    """

    name = "InvalidUserDetector"

    def detect(self, events: list[LogEvent]) -> list[Finding]:
        cfg = self.config

        by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == EventType.INVALID_USER:
                by_ip[event.source_ip].append(event)

        findings: list[Finding] = []
        for ip, ip_events in by_ip.items():
            count = len(ip_events)
            usernames = sorted({e.username for e in ip_events})

            if count >= cfg.invalid_user_threshold_high:
                severity = Severity.HIGH
            elif count >= cfg.invalid_user_threshold_medium:
                severity = Severity.MEDIUM
            else:
                severity = Severity.LOW

            username_preview = ", ".join(usernames[:5])
            if len(usernames) > 5:
                username_preview += f" (+{len(usernames) - 5} more)"

            findings.append(
                Finding(
                    severity=severity,
                    detector_name=self.name,
                    source_ip=ip,
                    description=(
                        f"{count} attempt(s) for non-existent user(s): {username_preview}"
                    ),
                    evidence=[e.raw_line for e in ip_events[:10]],
                    recommendation=(
                        "After validating the activity, restrict SSH account exposure "
                        "(for example `AllowUsers`) and prefer key-only authentication "
                        "(`PasswordAuthentication no`) where operationally safe. Avoid "
                        "changes that may lock out administrators without a recovery path; "
                        "port-knocking is optional and environment-dependent."
                    ),
                )
            )

        return findings
