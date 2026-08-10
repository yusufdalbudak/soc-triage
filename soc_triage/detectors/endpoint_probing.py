from collections import defaultdict
from datetime import timedelta

from soc_triage.detectors.base import Detector
from soc_triage.models import EventType, Finding, LogEvent, Severity


def _best_window(events: list[LogEvent], window: timedelta) -> list[LogEvent]:
    """Return the largest contiguous slice that fits within *window* duration."""
    timed = sorted(
        (e for e in events if e.timestamp is not None),
        key=lambda e: e.timestamp,  # type: ignore[arg-type]
    )
    if not timed:
        return []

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

    return best_slice


class EndpointProbingDetector(Detector):
    """Detect endpoint scanning via two independent signals:

    1. **404 burst** — many HTTP 404 responses from one IP within the window.
    2. **Path diversity** — many distinct paths requested by one IP within the window.

    Each signal that fires produces its own Finding so that risk scoring
    captures the combined weight of both signals on the same IP.
    """

    name = "EndpointProbingDetector"

    def detect(self, events: list[LogEvent]) -> list[Finding]:
        cfg = self.config
        window = timedelta(minutes=cfg.endpoint_probing_window_minutes)

        by_ip: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == EventType.HTTP_REQUEST:
                by_ip[event.source_ip].append(event)

        findings: list[Finding] = []
        for ip, ip_events in by_ip.items():
            worst_window = _best_window(ip_events, window)
            if not worst_window:
                continue

            # --- Signal 1: 404 burst ---
            events_404 = [e for e in worst_window if e.status_code == 404]
            count_404 = len(events_404)

            if count_404 >= cfg.endpoint_probing_404_threshold_medium:
                if count_404 >= cfg.endpoint_probing_404_threshold_critical:
                    sev_404 = Severity.CRITICAL
                elif count_404 >= cfg.endpoint_probing_404_threshold_high:
                    sev_404 = Severity.HIGH
                else:
                    sev_404 = Severity.MEDIUM

                findings.append(
                    Finding(
                        severity=sev_404,
                        detector_name=self.name,
                        source_ip=ip,
                        description=(
                            f"{count_404} HTTP 404 responses within a "
                            f"{cfg.endpoint_probing_window_minutes}-minute window"
                        ),
                        evidence=[e.raw_line for e in events_404[:10]],
                        recommendation=(
                            "Validate the access pattern. If confirmed malicious scanning, "
                            "contain at the WAF per incident-response policy and review "
                            "web application access controls."
                        ),
                    )
                )

            # --- Signal 2: path diversity ---
            unique_paths = {e.path for e in worst_window if e.path is not None}
            if len(unique_paths) >= cfg.endpoint_probing_path_diversity_threshold:
                findings.append(
                    Finding(
                        severity=Severity.MEDIUM,
                        detector_name=self.name,
                        source_ip=ip,
                        description=(
                            f"{len(unique_paths)} unique paths requested within a "
                            f"{cfg.endpoint_probing_window_minutes}-minute window"
                        ),
                        evidence=[e.raw_line for e in worst_window[:10]],
                        recommendation=(
                            "High path diversity may indicate enumeration or fuzzing. "
                            "Investigate the access pattern before containment; block or "
                            "rate-limit only if confirmed malicious per organisational policy."
                        ),
                    )
                )

        return findings
