"""Normalize LogEvent objects into report-safe NormalizedEvent records."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from soc_triage.models import EventType, LogEvent, NormalizedEvent
from soc_triage.reporting.sanitize import redact_text

_EVENT_TYPE_MAP = {
    EventType.FAILED_PASSWORD: "authentication_failure",
    EventType.AUTH_FAILURE: "authentication_failure",
    EventType.INVALID_USER: "invalid_user_probe",
    EventType.HTTP_REQUEST: "http_request",
}


def _iso_timestamp(ts: datetime | None) -> str | None:
    if ts is None:
        return None
    if ts.tzinfo is None:
        # Auth syslog timestamps are naive; treat as UTC for report consistency.
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_ip(value: str) -> str | None:
    """Return canonical IP string if valid IPv4/IPv6, else None."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def normalize_event(event: LogEvent) -> NormalizedEvent:
    """Project a detector LogEvent into a sanitized NormalizedEvent."""
    line_ref = f"line:{event.line_number}" if event.line_number is not None else "line:unknown"
    username = event.username if event.username not in {"", "-"} else None
    path = redact_text(event.path) if event.path else None
    return NormalizedEvent(
        timestamp=_iso_timestamp(event.timestamp),
        source_ip=validate_ip(event.source_ip),
        event_type=_EVENT_TYPE_MAP.get(event.event_type, str(event.event_type).lower()),
        username=username,
        service=event.service,
        http_method=event.method,
        http_path=path,
        status_code=event.status_code,
        raw_event_reference=line_ref,
    )


def normalize_events(events: list[LogEvent]) -> list[NormalizedEvent]:
    return [normalize_event(event) for event in events]
