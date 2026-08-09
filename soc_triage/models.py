from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventType(StrEnum):
    FAILED_PASSWORD = "FAILED_PASSWORD"
    INVALID_USER = "INVALID_USER"
    AUTH_FAILURE = "AUTH_FAILURE"
    HTTP_REQUEST = "HTTP_REQUEST"


@dataclass
class LogEvent:
    """Parsed log event used by detectors (public API — keep stable).

    Optional metadata fields (``line_number``, ``service``) are populated when
    available; older call sites may omit them.
    """

    timestamp: datetime | None
    source_ip: str
    username: str
    event_type: EventType
    raw_line: str
    # Nginx-specific fields — None for all auth events
    method: str | None = None
    path: str | None = None
    status_code: int | None = None
    user_agent: str | None = None
    referrer: str | None = None
    # Optional parser metadata (backward-compatible defaults)
    line_number: int | None = None
    service: str | None = None


@dataclass
class Finding:
    severity: Severity
    detector_name: str
    source_ip: str
    description: str
    evidence: list[str]
    recommendation: str


@dataclass
class IPRiskScore:
    ip: str
    score: int
    risk_label: Severity
    contributing_findings: list[Finding] = field(default_factory=list)


@dataclass
class ParserWarning:
    """Non-fatal parser issue for investigation reports (no raw secrets)."""

    line_number: int
    reason: str


@dataclass
class NormalizedEvent:
    """Report-oriented normalized event (separate from detector LogEvent)."""

    timestamp: str | None
    source_ip: str | None
    event_type: str
    username: str | None
    service: str | None
    http_method: str | None
    http_path: str | None
    status_code: int | None
    raw_event_reference: str
    severity_hint: str | None = None


@dataclass
class MitreMapping:
    detection_key: str
    technique_id: str | None
    technique_name: str | None
    tactic: str | None
    mapping_type: str
    confidence: str
    rationale: str
