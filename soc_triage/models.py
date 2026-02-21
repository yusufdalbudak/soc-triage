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
