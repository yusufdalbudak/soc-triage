"""Normalized event model and IP validation tests."""

from datetime import datetime, timezone

from soc_triage.models import EventType, LogEvent
from soc_triage.reporting.normalize import normalize_event, validate_ip


def test_timestamp_normalization_utc():
    event = LogEvent(
        timestamp=datetime(2026, 8, 9, 22, 31, 14),
        source_ip="203.0.113.25",
        username="admin",
        event_type=EventType.FAILED_PASSWORD,
        raw_line="x",
        line_number=42,
        service="sshd",
    )
    norm = normalize_event(event)
    assert norm.timestamp == "2026-08-09T22:31:14Z"
    assert norm.event_type == "authentication_failure"
    assert norm.raw_event_reference == "line:42"
    assert norm.http_method is None
    assert norm.service == "sshd"


def test_ipv4_and_ipv6_validation():
    assert validate_ip("192.0.2.1") == "192.0.2.1"
    assert validate_ip("2001:db8::1") == "2001:db8::1"
    assert validate_ip("not-an-ip") is None


def test_invalid_ip_becomes_null_in_normalized_event():
    event = LogEvent(
        timestamp=None,
        source_ip="not-an-ip",
        username="admin",
        event_type=EventType.FAILED_PASSWORD,
        raw_line="x",
        line_number=1,
    )
    assert normalize_event(event).source_ip is None


def test_path_query_secrets_redacted_in_normalized_event():
    event = LogEvent(
        timestamp=datetime(2024, 1, 10, 0, 0, 0, tzinfo=timezone.utc),
        source_ip="198.51.100.20",
        username="-",
        event_type=EventType.HTTP_REQUEST,
        raw_line="x",
        method="GET",
        path="/login?password=sekrit",
        status_code=401,
        line_number=9,
        service="nginx",
    )
    norm = normalize_event(event)
    assert "sekrit" not in (norm.http_path or "")
    assert "[REDACTED]" in (norm.http_path or "")
