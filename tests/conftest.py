from datetime import datetime, timedelta
from pathlib import Path

import pytest

from soc_triage.models import EventType, LogEvent

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_auth_log() -> Path:
    return FIXTURES_DIR / "auth.log.sample"


@pytest.fixture
def sample_nginx_log() -> Path:
    return FIXTURES_DIR / "nginx_access.log.sample"


@pytest.fixture
def high_volume_events() -> list[LogEvent]:
    """110 HTTP_REQUEST events from 203.0.113.50 within a 2-minute window."""
    base = datetime(2024, 1, 10, 1, 0, 0)
    return [
        LogEvent(
            timestamp=base + timedelta(seconds=i),
            source_ip="203.0.113.50",
            username="-",
            event_type=EventType.HTTP_REQUEST,
            raw_line=(
                f"203.0.113.50 - - [10/Jan/2024:01:00:{i:02d} +0000] "
                f'"GET / HTTP/1.1" 200 5120 "-" "python-requests/2.28.0"'
            ),
            method="GET",
            path="/",
            status_code=200,
        )
        for i in range(110)
    ]


@pytest.fixture
def probing_events() -> list[LogEvent]:
    """60 HTTP_REQUEST events from 198.51.100.20: unique paths, 404, 8 s apart."""
    base = datetime(2024, 1, 10, 0, 2, 0)
    return [
        LogEvent(
            timestamp=base + timedelta(seconds=i * 8),
            source_ip="198.51.100.20",
            username="-",
            event_type=EventType.HTTP_REQUEST,
            raw_line=(
                f"198.51.100.20 - - [10/Jan/2024:00:02:{i * 8:02d} +0000] "
                f'"GET /probe/{i} HTTP/1.1" 404 162 "-" "curl/7.68.0"'
            ),
            method="GET",
            path=f"/probe/{i}",
            status_code=404,
        )
        for i in range(60)
    ]


@pytest.fixture
def brute_force_events() -> list[LogEvent]:
    """12 FAILED_PASSWORD events from 192.0.2.100 all within a 2-minute window."""
    base = datetime(2024, 1, 15, 3, 22, 0)
    return [
        LogEvent(
            timestamp=base + timedelta(seconds=i * 10),
            source_ip="192.0.2.100",
            username="root",
            event_type=EventType.FAILED_PASSWORD,
            raw_line=(
                f"Jan 15 03:22:{i * 10:02d} server sshd[{1000 + i}]: "
                f"Failed password for root from 192.0.2.100 port 5000{i} ssh2"
            ),
        )
        for i in range(12)
    ]


@pytest.fixture
def invalid_user_events() -> list[LogEvent]:
    """5 INVALID_USER events from 203.0.113.5."""
    usernames = ["admin", "oracle", "guest", "deploy", "test"]
    return [
        LogEvent(
            timestamp=datetime(2024, 1, 15, 4, 0, 0) + timedelta(seconds=i * 30),
            source_ip="203.0.113.5",
            username=username,
            event_type=EventType.INVALID_USER,
            raw_line=(
                f"Jan 15 04:00:{i * 30:02d} server sshd[{2000 + i}]: "
                f"Invalid user {username} from 203.0.113.5 port 6000{i}"
            ),
        )
        for i, username in enumerate(usernames)
    ]


@pytest.fixture
def slow_spray_events() -> list[LogEvent]:
    """15 FAILED_PASSWORD events from 198.51.100.50 spread across 8 hours."""
    schedule = [
        (1, 5, "ubuntu"),
        (1, 37, "admin"),
        (2, 12, "root"),
        (2, 49, "deploy"),
        (3, 21, "ubuntu"),
        (3, 58, "git"),
        (4, 34, "root"),
        (5, 1, "pi"),
        (5, 42, "admin"),
        (6, 15, "ubuntu"),
        (6, 48, "postgres"),
        (7, 2, "root"),
        (7, 38, "test"),
        (8, 11, "user"),
        (8, 45, "ubuntu"),
    ]
    return [
        LogEvent(
            timestamp=datetime(2024, 1, 15, h, m, 0),
            source_ip="198.51.100.50",
            username=u,
            event_type=EventType.FAILED_PASSWORD,
            raw_line=(
                f"Jan 15 {h:02d}:{m:02d}:00 server sshd[300{i}]: "
                f"Failed password for {u} from 198.51.100.50 port 5100{i} ssh2"
            ),
        )
        for i, (h, m, u) in enumerate(schedule)
    ]
