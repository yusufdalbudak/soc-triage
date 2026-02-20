from datetime import datetime, timedelta
from pathlib import Path

import pytest

from soc_triage.models import EventType, LogEvent

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_auth_log() -> Path:
    return FIXTURES_DIR / "auth.log.sample"


@pytest.fixture
def brute_force_events() -> list[LogEvent]:
    """12 FAILED_PASSWORD events from 192.168.1.100 all within a 2-minute window."""
    base = datetime(2024, 1, 15, 3, 22, 0)
    return [
        LogEvent(
            timestamp=base + timedelta(seconds=i * 10),
            source_ip="192.168.1.100",
            username="root",
            event_type=EventType.FAILED_PASSWORD,
            raw_line=(
                f"Jan 15 03:22:{i * 10:02d} server sshd[{1000 + i}]: "
                f"Failed password for root from 192.168.1.100 port 5000{i} ssh2"
            ),
        )
        for i in range(12)
    ]


@pytest.fixture
def invalid_user_events() -> list[LogEvent]:
    """5 INVALID_USER events from 10.10.10.5."""
    usernames = ["admin", "oracle", "guest", "deploy", "test"]
    return [
        LogEvent(
            timestamp=datetime(2024, 1, 15, 4, 0, 0) + timedelta(seconds=i * 30),
            source_ip="10.10.10.5",
            username=username,
            event_type=EventType.INVALID_USER,
            raw_line=(
                f"Jan 15 04:00:{i * 30:02d} server sshd[{2000 + i}]: "
                f"Invalid user {username} from 10.10.10.5 port 6000{i}"
            ),
        )
        for i, username in enumerate(usernames)
    ]


@pytest.fixture
def slow_spray_events() -> list[LogEvent]:
    """15 FAILED_PASSWORD events from 172.16.0.50 spread across 8 hours."""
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
            source_ip="172.16.0.50",
            username=u,
            event_type=EventType.FAILED_PASSWORD,
            raw_line=(
                f"Jan 15 {h:02d}:{m:02d}:00 server sshd[300{i}]: "
                f"Failed password for {u} from 172.16.0.50 port 5100{i} ssh2"
            ),
        )
        for i, (h, m, u) in enumerate(schedule)
    ]
