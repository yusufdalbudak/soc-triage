import re
from datetime import datetime
from typing import Iterator

from soc_triage.models import EventType, LogEvent
from soc_triage.parsers.base import LogParser

# Regex patterns — checked in priority order inside _parse_line
_FAILED_INVALID_RE = re.compile(r"Failed password for invalid user (\S+) from ([\d.]+) port \d+")
_FAILED_PASSWORD_RE = re.compile(r"Failed password for (\S+) from ([\d.]+) port \d+")
_INVALID_USER_RE = re.compile(r"Invalid user (\S+) from ([\d.]+)")
_AUTH_FAILURE_RE = re.compile(r"authentication failure.*?rhost=([\d.]+)(?:\s+user=(\S+))?")
_SYSLOG_TS_RE = re.compile(r"(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")

# Fixed reference year used when parsing year-less syslog timestamps.
_REFERENCE_YEAR = 2024


def _parse_timestamp(line: str) -> datetime | None:
    m = _SYSLOG_TS_RE.search(line)
    if m:
        try:
            return datetime.strptime(
                f"{_REFERENCE_YEAR} {m.group(1)} {m.group(2).zfill(2)} {m.group(3)}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            pass
    return None


class AuthLogParser(LogParser):
    """Parser for Linux sshd / auth.log files.

    Recognises three event types:
    - FAILED_PASSWORD  — "Failed password for <user> from <ip>"
    - INVALID_USER     — "Invalid user <user> from <ip>" (both standalone and
                         embedded in "Failed password for invalid user" lines)
    - AUTH_FAILURE     — generic PAM "authentication failure" lines

    All other lines are silently skipped.
    """

    def parse(self) -> Iterator[LogEvent]:
        with open(self.file_path, errors="replace") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                event = self._parse_line(line)
                if event is not None:
                    yield event

    def _parse_line(self, line: str) -> LogEvent | None:
        timestamp = _parse_timestamp(line)

        if "Failed password" in line:
            # Check the "invalid user" variant first to avoid mis-classifying it
            # as a regular FAILED_PASSWORD event.
            if "invalid user" in line:
                m = _FAILED_INVALID_RE.search(line)
                if m:
                    return LogEvent(
                        timestamp=timestamp,
                        source_ip=m.group(2),
                        username=m.group(1),
                        event_type=EventType.INVALID_USER,
                        raw_line=line,
                    )
            else:
                m = _FAILED_PASSWORD_RE.search(line)
                if m:
                    return LogEvent(
                        timestamp=timestamp,
                        source_ip=m.group(2),
                        username=m.group(1),
                        event_type=EventType.FAILED_PASSWORD,
                        raw_line=line,
                    )

        # Title-case "Invalid user" is the standalone sshd rejection line.
        if "Invalid user" in line:
            m = _INVALID_USER_RE.search(line)
            if m:
                return LogEvent(
                    timestamp=timestamp,
                    source_ip=m.group(2),
                    username=m.group(1),
                    event_type=EventType.INVALID_USER,
                    raw_line=line,
                )

        if "authentication failure" in line:
            m = _AUTH_FAILURE_RE.search(line)
            if m:
                return LogEvent(
                    timestamp=timestamp,
                    source_ip=m.group(1),
                    username=m.group(2) if m.group(2) else "unknown",
                    event_type=EventType.AUTH_FAILURE,
                    raw_line=line,
                )

        return None
