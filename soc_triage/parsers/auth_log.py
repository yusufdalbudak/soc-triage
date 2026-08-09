import re
from datetime import datetime
from typing import Iterator

from soc_triage.models import EventType, LogEvent, ParserWarning
from soc_triage.parsers.base import LogParser

# IPv4 or IPv6 (validated later during normalization).
_IP = r"((?:\d{1,3}(?:\.\d{1,3}){3})|(?:[0-9a-fA-F:]+))"

# Regex patterns — checked in priority order inside _parse_line
_FAILED_INVALID_RE = re.compile(rf"Failed password for invalid user (\S+) from {_IP} port \d+")
_FAILED_PASSWORD_RE = re.compile(rf"Failed password for (\S+) from {_IP} port \d+")
_INVALID_USER_RE = re.compile(rf"Invalid user (\S+) from {_IP}")
_AUTH_FAILURE_RE = re.compile(rf"authentication failure.*?rhost={_IP}(?:\s+user=(\S+))?")
_SYSLOG_TS_RE = re.compile(r"(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")

# Fixed reference year used when parsing year-less syslog timestamps.
_REFERENCE_YEAR = 2024

_BENIGN_SNIPPETS = (
    "Accepted ",
    "session opened",
    "session closed",
    "Disconnected from",
    "Connection closed",
    "Connection reset",
    "pam_unix(sshd:session)",
    "Received disconnect",
)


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


def _is_benign_skip(line: str) -> bool:
    return any(snippet in line for snippet in _BENIGN_SNIPPETS)


class AuthLogParser(LogParser):
    """Parser for Linux sshd / auth.log files.

    Recognises three event types:
    - FAILED_PASSWORD  — "Failed password for <user> from <ip>"
    - INVALID_USER     — "Invalid user <user> from <ip>" (both standalone and
                         embedded in "Failed password for invalid user" lines)
    - AUTH_FAILURE     — generic PAM "authentication failure" lines

    Non-matching lines are skipped. Diagnostics are recorded on ``self.warnings``
    without changing the ``parse()`` iterator contract.
    """

    def parse(self) -> Iterator[LogEvent]:
        self.warnings = []
        with open(self.file_path, errors="replace") as fh:
            for line_number, raw in enumerate(fh, start=1):
                line = raw.rstrip("\n")
                if not line.strip():
                    continue
                event = self._parse_line(line, line_number)
                if event is not None:
                    yield event
                elif not _is_benign_skip(line):
                    self.warnings.append(
                        ParserWarning(
                            line_number=line_number,
                            reason="Unrecognized or malformed auth/sshd line skipped",
                        )
                    )

    def _parse_line(self, line: str, line_number: int) -> LogEvent | None:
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
                        line_number=line_number,
                        service="sshd",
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
                        line_number=line_number,
                        service="sshd",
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
                    line_number=line_number,
                    service="sshd",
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
                    line_number=line_number,
                    service="sshd",
                )

        return None
