import re
from datetime import datetime
from typing import Iterator

from soc_triage.models import EventType, LogEvent, ParserWarning
from soc_triage.parsers.base import LogParser

# Combined Log Format (with User-Agent / referrer columns)
_CLF_RE = re.compile(
    r"^(\S+)"  # 1: client IP
    r" \S+ \S+"  # ident, authuser (ignored)
    r" \[([^\]]+)\]"  # 2: timestamp
    r' "(\S+) (\S+) \S+"'  # 3: method, 4: path
    r" (\d{3})"  # 5: status code
    r" \S+"  # bytes (ignored)
    r' "([^"]*)"'  # 6: referrer
    r' "([^"]*)"'  # 7: user agent
)

_CLF_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_nginx_timestamp(ts_str: str) -> datetime | None:
    try:
        return datetime.strptime(ts_str, _CLF_TS_FORMAT)
    except ValueError:
        return None


class NginxParser(LogParser):
    """Parser for Nginx access logs in Combined Log Format (CLF).

    Each successfully parsed line becomes an HTTP_REQUEST LogEvent.
    Non-matching non-empty lines record a ParserWarning and are skipped.
    """

    def parse(self) -> Iterator[LogEvent]:
        self.warnings = []
        with open(self.file_path, errors="replace") as fh:
            for line_number, raw in enumerate(fh, start=1):
                line = raw.rstrip("\n")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                event = self._parse_line(line, line_number)
                if event is not None:
                    yield event
                else:
                    self.warnings.append(
                        ParserWarning(
                            line_number=line_number,
                            reason="Unrecognized or malformed Nginx CLF line skipped",
                        )
                    )

    def _parse_line(self, line: str, line_number: int) -> LogEvent | None:
        m = _CLF_RE.match(line)
        if not m:
            return None

        ip = m.group(1)
        ts = _parse_nginx_timestamp(m.group(2))
        method = m.group(3)
        path = m.group(4)
        status_code = int(m.group(5))
        referrer_raw = m.group(6)
        user_agent_raw = m.group(7)

        return LogEvent(
            timestamp=ts,
            source_ip=ip,
            username="-",
            event_type=EventType.HTTP_REQUEST,
            raw_line=line,
            method=method,
            path=path,
            status_code=status_code,
            referrer=referrer_raw if referrer_raw != "-" else None,
            user_agent=user_agent_raw if user_agent_raw != "-" else None,
            line_number=line_number,
            service="nginx",
        )
