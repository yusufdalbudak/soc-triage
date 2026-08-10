"""Tests for soc_triage.parsers.nginx.NginxParser."""

from pathlib import Path

from soc_triage.models import EventType
from soc_triage.parsers.nginx import NginxParser

_VALID_LINE = (
    "198.51.100.20 - - [10/Jan/2024:00:02:00 +0000] "
    '"GET /probe/0 HTTP/1.1" 404 162 "-" "curl/7.68.0"'
)
_200_LINE = (
    "192.0.2.10 - - [10/Jan/2024:08:00:00 +0000] "
    '"GET / HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"'
)


def _write_log(tmp_path: Path, content: str) -> Path:
    log = tmp_path / "access.log"
    log.write_text(content)
    return log


class TestNginxParserLine:
    def test_parses_source_ip(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].source_ip == "198.51.100.20"

    def test_parses_method(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].method == "GET"

    def test_parses_path(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].path == "/probe/0"

    def test_parses_status_code(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].status_code == 404

    def test_parses_user_agent(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].user_agent == "curl/7.68.0"

    def test_event_type_is_http_request(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].event_type == EventType.HTTP_REQUEST

    def test_timestamp_year_month_day(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        ts = events[0].timestamp
        assert ts is not None
        assert ts.year == 2024
        assert ts.month == 1
        assert ts.day == 10

    def test_timestamp_hour_minute_second(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        ts = events[0].timestamp
        assert ts is not None
        assert ts.hour == 0
        assert ts.minute == 2
        assert ts.second == 0

    def test_dash_referrer_becomes_none(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].referrer is None

    def test_real_referrer_preserved(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _200_LINE + "\n")).parse())
        assert events[0].referrer == "https://example.com"

    def test_username_is_dash(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, _VALID_LINE + "\n")).parse())
        assert events[0].username == "-"

    def test_malformed_line_skipped(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, "not a CLF line\n")).parse())
        assert events == []

    def test_empty_file(self, tmp_path):
        events = list(NginxParser(_write_log(tmp_path, "")).parse())
        assert events == []

    def test_mixed_valid_invalid_lines(self, tmp_path):
        content = "garbage\n" + _VALID_LINE + "\nmore garbage\n"
        events = list(NginxParser(_write_log(tmp_path, content)).parse())
        assert len(events) == 1
        assert events[0].source_ip == "198.51.100.20"


class TestNginxParserSampleFile:
    def test_total_events_parsed(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        assert len(events) == 175

    def test_all_events_are_http_request(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        assert all(e.event_type == EventType.HTTP_REQUEST for e in events)

    def test_expected_source_ips(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        ips = {e.source_ip for e in events}
        assert ips == {"192.0.2.10", "198.51.100.20", "203.0.113.50"}

    def test_benign_ip_event_count(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        benign = [e for e in events if e.source_ip == "192.0.2.10"]
        assert len(benign) == 5

    def test_probing_ip_event_count(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        probing = [e for e in events if e.source_ip == "198.51.100.20"]
        assert len(probing) == 60

    def test_high_volume_ip_event_count(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        hv = [e for e in events if e.source_ip == "203.0.113.50"]
        assert len(hv) == 110

    def test_all_timestamps_present(self, sample_nginx_log):
        events = list(NginxParser(sample_nginx_log).parse())
        assert all(e.timestamp is not None for e in events)
