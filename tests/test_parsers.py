from soc_triage.models import EventType
from soc_triage.parsers.auth_log import AuthLogParser, _parse_timestamp


def test_failed_password_events_present(sample_auth_log):
    events = list(AuthLogParser(sample_auth_log).parse())
    failed = [e for e in events if e.event_type == EventType.FAILED_PASSWORD]
    assert len(failed) > 0


def test_invalid_user_events_present(sample_auth_log):
    events = list(AuthLogParser(sample_auth_log).parse())
    invalid = [e for e in events if e.event_type == EventType.INVALID_USER]
    assert len(invalid) > 0


def test_all_events_have_non_empty_source_ip(sample_auth_log):
    for event in AuthLogParser(sample_auth_log).parse():
        parts = event.source_ip.split(".")
        assert len(parts) == 4, f"Malformed IP in: {event.raw_line}"


def test_all_events_have_non_empty_username(sample_auth_log):
    for event in AuthLogParser(sample_auth_log).parse():
        assert event.username, f"Empty username in: {event.raw_line}"


def test_majority_of_events_have_timestamps(sample_auth_log):
    events = list(AuthLogParser(sample_auth_log).parse())
    timed = [e for e in events if e.timestamp is not None]
    assert len(timed) > len(events) // 2


def test_malformed_lines_are_skipped(tmp_path):
    log = tmp_path / "bad.log"
    log.write_text("this is not a log line\n\ngarbage 1234\n!!!\n")
    assert list(AuthLogParser(log).parse()) == []


def test_empty_file_returns_no_events(tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("")
    assert list(AuthLogParser(log).parse()) == []


def test_failed_password_ip_and_username(tmp_path):
    log = tmp_path / "t.log"
    log.write_text(
        "Jan 15 03:22:01 server sshd[1]: Failed password for root from 1.2.3.4 port 1234 ssh2\n"
    )
    events = list(AuthLogParser(log).parse())
    assert len(events) == 1
    assert events[0].source_ip == "1.2.3.4"
    assert events[0].username == "root"
    assert events[0].event_type == EventType.FAILED_PASSWORD


def test_standalone_invalid_user_line(tmp_path):
    log = tmp_path / "t.log"
    log.write_text("Jan 15 03:40:01 server sshd[2]: Invalid user oracle from 5.6.7.8 port 60001\n")
    events = list(AuthLogParser(log).parse())
    assert len(events) == 1
    assert events[0].source_ip == "5.6.7.8"
    assert events[0].username == "oracle"
    assert events[0].event_type == EventType.INVALID_USER


def test_failed_password_for_invalid_user_classified_as_invalid_user(tmp_path):
    log = tmp_path / "t.log"
    log.write_text(
        "Jan 15 03:22:01 server sshd[3]: Failed password for invalid user oracle"
        " from 9.9.9.9 port 1234 ssh2\n"
    )
    events = list(AuthLogParser(log).parse())
    assert len(events) == 1
    assert events[0].event_type == EventType.INVALID_USER
    assert events[0].username == "oracle"
    assert events[0].source_ip == "9.9.9.9"


def test_accepted_logins_not_parsed(tmp_path):
    log = tmp_path / "t.log"
    log.write_text(
        "Jan 15 00:30:15 server sshd[4]: Accepted publickey for devops from 192.0.2.5 port 22100 ssh2\n"
    )
    assert list(AuthLogParser(log).parse()) == []


def test_hyphenated_username_parsed(tmp_path):
    """Usernames like www-data must be captured by \\S+."""
    log = tmp_path / "t.log"
    log.write_text(
        "Jan 15 03:44:08 server sshd[5]: Invalid user www-data from 203.0.113.5 port 60009\n"
    )
    events = list(AuthLogParser(log).parse())
    assert len(events) == 1
    assert events[0].username == "www-data"


def test_timestamp_fields_correct(tmp_path):
    log = tmp_path / "t.log"
    log.write_text(
        "Jan 15 03:22:01 server sshd[1]: Failed password for root from 1.2.3.4 port 1234 ssh2\n"
    )
    events = list(AuthLogParser(log).parse())
    ts = events[0].timestamp
    assert ts is not None
    assert ts.month == 1
    assert ts.day == 15
    assert ts.hour == 3
    assert ts.minute == 22
    assert ts.second == 1


def test_parse_timestamp_helper_returns_none_on_garbage():
    assert _parse_timestamp("no timestamp here at all") is None
