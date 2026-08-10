from datetime import datetime

from soc_triage.config import TriageConfig
from soc_triage.detectors.brute_force import BruteForceDetector
from soc_triage.detectors.invalid_user import InvalidUserDetector
from soc_triage.detectors.repeated_auth import RepeatedAuthDetector
from soc_triage.models import EventType, LogEvent, Severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fp(ip: str, ts: datetime | None = None, username: str = "root") -> LogEvent:
    """Build a FAILED_PASSWORD event."""
    return LogEvent(
        timestamp=ts,
        source_ip=ip,
        username=username,
        event_type=EventType.FAILED_PASSWORD,
        raw_line=f"Failed password for {username} from {ip} port 1234 ssh2",
    )


def _iu(ip: str, username: str = "admin", ts: datetime | None = None) -> LogEvent:
    """Build an INVALID_USER event."""
    return LogEvent(
        timestamp=ts,
        source_ip=ip,
        username=username,
        event_type=EventType.INVALID_USER,
        raw_line=f"Invalid user {username} from {ip} port 1234",
    )


def _ts(h: int, m: int, s: int = 0) -> datetime:
    return datetime(2024, 1, 15, h, m, s)


# ---------------------------------------------------------------------------
# BruteForceDetector
# ---------------------------------------------------------------------------


class TestBruteForceDetector:
    def test_fires_on_burst(self, brute_force_events):
        findings = BruteForceDetector(TriageConfig()).detect(brute_force_events)
        assert len(findings) == 1
        assert findings[0].source_ip == "192.0.2.100"
        assert findings[0].severity in (Severity.HIGH, Severity.CRITICAL)

    def test_no_finding_below_threshold(self):
        events = [_fp("1.2.3.4", _ts(3, 0, i)) for i in range(3)]
        assert BruteForceDetector(TriageConfig()).detect(events) == []

    def test_severity_medium_at_5(self):
        events = [_fp("9.9.9.9", _ts(4, 0, i)) for i in range(5)]
        findings = BruteForceDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.MEDIUM

    def test_severity_high_at_10(self):
        events = [_fp("9.9.9.9", _ts(4, 0, i)) for i in range(10)]
        findings = BruteForceDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.HIGH

    def test_severity_critical_at_20(self):
        events = [_fp("9.9.9.9", _ts(4, 0, i)) for i in range(20)]
        findings = BruteForceDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.CRITICAL

    def test_events_spread_across_hours_do_not_trigger(self):
        # One event per hour — max in any 10-min window is 1, below threshold
        events = [_fp("8.8.8.8", _ts(h, 0)) for h in range(5)]
        assert BruteForceDetector(TriageConfig()).detect(events) == []

    def test_events_without_timestamp_skipped(self):
        # All events lack timestamps → window can't be computed → no finding
        events = [_fp("7.7.7.7") for _ in range(15)]
        assert BruteForceDetector(TriageConfig()).detect(events) == []

    def test_finding_has_evidence(self, brute_force_events):
        findings = BruteForceDetector(TriageConfig()).detect(brute_force_events)
        assert len(findings[0].evidence) > 0

    def test_finding_has_recommendation(self, brute_force_events):
        findings = BruteForceDetector(TriageConfig()).detect(brute_force_events)
        assert findings[0].recommendation != ""
        assert "Block this IP immediately" not in findings[0].recommendation
        assert "Validate the source" in findings[0].recommendation
        assert "incident-response policy" in findings[0].recommendation

    def test_source_ip_in_finding(self, brute_force_events):
        findings = BruteForceDetector(TriageConfig()).detect(brute_force_events)
        assert findings[0].source_ip == "192.0.2.100"

    def test_invalid_user_events_ignored(self):
        # BruteForceDetector only looks at FAILED_PASSWORD events
        events = [_iu("1.2.3.4") for _ in range(20)]
        assert BruteForceDetector(TriageConfig()).detect(events) == []

    def test_multiple_ips_independent_findings(self):
        events = [_fp("1.1.1.1", _ts(4, 0, i)) for i in range(10)] + [
            _fp("2.2.2.2", _ts(4, 0, i)) for i in range(10)
        ]
        findings = BruteForceDetector(TriageConfig()).detect(events)
        ips = {f.source_ip for f in findings}
        assert ips == {"1.1.1.1", "2.2.2.2"}

    def test_custom_threshold_respected(self):
        cfg = TriageConfig(brute_force_threshold_medium=3)
        events = [_fp("5.5.5.5", _ts(4, 0, i)) for i in range(3)]
        findings = BruteForceDetector(cfg).detect(events)
        assert len(findings) == 1


# ---------------------------------------------------------------------------
# RepeatedAuthDetector
# ---------------------------------------------------------------------------


class TestRepeatedAuthDetector:
    def test_fires_on_slow_spray(self, slow_spray_events):
        findings = RepeatedAuthDetector(TriageConfig()).detect(slow_spray_events)
        assert len(findings) == 1
        assert findings[0].source_ip == "198.51.100.50"

    def test_no_finding_below_threshold(self):
        events = [_fp("1.2.3.4") for _ in range(5)]
        assert RepeatedAuthDetector(TriageConfig()).detect(events) == []

    def test_severity_medium_at_threshold(self):
        events = [_fp("1.2.3.4") for _ in range(10)]
        findings = RepeatedAuthDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.MEDIUM

    def test_severity_high_at_double_threshold(self):
        events = [_fp("1.2.3.4") for _ in range(20)]
        findings = RepeatedAuthDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.HIGH

    def test_counts_invalid_user_events(self):
        # 10 INVALID_USER events → meets threshold
        events = [_iu("3.3.3.3", f"user{i}") for i in range(10)]
        findings = RepeatedAuthDetector(TriageConfig()).detect(events)
        assert len(findings) == 1

    def test_small_invalid_user_count_no_finding(self, invalid_user_events):
        # Fixture has 5 events — below threshold of 10
        assert RepeatedAuthDetector(TriageConfig()).detect(invalid_user_events) == []

    def test_multiple_ips_produce_separate_findings(self):
        events = [_fp("1.1.1.1") for _ in range(10)] + [_fp("2.2.2.2") for _ in range(10)]
        findings = RepeatedAuthDetector(TriageConfig()).detect(events)
        assert {f.source_ip for f in findings} == {"1.1.1.1", "2.2.2.2"}

    def test_finding_has_recommendation(self, slow_spray_events):
        findings = RepeatedAuthDetector(TriageConfig()).detect(slow_spray_events)
        assert findings[0].recommendation != ""
        assert "Validate the source" in findings[0].recommendation
        assert "immediately" not in findings[0].recommendation.lower()


# ---------------------------------------------------------------------------
# InvalidUserDetector
# ---------------------------------------------------------------------------


class TestInvalidUserDetector:
    def test_fires_on_invalid_user_events(self, invalid_user_events):
        findings = InvalidUserDetector(TriageConfig()).detect(invalid_user_events)
        assert len(findings) == 1
        assert findings[0].source_ip == "203.0.113.5"

    def test_no_finding_for_zero_events(self):
        assert InvalidUserDetector(TriageConfig()).detect([]) == []

    def test_severity_low_for_single_attempt(self):
        findings = InvalidUserDetector(TriageConfig()).detect([_iu("1.2.3.4")])
        assert findings[0].severity == Severity.LOW

    def test_severity_medium_at_threshold(self):
        events = [_iu("1.2.3.4", f"user{i}") for i in range(3)]
        findings = InvalidUserDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.MEDIUM

    def test_severity_high_at_high_threshold(self):
        events = [_iu("1.2.3.4", f"user{i}") for i in range(10)]
        findings = InvalidUserDetector(TriageConfig()).detect(events)
        assert findings[0].severity == Severity.HIGH

    def test_usernames_appear_in_description(self, invalid_user_events):
        findings = InvalidUserDetector(TriageConfig()).detect(invalid_user_events)
        desc = findings[0].description
        assert any(u in desc for u in ["admin", "oracle", "guest", "deploy", "test"])

    def test_failed_password_events_are_ignored(self):
        events = [_fp("1.2.3.4") for _ in range(20)]
        assert InvalidUserDetector(TriageConfig()).detect(events) == []

    def test_multiple_ips_separate_findings(self):
        events = [_iu("1.1.1.1")] + [_iu("2.2.2.2")]
        findings = InvalidUserDetector(TriageConfig()).detect(events)
        assert {f.source_ip for f in findings} == {"1.1.1.1", "2.2.2.2"}

    def test_finding_has_evidence(self, invalid_user_events):
        findings = InvalidUserDetector(TriageConfig()).detect(invalid_user_events)
        assert len(findings[0].evidence) > 0

    def test_finding_has_recommendation(self, invalid_user_events):
        findings = InvalidUserDetector(TriageConfig()).detect(invalid_user_events)
        assert findings[0].recommendation != ""
        assert "After validating" in findings[0].recommendation
        assert "lock out administrators" in findings[0].recommendation
