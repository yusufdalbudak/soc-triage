"""Tests for HighVolumeDetector and EndpointProbingDetector."""

from datetime import datetime, timedelta

from soc_triage.config import TriageConfig
from soc_triage.detectors.endpoint_probing import EndpointProbingDetector
from soc_triage.detectors.high_volume import HighVolumeDetector
from soc_triage.models import EventType, LogEvent, Severity


def _http_event(ip: str, path: str, status: int, ts: datetime) -> LogEvent:
    return LogEvent(
        timestamp=ts,
        source_ip=ip,
        username="-",
        event_type=EventType.HTTP_REQUEST,
        raw_line=(
            f"{ip} - - [10/Jan/2024:00:00:00 +0000] "
            f'"GET {path} HTTP/1.1" {status} 100 "-" "curl/7.68.0"'
        ),
        method="GET",
        path=path,
        status_code=status,
    )


def _burst(ip: str, path: str, status: int, count: int, spacing_ms: int = 1000) -> list[LogEvent]:
    base = datetime(2024, 1, 10, 1, 0, 0)
    return [
        _http_event(ip, path, status, base + timedelta(milliseconds=i * spacing_ms))
        for i in range(count)
    ]


class TestHighVolumeDetector:
    def test_no_finding_below_threshold(self):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(_burst("1.2.3.4", "/", 200, 50))
        assert findings == []

    def test_fires_medium_at_threshold(self, high_volume_events):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(high_volume_events)
        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM

    def test_fires_high(self):
        cfg = TriageConfig()
        # 301 events in 300 s ≤ 5 min window → HIGH (≥300)
        findings = HighVolumeDetector(cfg).detect(_burst("1.2.3.4", "/", 200, 301))
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_fires_critical(self):
        cfg = TriageConfig()
        # 501 events at 500 ms → 250 s total ≤ 5 min → CRITICAL (≥500)
        findings = HighVolumeDetector(cfg).detect(_burst("1.2.3.4", "/", 200, 501, spacing_ms=500))
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_source_ip_recorded(self, high_volume_events):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(high_volume_events)
        assert findings[0].source_ip == "203.0.113.50"

    def test_detector_name(self, high_volume_events):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(high_volume_events)
        assert findings[0].detector_name == "HighVolumeDetector"

    def test_recommendation_is_validation_first(self, high_volume_events):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(high_volume_events)
        rec = findings[0].recommendation
        assert "Validate" in rec
        assert "immediately" not in rec.lower()
        assert "organisational policy" in rec or "organizational policy" in rec

    def test_events_outside_window_not_counted(self):
        """Events spaced 70 s apart should never reach 100 in a 5-min window."""
        cfg = TriageConfig()
        # 110 events at 70 s spacing → max in 300 s = floor(300/70)+1 = 5
        findings = HighVolumeDetector(cfg).detect(
            _burst("1.2.3.4", "/", 200, 110, spacing_ms=70_000)
        )
        assert findings == []

    def test_no_http_events_returns_empty(self):
        from soc_triage.models import EventType

        base = datetime(2024, 1, 10, 1, 0, 0)
        events = [
            LogEvent(
                timestamp=base + timedelta(seconds=i),
                source_ip="1.2.3.4",
                username="root",
                event_type=EventType.FAILED_PASSWORD,
                raw_line="...",
            )
            for i in range(200)
        ]
        cfg = TriageConfig()
        assert HighVolumeDetector(cfg).detect(events) == []

    def test_description_includes_count_and_window(self, high_volume_events):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(high_volume_events)
        assert "110" in findings[0].description
        assert "5" in findings[0].description

    def test_evidence_capped_at_ten_lines(self):
        cfg = TriageConfig()
        findings = HighVolumeDetector(cfg).detect(_burst("1.2.3.4", "/", 200, 501, spacing_ms=500))
        assert len(findings[0].evidence) <= 10

    def test_config_threshold_respected(self):
        cfg = TriageConfig(high_volume_threshold_medium=200)
        # 110 < 200 → no finding with raised threshold
        findings = HighVolumeDetector(cfg).detect(_burst("1.2.3.4", "/", 200, 110))
        assert findings == []


class TestEndpointProbingDetector:
    def test_no_finding_below_threshold(self):
        cfg = TriageConfig()
        base = datetime(2024, 1, 10, 0, 0, 0)
        events = [
            _http_event("2.2.2.2", f"/p/{i}", 404, base + timedelta(seconds=i)) for i in range(10)
        ]
        assert EndpointProbingDetector(cfg).detect(events) == []

    def test_404_burst_medium(self):
        cfg = TriageConfig()
        base = datetime(2024, 1, 10, 0, 0, 0)
        # 25 × same path (no diversity) → MEDIUM 404 burst only
        events = [
            _http_event("2.2.2.2", "/path", 404, base + timedelta(seconds=i)) for i in range(25)
        ]
        findings = EndpointProbingDetector(cfg).detect(events)
        burst = [f for f in findings if "404" in f.description]
        assert len(burst) == 1
        assert burst[0].severity == Severity.MEDIUM

    def test_404_burst_high(self, probing_events):
        """60 unique 404 paths → HIGH burst (≥50) + MEDIUM diversity (≥30)."""
        cfg = TriageConfig()
        findings = EndpointProbingDetector(cfg).detect(probing_events)
        burst = [f for f in findings if "404" in f.description]
        assert len(burst) == 1
        assert burst[0].severity == Severity.HIGH

    def test_404_burst_critical(self):
        cfg = TriageConfig()
        base = datetime(2024, 1, 10, 0, 0, 0)
        # 105 × same path at 2 s apart → 210 s ≤ 10-min window → CRITICAL
        events = [
            _http_event("2.2.2.2", "/path", 404, base + timedelta(seconds=i * 2))
            for i in range(105)
        ]
        findings = EndpointProbingDetector(cfg).detect(events)
        burst = [f for f in findings if "404" in f.description]
        assert len(burst) == 1
        assert burst[0].severity == Severity.CRITICAL

    def test_path_diversity_medium(self):
        cfg = TriageConfig()
        base = datetime(2024, 1, 10, 0, 0, 0)
        # 35 unique paths, status 200 (no 404 burst) → diversity finding only
        events = [
            _http_event("2.2.2.2", f"/dir/{i}", 200, base + timedelta(seconds=i)) for i in range(35)
        ]
        findings = EndpointProbingDetector(cfg).detect(events)
        diversity = [f for f in findings if "unique paths" in f.description]
        assert len(diversity) == 1
        assert diversity[0].severity == Severity.MEDIUM

    def test_both_signals_fire(self, probing_events):
        cfg = TriageConfig()
        findings = EndpointProbingDetector(cfg).detect(probing_events)
        assert len(findings) == 2
        severities = {f.severity for f in findings}
        assert Severity.HIGH in severities
        assert Severity.MEDIUM in severities

    def test_source_ip_in_findings(self, probing_events):
        cfg = TriageConfig()
        findings = EndpointProbingDetector(cfg).detect(probing_events)
        assert all(f.source_ip == "198.51.100.20" for f in findings)

    def test_detector_name(self, probing_events):
        cfg = TriageConfig()
        findings = EndpointProbingDetector(cfg).detect(probing_events)
        assert all(f.detector_name == "EndpointProbingDetector" for f in findings)

    def test_recommendations_are_validation_first(self, probing_events):
        cfg = TriageConfig()
        findings = EndpointProbingDetector(cfg).detect(probing_events)
        joined = " ".join(f.recommendation for f in findings)
        assert "Block at WAF" not in joined
        assert "Validate" in joined or "Investigate" in joined
        assert "policy" in joined.lower()

    def test_events_outside_window_not_counted(self):
        """404s spaced 150 s apart should not reach threshold in 10-min window."""
        cfg = TriageConfig()
        base = datetime(2024, 1, 10, 0, 0, 0)
        # max in 600 s window at 150 s spacing = floor(600/150)+1 = 5 events
        events = [
            _http_event("2.2.2.2", f"/p/{i}", 404, base + timedelta(seconds=i * 150))
            for i in range(55)
        ]
        assert EndpointProbingDetector(cfg).detect(events) == []

    def test_no_diversity_below_threshold(self):
        cfg = TriageConfig()
        base = datetime(2024, 1, 10, 0, 0, 0)
        # 20 unique paths < 30 threshold → no diversity finding
        events = [
            _http_event("2.2.2.2", f"/p/{i}", 200, base + timedelta(seconds=i)) for i in range(20)
        ]
        assert EndpointProbingDetector(cfg).detect(events) == []

    def test_evidence_capped_at_ten_lines(self, probing_events):
        cfg = TriageConfig()
        findings = EndpointProbingDetector(cfg).detect(probing_events)
        assert all(len(f.evidence) <= 10 for f in findings)

    def test_config_window_respected(self):
        cfg = TriageConfig(endpoint_probing_window_minutes=1)
        base = datetime(2024, 1, 10, 0, 0, 0)
        # 55 events at 2 s spacing → max in 60 s = 31 events < 50 (HIGH threshold)
        events = [
            _http_event("2.2.2.2", "/path", 404, base + timedelta(seconds=i * 2)) for i in range(55)
        ]
        findings = EndpointProbingDetector(cfg).detect(events)
        burst = [f for f in findings if "404" in f.description]
        # With 1-min window, 31 events ≥ 20 (MEDIUM) but < 50 (HIGH)
        if burst:
            assert burst[0].severity == Severity.MEDIUM
