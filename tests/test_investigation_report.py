"""Investigation HTML/JSON report generation and security tests."""

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from soc_triage.config import TriageConfig
from soc_triage.detectors.brute_force import BruteForceDetector
from soc_triage.detectors.invalid_user import InvalidUserDetector
from soc_triage.detectors.repeated_auth import RepeatedAuthDetector
from soc_triage.models import EventType, Finding, LogEvent, ParserWarning, Severity
from soc_triage.parsers.auth_log import AuthLogParser
from soc_triage.reporting.investigation import (
    build_investigation_report,
    render_html_report,
    run_investigation,
    write_investigation_reports,
)


def _pipeline(sample_auth_log: Path):
    cfg = TriageConfig()
    parser = AuthLogParser(sample_auth_log)
    events = list(parser.parse())
    findings = []
    for detector in (
        BruteForceDetector(cfg),
        RepeatedAuthDetector(cfg),
        InvalidUserDetector(cfg),
    ):
        findings.extend(detector.detect(events))
    return cfg, events, findings, parser.warnings


def test_json_report_is_valid(sample_auth_log, tmp_path):
    cfg, events, findings, warnings = _pipeline(sample_auth_log)
    report, html_path, json_path = run_investigation(
        log_file=sample_auth_log,
        log_type="auth",
        events=events,
        findings=findings,
        warnings=warnings,
        config=cfg,
        output_dir=tmp_path,
        overwrite=True,
        now=datetime(2026, 8, 10, 0, 0, 0, tzinfo=timezone.utc),
    )
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["schema_version"] == "1.0"
    for key in (
        "meta",
        "summary",
        "risk_entities",
        "timeline",
        "findings",
        "mitre_context",
        "parser_warnings",
        "limitations",
    ):
        assert key in loaded
    assert html_path.exists()
    assert report["meta"]["offline"] is True


def test_json_report_omits_absolute_local_paths(sample_auth_log, tmp_path):
    cfg, events, findings, warnings = _pipeline(sample_auth_log)
    _, _, json_path = run_investigation(
        log_file=sample_auth_log,
        log_type="auth",
        events=events,
        findings=findings,
        warnings=warnings,
        config=cfg,
        output_dir=tmp_path,
        overwrite=True,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    text = json_path.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["meta"]["log_file"] == sample_auth_log.name
    assert "/" not in data["meta"]["log_file"]
    assert "\\" not in data["meta"]["log_file"]
    assert str(sample_auth_log.resolve()) not in text
    assert "/Users/" not in text
    assert "/home/" not in text
    assert re.search(r"/private/var/|/private/tmp/", text) is None


def test_html_report_omits_absolute_local_paths(sample_auth_log, tmp_path):
    cfg, events, findings, warnings = _pipeline(sample_auth_log)
    _, html_path, _ = run_investigation(
        log_file=sample_auth_log,
        log_type="auth",
        events=events,
        findings=findings,
        warnings=warnings,
        config=cfg,
        output_dir=tmp_path,
        overwrite=True,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    text = html_path.read_text(encoding="utf-8")
    assert sample_auth_log.name in text
    assert str(sample_auth_log.resolve()) not in text
    assert "/Users/" not in text
    assert "/home/" not in text


def test_log_file_meta_is_basename_only(tmp_path):
    log = tmp_path / "nested" / "auth.log.sample"
    log.parent.mkdir(parents=True)
    log.write_text(
        "Jan 15 03:22:01 server sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n"
    )
    report = build_investigation_report(
        log_file=log,
        log_type="auth",
        events=[],
        findings=[],
        warnings=[],
        config=TriageConfig(),
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    assert report["meta"]["log_file"] == "auth.log.sample"
    assert report["meta"]["log_file"] == log.name


def test_log_file_sha256_is_deterministic_and_correct(tmp_path):
    log = tmp_path / "sample.log"
    payload = b"synthetic-log-bytes-for-hash\n"
    log.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    report_a = build_investigation_report(
        log_file=log,
        log_type="auth",
        events=[],
        findings=[],
        warnings=[],
        config=TriageConfig(),
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    report_b = build_investigation_report(
        log_file=log,
        log_type="auth",
        events=[],
        findings=[],
        warnings=[],
        config=TriageConfig(),
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    assert report_a["meta"]["log_file_sha256"] == expected
    assert report_b["meta"]["log_file_sha256"] == expected
    assert report_a["meta"]["log_file_size_bytes"] == len(payload)


def test_empty_log_generates_valid_report(tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("")
    report, html_path, json_path = run_investigation(
        log_file=log,
        log_type="auth",
        events=[],
        findings=[],
        warnings=[],
        config=TriageConfig(),
        output_dir=tmp_path / "out",
        overwrite=True,
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    assert report["summary"]["total_findings"] == 0
    assert json.loads(json_path.read_text())["schema_version"] == "1.0"
    assert "Executive Summary" in html_path.read_text(encoding="utf-8")


def test_html_escapes_untrusted_log_content(tmp_path):
    malicious_user = "<script>alert(1)</script>"
    malicious_path = '"><img onerror=alert(1) src=x>'
    events = [
        LogEvent(
            timestamp=datetime(2024, 1, 15, 4, 15, 0),
            source_ip="192.0.2.88",
            username=malicious_user,
            event_type=EventType.FAILED_PASSWORD,
            raw_line=f"Failed password for {malicious_user} from 192.0.2.88",
            line_number=1,
            service="sshd",
        ),
        LogEvent(
            timestamp=datetime(2024, 1, 15, 4, 15, 1),
            source_ip="192.0.2.88",
            username="-",
            event_type=EventType.HTTP_REQUEST,
            raw_line="x",
            method="GET",
            path=malicious_path,
            status_code=404,
            line_number=2,
            service="nginx",
        ),
    ]
    findings = [
        Finding(
            severity=Severity.HIGH,
            detector_name="BruteForceDetector",
            source_ip="192.0.2.88",
            description=f"payload {malicious_user}",
            evidence=[f"<svg onload=alert(1)>{malicious_user}"],
            recommendation="inspect",
        )
    ]
    report = build_investigation_report(
        log_file=tmp_path / "x.log",
        log_type="auth",
        events=events,
        findings=findings,
        warnings=[ParserWarning(line_number=9, reason=f"bad {malicious_user}")],
        config=TriageConfig(investigation_timeline_limit=50),
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    # Ensure source file exists for resolve()
    (tmp_path / "x.log").write_text("x")
    html = render_html_report(report)
    # Executable/raw tags must not appear; escaped text content is expected.
    assert "<script>alert(1)</script>" not in html
    assert "<img onerror=" not in html
    assert "<svg onload=" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img" in html
    assert "&lt;svg" in html


def test_timeline_ordering_and_null_timestamps_last():
    events = [
        LogEvent(
            timestamp=None,
            source_ip="192.0.2.2",
            username="a",
            event_type=EventType.FAILED_PASSWORD,
            raw_line="x",
            line_number=2,
        ),
        LogEvent(
            timestamp=datetime(2024, 1, 15, 1, 0, 0),
            source_ip="192.0.2.1",
            username="b",
            event_type=EventType.FAILED_PASSWORD,
            raw_line="x",
            line_number=1,
        ),
        LogEvent(
            timestamp=datetime(2024, 1, 15, 2, 0, 0),
            source_ip="192.0.2.3",
            username="c",
            event_type=EventType.FAILED_PASSWORD,
            raw_line="x",
            line_number=3,
        ),
    ]
    report = build_investigation_report(
        log_file=Path("dummy"),
        log_type="auth",
        events=events,
        findings=[],
        warnings=[],
        config=TriageConfig(),
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    stamps = [row["timestamp"] for row in report["timeline"]]
    assert stamps[0] is not None
    assert stamps[1] is not None
    assert stamps[-1] is None


def test_timeline_limit_reported(tmp_path):
    events = [
        LogEvent(
            timestamp=datetime(2024, 1, 15, 0, 0, i % 60),
            source_ip="192.0.2.1",
            username="u",
            event_type=EventType.FAILED_PASSWORD,
            raw_line="x",
            line_number=i + 1,
        )
        for i in range(10)
    ]
    cfg = TriageConfig(investigation_timeline_limit=3)
    report = build_investigation_report(
        log_file=tmp_path / "t.log",
        log_type="auth",
        events=events,
        findings=[],
        warnings=[],
        config=cfg,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    (tmp_path / "t.log").write_text("x")
    assert report["summary"]["timeline_truncated"] is True
    assert report["summary"]["timeline_events_included"] == 3
    assert report["summary"]["timeline_limit"] == 3


def test_mitre_disclaimer_present(sample_auth_log, tmp_path):
    cfg, events, findings, warnings = _pipeline(sample_auth_log)
    report, html_path, _ = run_investigation(
        log_file=sample_auth_log,
        log_type="auth",
        events=events,
        findings=findings,
        warnings=warnings,
        config=cfg,
        output_dir=tmp_path,
        overwrite=True,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    assert "not proof of attacker intent" in report["mitre_disclaimer"].lower()
    assert "not proof of attacker intent" in html_path.read_text(encoding="utf-8").lower()


def test_no_silent_overwrite(tmp_path):
    cfg = TriageConfig()
    report = build_investigation_report(
        log_file=tmp_path / "a.log",
        log_type="auth",
        events=[],
        findings=[],
        warnings=[],
        config=cfg,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    (tmp_path / "a.log").write_text("")
    write_investigation_reports(
        report, tmp_path, overwrite=True, now=datetime(2026, 8, 10, tzinfo=timezone.utc)
    )
    # Second write without overwrite should use timestamped names, not clobber.
    html2, json2 = write_investigation_reports(
        report,
        tmp_path,
        overwrite=False,
        now=datetime(2026, 8, 10, 1, 0, 0, tzinfo=timezone.utc),
    )
    assert html2.name != "investigation-report.html"
    assert (tmp_path / "investigation-report.html").read_text(encoding="utf-8")
    assert html2.exists() and json2.exists()


def test_html_includes_responsive_table_scroll_wrappers(sample_auth_log, tmp_path):
    cfg, events, findings, warnings = _pipeline(sample_auth_log)
    _, html_path, _ = run_investigation(
        log_file=sample_auth_log,
        log_type="auth",
        events=events,
        findings=findings,
        warnings=warnings,
        config=cfg,
        output_dir=tmp_path,
        overwrite=True,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    html = html_path.read_text(encoding="utf-8")
    assert 'class="table-scroll"' in html
    assert "overflow-x: auto" in html
    assert 'class="cell-ip"' in html
    assert 'class="cell-wrap"' in html
    assert 'class="cell-detector"' in html
    assert html.count('class="table-scroll"') >= 5


def test_timeline_column_labelled_source_risk_not_event_severity(tmp_path):
    """Timeline severity is highest finding severity for the source IP."""
    events = [
        LogEvent(
            timestamp=datetime(2024, 1, 15, 1, 0, 0),
            source_ip="192.0.2.10",
            username="root",
            event_type=EventType.FAILED_PASSWORD,
            raw_line="x",
            line_number=1,
        ),
        LogEvent(
            timestamp=datetime(2024, 1, 15, 1, 0, 1),
            source_ip="192.0.2.99",
            username="nobody",
            event_type=EventType.FAILED_PASSWORD,
            raw_line="y",
            line_number=2,
        ),
    ]
    findings = [
        Finding(
            severity=Severity.CRITICAL,
            detector_name="BruteForceDetector",
            source_ip="192.0.2.10",
            description="burst",
            evidence=["x"],
            recommendation="Validate the source before acting.",
        )
    ]
    (tmp_path / "t.log").write_text("x\n")
    report = build_investigation_report(
        log_file=tmp_path / "t.log",
        log_type="auth",
        events=events,
        findings=findings,
        warnings=[],
        config=TriageConfig(),
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    by_ip = {row["source_ip"]: row["severity"] for row in report["timeline"]}
    assert by_ip["192.0.2.10"] == "CRITICAL"
    assert by_ip["192.0.2.99"] == "INFO"

    html = render_html_report(report)
    assert "<th>Source Risk</th>" in html
    assert 'data-label="Source Risk"' in html
    assert "highest finding severity associated with that source IP" in html
    # Findings / severity-distribution tables may still say Severity; timeline must not.
    timeline_section = html.split("3. Incident Timeline", 1)[1].split(
        "4. Severity Distribution", 1
    )[0]
    assert "<th>Source Risk</th>" in timeline_section
    assert "<th>Severity</th>" not in timeline_section
    assert "Source Risk" in timeline_section


def test_defensive_guidance_requires_analyst_validation(sample_auth_log):
    cfg, events, findings, _warnings = _pipeline(sample_auth_log)
    assert findings, "sample auth log should produce findings"
    joined = " ".join(f.recommendation for f in findings)
    assert "Block this IP immediately" not in joined
    assert "Validate" in joined or "validating" in joined.lower()
    # Concrete hardening still allowed, but not as unconditional first-step orders.
    for finding in findings:
        assert finding.recommendation.strip()
        assert "immediately" not in finding.recommendation.lower()


def test_html_report_uses_validation_first_guidance(sample_auth_log, tmp_path):
    cfg, events, findings, warnings = _pipeline(sample_auth_log)
    report, html_path, json_path = run_investigation(
        log_file=sample_auth_log,
        log_type="auth",
        events=events,
        findings=findings,
        warnings=warnings,
        config=cfg,
        output_dir=tmp_path,
        overwrite=True,
        now=datetime(2026, 8, 10, tzinfo=timezone.utc),
    )
    html = html_path.read_text(encoding="utf-8")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert "Block this IP immediately" not in html
    assert "Block this IP immediately" not in json.dumps(data)
    assert any(
        "Validate" in action or "validat" in action.lower()
        for action in report["recommended_actions"]
    )
    assert data["schema_version"] == "1.0"
    assert data["meta"]["version"] == "0.3.1"
