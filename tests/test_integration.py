"""End-to-end pipeline tests using the synthetic sample log fixture.

Expected fixture data (tests/fixtures/auth.log.sample):
  - 198.51.100.50   : 15 FAILED_PASSWORD events spread over 8 hours
  - 203.0.113.5    : 12 INVALID_USER events within 6 minutes
  - 192.0.2.100 : 25 FAILED_PASSWORD events within ~2.5 minutes (brute force)
  - 192.0.2.5      : 2  FAILED_PASSWORD events (benign — below all thresholds)
  Total parsed    : 54 events  (2 "Accepted" lines are not parsed)

Expected detections:
  BruteForceDetector   → 192.0.2.100  (CRITICAL, 25 in window)
  RepeatedAuthDetector → 192.0.2.100  (HIGH,   25 ≥ 20)
                       → 198.51.100.50    (MEDIUM, 15 ≥ 10 < 20)
                       → 203.0.113.5     (MEDIUM, 12 ≥ 10 < 20)
  InvalidUserDetector  → 203.0.113.5     (HIGH,   12 ≥ 10)
  Total findings       : 5
"""

import json
from pathlib import Path

from soc_triage.config import TriageConfig
from soc_triage.detectors.brute_force import BruteForceDetector
from soc_triage.detectors.invalid_user import InvalidUserDetector
from soc_triage.detectors.repeated_auth import RepeatedAuthDetector
from soc_triage.parsers.auth_log import AuthLogParser
from soc_triage.reporters.json_reporter import write_json_report
from soc_triage.scoring import score_findings

_VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _run(log_file: Path, output_dir: Path) -> tuple[dict, int]:
    """Run the full pipeline and return (parsed_json, total_events)."""
    config = TriageConfig()
    events = list(AuthLogParser(log_file).parse())

    findings = []
    for detector in [
        BruteForceDetector(config),
        RepeatedAuthDetector(config),
        InvalidUserDetector(config),
    ]:
        findings.extend(detector.detect(events))

    scores = score_findings(findings, config)
    path = write_json_report(findings, scores, log_file, len(events), output_dir)

    with open(path) as fh:
        return json.load(fh), len(events)


class TestParsing:
    def test_total_events_parsed(self, sample_auth_log, tmp_path):
        _, total = _run(sample_auth_log, tmp_path)
        assert total == 54

    def test_report_file_is_created(self, sample_auth_log, tmp_path):
        config = TriageConfig()
        events = list(AuthLogParser(sample_auth_log).parse())
        findings = []
        for d in [
            BruteForceDetector(config),
            RepeatedAuthDetector(config),
            InvalidUserDetector(config),
        ]:
            findings.extend(d.detect(events))
        path = write_json_report(
            findings, score_findings(findings, config), sample_auth_log, len(events), tmp_path
        )
        assert path.exists()
        assert path.suffix == ".json"


class TestDetections:
    def test_at_least_five_findings(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        assert data["summary"]["total_findings"] >= 5

    def test_three_ips_flagged(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        assert data["summary"]["ips_analysed"] == 3

    def test_benign_ip_not_flagged(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        flagged = {s["ip"] for s in data["ip_risk_scores"]}
        assert "192.0.2.5" not in flagged

    def test_brute_force_ip_is_top_scored(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        assert data["ip_risk_scores"][0]["ip"] == "192.0.2.100"

    def test_brute_force_ip_risk_label_high_or_critical(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        top = next(s for s in data["ip_risk_scores"] if s["ip"] == "192.0.2.100")
        assert top["risk_label"] in ("HIGH", "CRITICAL")

    def test_invalid_user_ip_is_flagged(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        flagged = {s["ip"] for s in data["ip_risk_scores"]}
        assert "203.0.113.5" in flagged

    def test_slow_spray_ip_is_flagged(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        flagged = {s["ip"] for s in data["ip_risk_scores"]}
        assert "198.51.100.50" in flagged


class TestJsonSchema:
    def test_top_level_keys_present(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        assert {"meta", "summary", "ip_risk_scores", "findings"} <= data.keys()

    def test_meta_contains_log_file_path(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        assert "auth.log.sample" in data["meta"]["log_file"]

    def test_meta_total_events_matches(self, sample_auth_log, tmp_path):
        data, total = _run(sample_auth_log, tmp_path)
        assert data["meta"]["total_events_parsed"] == total

    def test_each_finding_has_required_fields(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        required = {
            "severity",
            "detector",
            "source_ip",
            "description",
            "recommendation",
            "evidence",
        }
        for finding in data["findings"]:
            assert required <= finding.keys(), f"Missing fields in: {finding}"

    def test_all_finding_severities_are_valid(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        for finding in data["findings"]:
            assert finding["severity"] in _VALID_SEVERITIES

    def test_all_score_risk_labels_are_valid(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        for score in data["ip_risk_scores"]:
            assert score["risk_label"] in _VALID_SEVERITIES

    def test_ip_risk_scores_sorted_descending(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        scores_list = [s["score"] for s in data["ip_risk_scores"]]
        assert scores_list == sorted(scores_list, reverse=True)

    def test_evidence_is_list(self, sample_auth_log, tmp_path):
        data, _ = _run(sample_auth_log, tmp_path)
        for finding in data["findings"]:
            assert isinstance(finding["evidence"], list)
