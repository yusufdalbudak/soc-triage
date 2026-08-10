"""End-to-end integration tests for the Nginx analysis pipeline."""

from soc_triage.config import TriageConfig
from soc_triage.detectors.endpoint_probing import EndpointProbingDetector
from soc_triage.detectors.high_volume import HighVolumeDetector
from soc_triage.models import Severity
from soc_triage.parsers.nginx import NginxParser
from soc_triage.scoring import score_findings


def _run_pipeline(sample_nginx_log):
    cfg = TriageConfig()
    events = list(NginxParser(sample_nginx_log).parse())
    detectors = [HighVolumeDetector(cfg), EndpointProbingDetector(cfg)]
    findings = []
    for d in detectors:
        findings.extend(d.detect(events))
    scores = score_findings(findings, cfg)
    return events, findings, scores


class TestNginxPipelineEventCounts:
    def test_total_events(self, sample_nginx_log):
        events, _, _ = _run_pipeline(sample_nginx_log)
        assert len(events) == 175

    def test_benign_ip_not_in_findings(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        assert not any(f.source_ip == "192.0.2.10" for f in findings)

    def test_probing_ip_in_findings(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        assert any(f.source_ip == "198.51.100.20" for f in findings)

    def test_high_volume_ip_in_findings(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        assert any(f.source_ip == "203.0.113.50" for f in findings)


class TestNginxPipelineFindings:
    def test_total_finding_count(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        # 198.51.100.20: HIGH (404 burst) + MEDIUM (path diversity)
        # 203.0.113.50:  MEDIUM (high volume)
        assert len(findings) == 3

    def test_probing_ip_has_high_finding(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        probing = [f for f in findings if f.source_ip == "198.51.100.20"]
        assert any(f.severity == Severity.HIGH for f in probing)

    def test_probing_ip_has_medium_finding(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        probing = [f for f in findings if f.source_ip == "198.51.100.20"]
        assert any(f.severity == Severity.MEDIUM for f in probing)

    def test_high_volume_ip_has_medium_finding(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        hv = [f for f in findings if f.source_ip == "203.0.113.50"]
        assert len(hv) == 1
        assert hv[0].severity == Severity.MEDIUM

    def test_probing_finding_detectors(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        probing = [f for f in findings if f.source_ip == "198.51.100.20"]
        assert all(f.detector_name == "EndpointProbingDetector" for f in probing)

    def test_high_volume_finding_detector(self, sample_nginx_log):
        _, findings, _ = _run_pipeline(sample_nginx_log)
        hv = [f for f in findings if f.source_ip == "203.0.113.50"]
        assert hv[0].detector_name == "HighVolumeDetector"


class TestNginxPipelineScoring:
    def test_two_ips_scored(self, sample_nginx_log):
        _, _, scores = _run_pipeline(sample_nginx_log)
        assert len(scores) == 2

    def test_probing_ip_scored_higher(self, sample_nginx_log):
        _, _, scores = _run_pipeline(sample_nginx_log)
        top = scores[0]
        assert top.ip == "198.51.100.20"

    def test_probing_ip_score_value(self, sample_nginx_log):
        """HIGH(7) + MEDIUM(3) = 10."""
        _, _, scores = _run_pipeline(sample_nginx_log)
        probing_score = next(s for s in scores if s.ip == "198.51.100.20")
        assert probing_score.score == 10

    def test_high_volume_ip_score_value(self, sample_nginx_log):
        """MEDIUM(3) = 3."""
        _, _, scores = _run_pipeline(sample_nginx_log)
        hv_score = next(s for s in scores if s.ip == "203.0.113.50")
        assert hv_score.score == 3

    def test_scores_sorted_descending(self, sample_nginx_log):
        _, _, scores = _run_pipeline(sample_nginx_log)
        assert scores[0].score >= scores[1].score
