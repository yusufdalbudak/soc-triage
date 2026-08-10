"""MITRE ATT&CK mapping tests — analytical context, not proof."""

from soc_triage.enrichment.mitre import load_mitre_mappings, map_finding, mapping_resource_path
from soc_triage.models import Finding, Severity


def _f(detector: str) -> Finding:
    return Finding(
        severity=Severity.HIGH,
        detector_name=detector,
        source_ip="192.0.2.100",
        description="x",
        evidence=[],
        recommendation="y",
    )


def test_brute_force_maps_to_password_guessing():
    mapping = map_finding(_f("BruteForceDetector"))
    assert mapping.technique_id == "T1110.001"
    assert mapping.technique_name == "Password Guessing"
    assert mapping.mapping_type == "direct"
    assert mapping.confidence == "high"
    assert mapping.rationale


def test_uncertain_mapping_is_not_presented_as_fact():
    mapping = map_finding(_f("InvalidUserDetector"))
    assert mapping.mapping_type == "contextual_candidate"
    assert mapping.confidence in {"low", "medium"}
    assert mapping.technique_id is None  # do not assert T1087 as fact


def test_high_volume_not_mapped_as_dos():
    mapping = map_finding(_f("HighVolumeDetector"))
    assert mapping.mapping_type == "contextual_candidate"
    assert mapping.technique_id is None
    assert mapping.confidence == "low"
    assert "does not establish" in mapping.rationale.lower()


def test_endpoint_probing_is_contextual_candidate():
    mapping = map_finding(_f("EndpointProbingDetector"))
    assert mapping.technique_id == "T1595.002"
    assert mapping.mapping_type == "contextual_candidate"
    assert mapping.confidence in {"low", "medium"}
    assert mapping.rationale


def test_unknown_detection_mapping():
    mapping = map_finding(_f("TotallyUnknownDetector"))
    assert mapping.technique_id is None
    assert mapping.mapping_type == "contextual_candidate"
    assert "No technique ID was invented" in mapping.rationale


def test_all_mappings_have_required_fields():
    table = load_mitre_mappings()
    for key, entry in table.items():
        assert entry.mapping_type
        assert entry.confidence
        assert entry.rationale.strip()
        assert entry.detection_key == key


def test_mapping_file_is_packaged():
    path = mapping_resource_path()
    assert path.exists()
    assert path.name == "mitre_mappings.yaml"
