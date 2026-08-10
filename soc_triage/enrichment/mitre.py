"""Load and apply MITRE ATT&CK analytical mappings from package YAML data."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from soc_triage.models import Finding, MitreMapping

_PACKAGE = "soc_triage"
_MAPPING_RESOURCE = "enrichment/mitre_mappings.yaml"

_INSTALL_HINT = (
    "PyYAML is required to load MITRE mappings for `investigate`. "
    "Install runtime dependencies with: pip install 'soc-triage'"
)


class MitreConfigError(ValueError):
    """Raised when MITRE mapping configuration cannot be loaded or validated."""


def mapping_resource_path() -> Path:
    """Return the filesystem path to the packaged MITRE mapping YAML."""
    root = resources.files(_PACKAGE)
    return Path(str(root.joinpath("enrichment", "mitre_mappings.yaml")))


def _require_yaml():
    try:
        import yaml
    except ImportError as exc:
        raise MitreConfigError(_INSTALL_HINT) from exc
    return yaml


def _validate_entry(key: str, entry: dict[str, Any]) -> MitreMapping:
    required = ("mapping_type", "confidence", "rationale")
    missing = [field for field in required if field not in entry or entry[field] in (None, "")]
    if missing:
        raise MitreConfigError(
            f"MITRE mapping '{key}' missing required field(s): {', '.join(missing)}"
        )

    mapping_type = str(entry["mapping_type"])
    confidence = str(entry["confidence"])
    rationale = str(entry["rationale"]).strip()
    if not rationale:
        raise MitreConfigError(f"MITRE mapping '{key}' has empty rationale")

    technique_id = entry.get("technique_id")
    technique_name = entry.get("technique_name")
    tactic = entry.get("tactic")

    # Do not invent IDs: null stays null; non-null must look like Txxxx(.xxx)
    if technique_id is not None:
        technique_id = str(technique_id)
        if not technique_id.startswith("T"):
            raise MitreConfigError(
                f"MITRE mapping '{key}' has invalid technique_id: {technique_id!r}"
            )

    return MitreMapping(
        detection_key=key,
        technique_id=technique_id,
        technique_name=None if technique_name is None else str(technique_name),
        tactic=None if tactic is None else str(tactic),
        mapping_type=mapping_type,
        confidence=confidence,
        rationale=rationale,
    )


@lru_cache(maxsize=1)
def load_mitre_mappings() -> dict[str, MitreMapping]:
    """Load packaged MITRE mappings. Raises MitreConfigError on failure."""
    yaml = _require_yaml()
    try:
        raw_text = (
            resources.files(_PACKAGE)
            .joinpath("enrichment", "mitre_mappings.yaml")
            .read_text(encoding="utf-8")
        )
    except (FileNotFoundError, ModuleNotFoundError, TypeError) as exc:
        raise MitreConfigError(
            f"Packaged MITRE mapping file not found ({_MAPPING_RESOURCE}). "
            "The package may be installed without package data."
        ) from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise MitreConfigError(f"Failed to parse MITRE mappings YAML: {exc}") from exc

    if not isinstance(data, dict) or "detections" not in data:
        raise MitreConfigError("MITRE mappings YAML must contain a top-level 'detections' mapping")

    detections = data["detections"]
    if not isinstance(detections, dict):
        raise MitreConfigError("'detections' must be a mapping of detector name → entry")

    return {key: _validate_entry(key, value) for key, value in detections.items()}


def map_finding(finding: Finding, mappings: dict[str, MitreMapping] | None = None) -> MitreMapping:
    """Return MITRE context for a finding; unknown detectors get an explicit unknown mapping."""
    table = mappings if mappings is not None else load_mitre_mappings()
    if finding.detector_name in table:
        return table[finding.detector_name]
    return MitreMapping(
        detection_key=finding.detector_name,
        technique_id=None,
        technique_name=None,
        tactic=None,
        mapping_type="contextual_candidate",
        confidence="low",
        rationale=(
            "No curated MITRE ATT&CK mapping is defined for this detection. "
            "No technique ID was invented."
        ),
    )
