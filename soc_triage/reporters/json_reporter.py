import json
from datetime import datetime
from pathlib import Path

from soc_triage import __version__
from soc_triage.models import Finding, IPRiskScore


def write_json_report(
    findings: list[Finding],
    scores: list[IPRiskScore],
    log_file: Path,
    total_events: int,
    output_dir: Path = Path("reports"),
    log_type: str = "auth",
) -> Path:
    """Serialise findings and risk scores to a timestamped JSON file.

    The filename encodes the log type: <YYYYMMDD_HHMMSS>_<log_type>.json
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = output_dir / f"{timestamp}_{log_type}.json"

    severity_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[str(f.severity)] = severity_counts.get(str(f.severity), 0) + 1

    data = {
        "meta": {
            "run_timestamp": datetime.now().isoformat(),
            "log_file": str(log_file.resolve()),
            "log_type": log_type,
            "total_events_parsed": total_events,
            "tool": "soc-triage",
            "version": __version__,
        },
        "summary": {
            "total_findings": len(findings),
            "findings_by_severity": severity_counts,
            "ips_analysed": len(scores),
        },
        "ip_risk_scores": [
            {
                "ip": s.ip,
                "score": s.score,
                "risk_label": str(s.risk_label),
            }
            for s in scores
        ],
        "findings": [
            {
                "severity": str(f.severity),
                "detector": f.detector_name,
                "source_ip": f.source_ip,
                "description": f.description,
                "recommendation": f.recommendation,
                "evidence": f.evidence,
            }
            for f in findings
        ],
    }

    with open(output_path, "w") as fh:
        json.dump(data, fh, indent=2)

    return output_path
