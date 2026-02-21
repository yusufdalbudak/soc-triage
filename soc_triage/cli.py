import argparse
import sys
from pathlib import Path

from soc_triage.config import TriageConfig
from soc_triage.config_loader import ConfigError, load_config
from soc_triage.detectors.base import Detector
from soc_triage.detectors.brute_force import BruteForceDetector
from soc_triage.detectors.endpoint_probing import EndpointProbingDetector
from soc_triage.detectors.high_volume import HighVolumeDetector
from soc_triage.detectors.invalid_user import InvalidUserDetector
from soc_triage.detectors.repeated_auth import RepeatedAuthDetector
from soc_triage.parsers.auth_log import AuthLogParser
from soc_triage.parsers.base import LogParser
from soc_triage.parsers.nginx import NginxParser
from soc_triage.reporters.console import print_summary
from soc_triage.reporters.json_reporter import write_json_report
from soc_triage.scoring import score_findings


def _build_pipeline(
    log_type: str, log_file: Path, config: TriageConfig
) -> tuple[LogParser, list[Detector]]:
    """Return (parser, detectors) for the given log type."""
    if log_type == "nginx":
        return NginxParser(log_file), [
            HighVolumeDetector(config),
            EndpointProbingDetector(config),
        ]
    # default: auth
    return AuthLogParser(log_file), [
        BruteForceDetector(config),
        RepeatedAuthDetector(config),
        InvalidUserDetector(config),
    ]


def cmd_analyze(args: argparse.Namespace) -> int:
    log_file = Path(args.file)
    if not log_file.exists():
        print(f"Error: file not found: {log_file}", file=sys.stderr)
        return 1

    if args.config is not None:
        try:
            config = load_config(Path(args.config))
        except FileNotFoundError:
            print(f"Error: config file not found: {args.config}", file=sys.stderr)
            return 1
        except ConfigError as exc:
            print(f"Config error: {exc}", file=sys.stderr)
            return 1
    else:
        config = TriageConfig()

    parser, detectors = _build_pipeline(args.log_type, log_file, config)
    events = list(parser.parse())

    findings: list = []
    for detector in detectors:
        findings.extend(detector.detect(events))

    scores = score_findings(findings, config)
    report_path = write_json_report(
        findings, scores, log_file, len(events), Path(args.output_dir), args.log_type
    )
    print_summary(findings, scores, len(events), str(report_path))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="soc-triage",
        description="SOC Log Triage CLI — defensive log analysis tool",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="Analyse a log file")
    analyze.add_argument("--file", required=True, help="Path to the log file")
    analyze.add_argument(
        "--log-type",
        default="auth",
        choices=["auth", "nginx"],
        help="Log format type (default: auth)",
    )
    analyze.add_argument(
        "--output-dir",
        default="reports",
        help="Directory for JSON reports (default: reports/)",
    )
    analyze.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Optional YAML file to override detection thresholds",
    )

    args = parser.parse_args()
    if args.command == "analyze":
        sys.exit(cmd_analyze(args))


if __name__ == "__main__":
    main()
