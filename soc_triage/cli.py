import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from soc_triage.config import TriageConfig
from soc_triage.config_loader import ConfigError, load_config
from soc_triage.detectors.base import Detector
from soc_triage.detectors.brute_force import BruteForceDetector
from soc_triage.detectors.endpoint_probing import EndpointProbingDetector
from soc_triage.detectors.high_volume import HighVolumeDetector
from soc_triage.detectors.invalid_user import InvalidUserDetector
from soc_triage.detectors.repeated_auth import RepeatedAuthDetector
from soc_triage.enrichment.mitre import MitreConfigError
from soc_triage.parsers.auth_log import AuthLogParser
from soc_triage.parsers.base import LogParser
from soc_triage.parsers.nginx import NginxParser
from soc_triage.reporters.console import print_summary
from soc_triage.reporters.json_reporter import write_json_report
from soc_triage.reporting.investigation import run_investigation
from soc_triage.reporting.paths import OutputPathError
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


def _load_runtime_config(config_path: str | None) -> TriageConfig | int:
    if config_path is None:
        return TriageConfig()
    try:
        return load_config(Path(config_path))
    except FileNotFoundError:
        print(f"Error: config file not found: {config_path}", file=sys.stderr)
        return 1
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 1


def cmd_analyze(args: argparse.Namespace) -> int:
    log_file = Path(args.file)
    if not log_file.exists():
        print(f"Error: file not found: {log_file}", file=sys.stderr)
        return 1

    config = _load_runtime_config(args.config)
    if isinstance(config, int):
        return config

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


def cmd_investigate(args: argparse.Namespace) -> int:
    log_file = Path(args.file)
    if not log_file.exists():
        print(f"Error: file not found: {log_file}", file=sys.stderr)
        return 1

    config = _load_runtime_config(args.config)
    if isinstance(config, int):
        return config

    parser, detectors = _build_pipeline(args.log_type, log_file, config)
    events = list(parser.parse())
    warnings = list(parser.warnings)

    findings: list = []
    for detector in detectors:
        findings.extend(detector.detect(events))

    try:
        report, html_path, json_path = run_investigation(
            log_file=log_file,
            log_type=args.log_type,
            events=events,
            findings=findings,
            warnings=warnings,
            config=config,
            output_dir=Path(args.output_dir),
            overwrite=args.overwrite,
            now=datetime.now(timezone.utc),
        )
    except OutputPathError as exc:
        print(f"Output error: {exc}", file=sys.stderr)
        return 2
    except MitreConfigError as exc:
        print(f"MITRE mapping error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error writing report: {exc}", file=sys.stderr)
        return 1

    print("Investigation report written:")
    print(f"  HTML: {html_path}")
    print(f"  JSON: {json_path}")
    print(
        f"  Findings: {report['summary']['total_findings']} | "
        f"Suspicious IPs: {report['summary']['suspicious_entities']}"
    )
    return 0


def _add_common_analyze_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--file", required=True, help="Path to the log file")
    subparser.add_argument(
        "--log-type",
        default="auth",
        choices=["auth", "nginx"],
        help="Log format type (default: auth)",
    )
    subparser.add_argument(
        "--output-dir",
        default="reports",
        help="Directory for reports (default: reports/)",
    )
    subparser.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Optional YAML file to override detection thresholds",
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="soc-triage",
        description="SOC Log Triage CLI — defensive log analysis tool",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="Analyse a log file")
    _add_common_analyze_args(analyze)

    investigate = subparsers.add_parser(
        "investigate",
        help="Produce offline HTML/JSON investigation reports",
    )
    _add_common_analyze_args(investigate)
    investigate.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Overwrite existing investigation-report files (default: false)",
    )

    args = parser.parse_args()
    if args.command == "analyze":
        sys.exit(cmd_analyze(args))
    if args.command == "investigate":
        sys.exit(cmd_investigate(args))


if __name__ == "__main__":
    main()
