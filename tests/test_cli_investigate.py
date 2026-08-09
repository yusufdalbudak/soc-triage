"""CLI investigate command exit codes and smoke behaviour."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "data" / "sample_logs" / "auth.log.sample"
NGINX = ROOT / "data" / "sample_logs" / "nginx_access.log.sample"


def _run(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "soc_triage.cli", *args],
        cwd=cwd or ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_investigate_auth_exit_zero(tmp_path):
    result = _run(
        [
            "investigate",
            "--file",
            str(AUTH),
            "--log-type",
            "auth",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "investigation-report.html").exists()
    assert (tmp_path / "investigation-report.json").exists()
    data = json.loads((tmp_path / "investigation-report.json").read_text())
    assert data["summary"]["total_findings"] >= 1


def test_investigate_nginx_exit_zero(tmp_path):
    result = _run(
        [
            "investigate",
            "--file",
            str(NGINX),
            "--log-type",
            "nginx",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "investigation-report.json").exists()


def test_investigate_missing_file_exit_one(tmp_path):
    result = _run(
        [
            "investigate",
            "--file",
            str(tmp_path / "missing.log"),
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert result.returncode == 1


def test_analyze_still_works(tmp_path):
    result = _run(
        [
            "analyze",
            "--file",
            str(AUTH),
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert result.returncode == 0, result.stderr
    assert list(tmp_path.glob("*_auth.json"))


def test_ipv6_auth_line_parsed(tmp_path):
    from soc_triage.models import EventType
    from soc_triage.parsers.auth_log import AuthLogParser

    log = tmp_path / "v6.log"
    log.write_text(
        "Jan 15 03:22:01 server sshd[1]: Failed password for root from 2001:db8::1 port 1234 ssh2\n"
    )
    events = list(AuthLogParser(log).parse())
    assert len(events) == 1
    assert events[0].source_ip == "2001:db8::1"
    assert events[0].event_type == EventType.FAILED_PASSWORD
    assert events[0].line_number == 1


@pytest.mark.parametrize("bad", ["this is not a log line\n", "garbage!!!\n"])
def test_malformed_auth_produces_warning(tmp_path, bad):
    from soc_triage.parsers.auth_log import AuthLogParser

    log = tmp_path / "bad.log"
    log.write_text(bad)
    parser = AuthLogParser(log)
    assert list(parser.parse()) == []
    assert parser.warnings
