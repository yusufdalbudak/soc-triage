# SOC Log Triage CLI

A defensive command-line tool for analysing Linux authentication logs (`auth.log` / sshd).
Detects brute-force bursts, repeated authentication failures, and invalid-user probing —
then produces console summaries and structured JSON reports.

**This tool is passive and read-only. It performs no network activity and contains no offensive code.**

---

## Setup (macOS / Apple Silicon)

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install the package in editable mode with dev dependencies
pip install -e ".[dev]"
```

## Run an Analysis

```bash
# Analyse the included sample log
soc-triage analyze --file data/sample_logs/auth.log.sample

# Save the JSON report to a custom directory
soc-triage analyze --file data/sample_logs/auth.log.sample --output-dir /tmp/reports
```

## Development

```bash
# Run all tests
pytest

# Run a single test file
pytest tests/test_detectors.py

# Run a single test by name
pytest tests/test_detectors.py::TestBruteForceDetector::test_fires_on_burst

# Lint
ruff check .

# Format check
ruff format --check .
```

## Detection Rules

| Detector | Trigger | Severity |
|---|---|---|
| `BruteForceDetector` | ≥5 failed logins from same IP within 10 min | MEDIUM – CRITICAL |
| `RepeatedAuthDetector` | ≥10 total auth failures from same IP | MEDIUM – HIGH |
| `InvalidUserDetector` | Any attempt for a non-existent user | LOW – HIGH |

## Output

Console output is printed to stdout with ANSI colour coding.

JSON reports are written to `reports/<YYYYMMDD_HHMMSS>_auth.json` and follow this schema:

```json
{
  "meta":          { "run_timestamp", "log_file", "total_events_parsed", "tool", "version" },
  "summary":       { "total_findings", "findings_by_severity", "ips_analysed" },
  "ip_risk_scores": [ { "ip", "score", "risk_label" } ],
  "findings":      [ { "severity", "detector", "source_ip", "description", "recommendation", "evidence" } ]
}
```

The `reports/` directory is git-ignored.
