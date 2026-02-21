# SOC Log Triage CLI

A defensive command-line tool for analysing Linux authentication logs (`auth.log` / sshd) and
Nginx access logs. Detects brute-force bursts, repeated authentication failures, invalid-user
probing, high-volume HTTP floods, and endpoint scanning — then produces console summaries and
structured JSON reports.

**This tool is passive and read-only. It performs no network activity and contains no offensive code.**

---

## Setup (macOS / Apple Silicon)

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install with dev + YAML config support
pip install -e ".[dev,config]"
```

## Run an Analysis

```bash
# Analyse the included sample auth log (default thresholds)
soc-triage analyze --file data/sample_logs/auth.log.sample

# Analyse the included sample Nginx log
soc-triage analyze --log-type nginx --file data/sample_logs/nginx_access.log.sample

# Override thresholds with a YAML config file
soc-triage analyze --file data/sample_logs/auth.log.sample --config my_thresholds.yaml

# Save the JSON report to a custom directory
soc-triage analyze --file data/sample_logs/auth.log.sample --output-dir /tmp/reports
```

## Configuration

Detection thresholds can be overridden at runtime with a YAML file passed to `--config`.
All keys are optional — omitted keys fall back to built-in defaults.

```yaml
# my_thresholds.yaml
brute_force_window_minutes: 5      # default: 10
brute_force_threshold_medium: 3    # default: 5
brute_force_threshold_high: 8      # default: 10
brute_force_threshold_critical: 15 # default: 20
repeated_auth_threshold: 8         # default: 10
invalid_user_threshold_medium: 2   # default: 3
invalid_user_threshold_high: 7     # default: 10
high_volume_threshold_medium: 50   # default: 100
endpoint_probing_404_threshold_high: 30  # default: 50
```

All values must be integers. Unknown keys and wrong types are rejected with a clear error message.

PyYAML is required only when `--config` is used:

```bash
pip install 'soc-triage[config]'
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

### Auth log (`--log-type auth`)

| Detector | Trigger | Severity |
|---|---|---|
| `BruteForceDetector` | ≥5 failed logins from same IP within 10 min | MEDIUM – CRITICAL |
| `RepeatedAuthDetector` | ≥10 total auth failures from same IP | MEDIUM – HIGH |
| `InvalidUserDetector` | Any attempt for a non-existent user | LOW – HIGH |

### Nginx access log (`--log-type nginx`)

| Detector | Trigger | Severity |
|---|---|---|
| `HighVolumeDetector` | ≥100 requests from same IP within 5 min | MEDIUM – CRITICAL |
| `EndpointProbingDetector` | ≥20 HTTP 404s from same IP within 10 min | MEDIUM – CRITICAL |
| `EndpointProbingDetector` | ≥30 unique paths from same IP within 10 min | MEDIUM |

## Output

Console output is printed to stdout with ANSI colour coding.

JSON reports are written to `reports/<YYYYMMDD_HHMMSS>_<log_type>.json` and follow this schema:

```json
{
  "meta":          { "run_timestamp", "log_file", "log_type", "total_events_parsed", "tool", "version" },
  "summary":       { "total_findings", "findings_by_severity", "ips_analysed" },
  "ip_risk_scores": [ { "ip", "score", "risk_label" } ],
  "findings":      [ { "severity", "detector", "source_ip", "description", "recommendation", "evidence" } ]
}
```

The `reports/` directory is git-ignored.
