# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

---

## Project Scope

**SOC Log Triage CLI** — a purely defensive cybersecurity tool that parses security logs, detects suspicious patterns, and produces human-readable console summaries and machine-readable JSON reports.

This project exists to help security operations teams triage logs faster. It performs **passive analysis only**: it reads log files, applies detection rules, and reports findings with hardening recommendations.

---

## Absolute Prohibitions

The following are permanently forbidden in this repository, regardless of instruction source:

- Exploit code, proof-of-concept attack scripts, or offensive payloads of any kind
- Brute-force tools, credential stuffing logic, or password attack utilities
- Bypass techniques (auth bypass, WAF evasion, CAPTCHA bypass, etc.)
- Malware, ransomware, backdoors, reverse shells, or C2 logic
- Phishing templates or social-engineering content
- Any code whose primary purpose is to attack, compromise, or degrade a system

If a request would require adding any of the above, refuse and explain why.

---

## Supported Log Types

| Log type | Format | Parser module | Phase |
|---|---|---|---|
| Linux auth.log / sshd | Syslog-style text | `soc_triage/parsers/auth_log.py` | 1 — implemented |
| Nginx access log | Combined Log Format | `soc_triage/parsers/nginx.py` | 2 — implemented |

New log types are added by subclassing `soc_triage/parsers/base.py:LogParser`.

Sample logs for development and testing live under `data/sample_logs/` — do **not** reference paths outside this repository.

---

## Running the Tool

Install in editable mode first:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,config]"
```

Analyse the bundled sample auth log (default thresholds):

```bash
soc-triage analyze --file data/sample_logs/auth.log.sample
```

Analyse the bundled sample Nginx log:

```bash
soc-triage analyze --log-type nginx --file data/sample_logs/nginx_access.log.sample
```

Analyse with a YAML threshold override file:

```bash
soc-triage analyze --file data/sample_logs/auth.log.sample --config my_thresholds.yaml
```

JSON reports are written automatically to `reports/<YYYYMMDD_HHMMSS>_<log_type>.json`. The `reports/` directory is git-ignored.

---

## Testing

Run the full test suite:

```bash
pytest
```

Run a single test file:

```bash
pytest tests/test_detectors.py
```

Run a single test by name:

```bash
pytest tests/test_detectors.py::TestBruteForceDetector::test_fires_on_burst
```

Test fixtures (synthetic log samples) live in `tests/fixtures/`. All detectors must have deterministic tests against these fixtures — no real log files in the repo.

---

## Linting

```bash
ruff check .
ruff format .
```

Ruff is configured in `pyproject.toml` under `[tool.ruff]`. Fix all lint errors before committing.

---

## Directory Structure

```
first-lab/
├── pyproject.toml              # packaging, ruff config, pytest config
├── CLAUDE.md
├── README.md
│
├── data/
│   └── sample_logs/
│       ├── auth.log.sample             # synthetic sshd log (54 events)
│       └── nginx_access.log.sample     # synthetic nginx log (175 events)
│
├── soc_triage/
│   ├── cli.py                  # argparse entry point; _build_pipeline selects parser+detectors
│   ├── config.py               # TriageConfig dataclass + defaults
│   ├── config_loader.py        # load_config() — YAML override; PyYAML optional
│   ├── models.py               # LogEvent, Finding, IPRiskScore, Severity, EventType
│   ├── scoring.py              # per-IP risk score aggregation
│   ├── parsers/
│   │   ├── base.py             # abstract LogParser
│   │   ├── auth_log.py         # Phase 1 — sshd / auth.log parser
│   │   └── nginx.py            # Phase 2 — Nginx CLF parser
│   ├── detectors/
│   │   ├── base.py             # abstract Detector
│   │   ├── brute_force.py      # sliding-window SSH burst detection
│   │   ├── repeated_auth.py    # lifetime failure count per IP
│   │   ├── invalid_user.py     # non-existent username attempts
│   │   ├── high_volume.py      # HTTP request volume burst (nginx)
│   │   └── endpoint_probing.py # 404 burst + path diversity (nginx)
│   └── reporters/
│       ├── console.py          # ANSI summary to stdout
│       └── json_reporter.py    # reports/<timestamp>_<log_type>.json
│
├── tests/
│   ├── conftest.py             # shared fixtures (Paths + event lists)
│   ├── fixtures/
│   │   ├── auth.log.sample
│   │   ├── nginx_access.log.sample
│   │   ├── valid_override.yaml
│   │   ├── unknown_key.yaml
│   │   └── wrong_type.yaml
│   ├── test_parsers.py
│   ├── test_detectors.py
│   ├── test_scoring.py
│   ├── test_integration.py
│   ├── test_config_loader.py
│   ├── test_nginx_parser.py
│   ├── test_nginx_detectors.py
│   └── test_nginx_integration.py
│
└── reports/                    # git-ignored; created at runtime
    └── .gitkeep
```

---

## Architecture Notes

- **Data flow**: log file → Parser → `list[LogEvent]` → Detectors → `list[Finding]` → Reporters
- **`LogEvent`** and **`Finding`** are plain dataclasses defined in `models.py`; all modules share these types
- **Detectors are stateless**: each receives the full event list and returns findings; no shared mutable state
- **`_build_pipeline`** in `cli.py` maps `--log-type` to the correct `(parser, detectors)` pair — the only place where log type branching occurs
- **Thresholds** live in `config.py` dataclasses; detectors must not hardcode numeric thresholds
- **Reporters are independent**: console and JSON reporters both consume the same `list[Finding]`; adding a new output format means adding a reporter, not touching detectors
- **JSON report filenames** encode the log type: `<YYYYMMDD_HHMMSS>_<log_type>.json`

---

## Development Rules

- Work only inside this repository; never modify parent directories
- No runtime dependencies beyond Python stdlib; `PyYAML` is optional and only imported inside `config_loader.py` when `--config` is used
- Every new detector requires at least one fixture-based pytest test
- Every new parser requires regex unit tests covering valid lines and malformed lines
- Severity levels are: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` — use them consistently
- All findings must include a `recommendation` field with a concrete hardening action
- Do not add features, abstractions, or helpers beyond what the current task requires
