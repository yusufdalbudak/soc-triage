# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

---

## Project Scope

**SOC Log Triage CLI** — a purely defensive cybersecurity tool that parses security logs, detects suspicious patterns, and produces human-readable console summaries, machine-readable JSON reports, and offline HTML/JSON investigation reports.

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
- External enrichment APIs (GeoIP, VirusTotal, AbuseIPDB, etc.) in the default/MVP path

If a request would require adding any of the above, refuse and explain why.

---

## Supported Log Types

| Log type | Format | Parser module | Phase |
|---|---|---|---|
| Linux auth.log / sshd | Syslog-style text | `soc_triage/parsers/auth_log.py` | 1 — implemented |
| Nginx access log | Combined Log Format | `soc_triage/parsers/nginx.py` | 2 — implemented |

New log types are added by subclassing `soc_triage/parsers/base.py:LogParser`.

Sample logs for development and testing live under `data/sample_logs/` — do **not** reference paths outside this repository. Samples must use RFC 5737 documentation IPs only.

---

## Running the Tool

Install in editable mode first:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Analyse the bundled sample auth log (default thresholds):

```bash
soc-triage analyze --file data/sample_logs/auth.log.sample
```

Analyse the bundled sample Nginx log:

```bash
soc-triage analyze --log-type nginx --file data/sample_logs/nginx_access.log.sample
```

Produce offline investigation reports:

```bash
soc-triage investigate --file data/sample_logs/auth.log.sample --log-type auth --output-dir reports
```

Analyse with a YAML threshold override file:

```bash
soc-triage analyze --file data/sample_logs/auth.log.sample --config my_thresholds.yaml
```

`analyze` JSON reports are written to `reports/<YYYYMMDD_HHMMSS>_<log_type>.json`.
`investigate` writes `investigation-report.html` + `.json` (collision-safe; `--overwrite` optional).
The `reports/` directory is git-ignored.

---

## Testing

```bash
pytest
pytest -m slow   # optional wheel/venv package-data smoke test
```

Test fixtures (synthetic log samples) live in `tests/fixtures/`. All detectors must have deterministic tests against these fixtures — no real log files in the repo.

---

## Linting

```bash
ruff check .
ruff format .
```

---

## Directory Structure

```
soc-triage/
├── pyproject.toml
├── CLAUDE.md
├── README.md
├── SECURITY.md
├── data/sample_logs/
├── soc_triage/
│   ├── cli.py
│   ├── config.py
│   ├── config_loader.py
│   ├── models.py
│   ├── scoring/
│   │   ├── aggregate.py      # legacy analyze scoring (compat)
│   │   └── risk.py           # investigation 0–100 scoring
│   ├── enrichment/
│   │   ├── mitre.py
│   │   └── mitre_mappings.yaml
│   ├── parsers/
│   ├── detectors/
│   ├── reporters/            # analyze console + JSON
│   └── reporting/            # investigate sanitize/HTML/JSON
│       └── templates/investigation.html
├── tests/
└── reports/                  # git-ignored runtime output
```

---

## Architecture Notes

- **Data flow (analyze)**: log file → Parser → `list[LogEvent]` → Detectors → `list[Finding]` → legacy score → console/JSON
- **Data flow (investigate)**: same parse/detect → normalize → MITRE context → 0–100 risk → central redaction → HTML+JSON
- **`LogEvent` / `Finding` / `IPRiskScore`** remain the public analyze models; do not break them casually
- **Detectors are stateless**
- **`_build_pipeline`** in `cli.py` is the only log-type branch point for parser/detector selection
- **Thresholds** live in `config.py`; detectors must not hardcode numeric thresholds
- MITRE mappings require `mapping_type`, `confidence`, and `rationale`; never invent technique IDs

---

## Dependencies

Prefer the Python standard library.

**Documented exceptions (runtime):**

1. **Jinja2** — solely for offline investigation HTML rendering with autoescape enabled. Templates must remain package-controlled (`PackageLoader` / package data). Do not load user-supplied templates. Do not use `|safe` on untrusted log-derived fields. This is a narrow exception, not a general licence to add web-stack dependencies.
2. **PyYAML** — required to load packaged MITRE mappings and optional `--config` threshold files. If YAML cannot be imported, fail clearly (no silent fallback mappings).

Do not add further runtime dependencies without an explicit security and necessity review.

---

## Development Rules

- Work only inside this repository; never modify parent directories
- Keep `analyze` CLI, JSON schema, and baseline tests backward compatible unless intentionally versioning a break
- Every new detector requires at least one fixture-based pytest test
- Every new parser requires regex unit tests covering valid lines and malformed lines
- Severity levels are: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- All findings must include a `recommendation` field with a concrete hardening action
- Redaction must run in a central sanitization layer before both JSON and HTML writers
- Do not add features, abstractions, or helpers beyond what the current task requires
