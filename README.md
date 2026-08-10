# soc-triage

Linux authentication and Nginx access logs → explainable risk scores, MITRE ATT&CK–contextual findings, incident timelines, and offline HTML/JSON investigation reports.

**Defensive and read-only.** Parses local log files only. No network activity, no enrichment APIs, no offensive capability, and no SIEM replacement claims.

Sample logs in this repository are **fully synthetic** and use RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

---

## 30-second summary

`soc-triage` helps SOC analysts triage auth/sshd and Nginx access logs faster:

1. Parse and normalize events
2. Run deterministic detectors
3. Score suspicious source IPs with an explainable 0–100 breakdown (`investigate`)
4. Attach curated MITRE ATT&CK **analytical context** (confidence + rationale)
5. Emit console/`analyze` JSON or full offline investigation HTML+JSON

This is **not** black-box AI, not proof of compromise, and not a substitute for human investigation.

---

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Runtime dependencies:

| Package | Why |
|---|---|
| **Jinja2** | Offline HTML investigation reports with autoescape (documented exception to the historical stdlib-only preference) |
| **PyYAML** | Threshold overrides (`--config`) and packaged MITRE mapping YAML |

---

## Quick start

### Classic triage (`analyze`)

```bash
soc-triage analyze --file data/sample_logs/auth.log.sample
soc-triage analyze --log-type nginx --file data/sample_logs/nginx_access.log.sample
```

JSON: `reports/<YYYYMMDD_HHMMSS>_<log_type>.json` (git-ignored).

### Investigation reports (`investigate`)

```bash
soc-triage investigate \
  --file data/sample_logs/auth.log.sample \
  --log-type auth \
  --output-dir reports

soc-triage investigate \
  --file data/sample_logs/nginx_access.log.sample \
  --log-type nginx \
  --output-dir reports
```

Produces (collision-safe; use `--overwrite` to replace):

```text
reports/
├── investigation-report.html
└── investigation-report.json
```

If those names already exist and `--overwrite` is not set, UTC-timestamped filenames are used instead.

---

## Output

### HTML investigation report (offline)

Opens without CDN/JS/font downloads. Wide tables use an accessible horizontal scroll region so IPs, detector names, and MITRE badges stay readable on narrow viewports. Sections include executive summary, metadata, timeline (Source Risk = highest finding severity for that IP), severity distribution, suspicious IPs, findings, MITRE context, evidence, recommendations, parser warnings, limitations, and disclaimer.

### JSON investigation schema (`schema_version: "1.0"`)

```json
{
  "schema_version": "1.0",
  "meta": {},
  "summary": {},
  "risk_entities": [],
  "timeline": [],
  "findings": [],
  "mitre_context": [],
  "parser_warnings": [],
  "limitations": []
}
```

## Investigation Report Preview

![SOC investigation report preview](docs/assets/investigation-report-preview.png)

Preview generated from the synthetic auth sample using the live `investigate` pipeline (RFC 5737 documentation IPs; `log_file` metadata is basename-only). Runtime `reports/` output remains git-ignored.

---

## Risk scoring methodology (`investigate`)

Per suspicious source IP, a **0–100** score is computed from capped components:

- highest finding severity
- event frequency
- distinct account targeting
- detection diversity
- short-window burst intensity

Labels: `0–24` low · `25–49` medium · `50–74` high · `75–100` critical.

Scores are **triage prioritisation aids**, not a probability of maliciousness, and always require analyst validation. Breakdown totals match the reported score.

The legacy `analyze` command keeps its original unbounded weighted scoring for backward compatibility.

---

## MITRE ATT&CK methodology

Mappings live in packaged YAML: `soc_triage/enrichment/mitre_mappings.yaml`.

Each mapping requires `mapping_type`, `confidence`, and `rationale`.

- SSH password bursts → `T1110.001` (direct / high or medium)
- Invalid-user probes → **contextual candidate** (no automatic T1087 assertion)
- Endpoint scanning → `T1595.002` as **contextual candidate**
- High HTTP volume → **not** mapped to T1498

Reports state: *MITRE ATT&CK mapping is analytical context, not proof of attacker intent.*

---

## Security and ethical boundaries

- Passive / read-only / local / offline by default
- No GeoIP, VirusTotal, AbuseIPDB, or other enrichment services
- Central redaction before JSON **and** HTML (Authorization/Bearer, Cookie, password/token/api_key/secret, query-string credentials)
- Jinja2 autoescape enabled; templates are package-controlled only
- Output paths cannot escape `--output-dir`; no silent overwrite without `--overwrite`
- See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance

---

## Known limitations / false positives

- Detectors use thresholds; noisy environments will produce false positives
- Auth syslog timestamps are year-less; reporting treats naive stamps as UTC
- Parser coverage is not exhaustive for every distro/PAM/nginx variant
- MITRE mappings are curated heuristics, not forensic proof
- Timeline HTML may truncate large inputs (limit shown in the report)

---

## Detection rules

### Auth (`--log-type auth`)

| Detector | Trigger | Severity |
|---|---|---|
| `BruteForceDetector` | ≥5 failed logins from same IP within 10 min | MEDIUM – CRITICAL |
| `RepeatedAuthDetector` | ≥10 total auth failures from same IP | MEDIUM – HIGH |
| `InvalidUserDetector` | Attempts for non-existent users | LOW – HIGH |

### Nginx (`--log-type nginx`)

| Detector | Trigger | Severity |
|---|---|---|
| `HighVolumeDetector` | ≥100 requests from same IP within 5 min | MEDIUM – CRITICAL |
| `EndpointProbingDetector` | ≥20 HTTP 404s and/or ≥30 unique paths in window | MEDIUM – CRITICAL |

---

## Configuration

Optional YAML threshold overrides (`--config`). Unknown keys / wrong types are rejected.

```bash
soc-triage analyze --file data/sample_logs/auth.log.sample --config my_thresholds.yaml
```

---

## Development

```bash
pytest -q
pytest -q -m slow          # optional wheel install smoke test
ruff check .
ruff format --check .
python -m pip check
```

---

## Architecture

```text
log file → Parser (+ optional warnings/line metadata)
        → Detectors → Findings
        → analyze: legacy score + console/JSON
        → investigate: normalize → MITRE context → 0–100 risk
                     → redact → HTML + JSON reports
```

Key packages:

- `soc_triage/parsers/` — auth + nginx
- `soc_triage/detectors/` — rule engines
- `soc_triage/scoring/` — legacy aggregate + investigation risk
- `soc_triage/enrichment/` — MITRE YAML loader
- `soc_triage/reporting/` — sanitize, paths, investigation writers/templates

---

## Roadmap

- Additional log sources (e.g. sudo, cloud trail exports) as parsers only
- Optional local-only allow/deny list annotations
- Deterministic demo HTML fixture under `docs/demo/`
- Broader ATT&CK coverage with explicit confidence discipline

---

## License / ownership

Maintained by Yusuf Dalbudak. Defensive use only.
