# Security Policy

## Scope

`soc-triage` is a **defensive, read-only** local analysis tool. It must not
perform network enrichment, exploitation, or active blocking.

## Reporting a vulnerability

If you believe you have found a security vulnerability in this project:

1. **Do not** open a public GitHub issue that includes exploit details, sample
   payloads that harm third parties, or real customer log data.
2. Contact the repository owner privately (GitHub security advisory or a
   private channel to the maintainer).
3. Include a clear description, impact assessment, and steps to reproduce using
   **synthetic** data only (RFC 5737 documentation IP addresses preferred).

Please allow reasonable time for assessment before any public disclosure.

## Handling sensitive logs

- Never commit real production logs, credentials, tokens, cookies, or personal data.
- Generated investigation reports under `reports/` are git-ignored by default.
- Treat all log-derived fields as untrusted input in HTML/JSON reports.
