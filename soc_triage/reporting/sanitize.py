"""Central credential/session redaction applied before JSON and HTML reports.

Operates on in-memory report strings only — never modifies input log files.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_REDACTED = "[REDACTED]"

# Header / key=value style secrets in free text.
_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*)(bearer\s+)?([^\s\"']+)")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
_COOKIE_RE = re.compile(r"(?i)\b((?:set-)?cookie\s*[:=]\s*)([^\n\r\"]+)")
_KV_SECRET_RE = re.compile(
    r"(?i)\b("
    r"password|passwd|pwd|"
    r"token|access_token|refresh_token|id_token|"
    r"api[_-]?key|apikey|"
    r"secret|client_secret|webhook_secret|"
    r"authorization"
    r")\b(\s*[:=]\s*)([^\s&\"']+)"
)

_QUERY_SECRET_KEYS = {
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "secret",
    "client_secret",
    "webhook_secret",
    "authorization",
    "auth",
    "key",
}


def redact_text(value: str) -> str:
    """Redact credential-like material from a single string."""
    if not value:
        return value

    text = _redact_query_strings(value)
    text = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2) or ''}{_REDACTED}", text)
    text = _BEARER_RE.sub(rf"\1{_REDACTED}", text)
    text = _COOKIE_RE.sub(rf"\1{_REDACTED}", text)
    text = _KV_SECRET_RE.sub(rf"\1\2{_REDACTED}", text)
    return text


def _redact_query_strings(text: str) -> str:
    """Redact sensitive query parameters in URL-looking substrings."""

    def _replace_url(match: re.Match[str]) -> str:
        url = match.group(0)
        parts = urlsplit(url)
        if not parts.query:
            return url
        pairs = []
        changed = False
        for key, val in parse_qsl(parts.query, keep_blank_values=True):
            if key.lower() in _QUERY_SECRET_KEYS:
                pairs.append((key, _REDACTED))
                changed = True
            else:
                pairs.append((key, val))
        if not changed:
            return url
        return urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment)
        )

    # Match absolute or path-relative URLs that include a query string.
    return re.sub(r"(?:https?://[^\s\"']+|[^\s\"']+\?[^\s\"']+)", _replace_url, text)


def redact_value(value: Any) -> Any:
    """Recursively redact strings inside nested JSON-compatible structures."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items()}
    return value
