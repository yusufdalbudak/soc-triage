"""Central redaction layer tests."""

from soc_triage.reporting.sanitize import redact_text, redact_value


def test_report_redacts_credentials():
    cases = [
        ("Authorization: Bearer super-secret-token", "super-secret-token"),
        ("Cookie: sessionid=abc123; theme=dark", "abc123"),
        ("Set-Cookie: token=xyz", "xyz"),
        ("password=hunter2", "hunter2"),
        ("passwd: hunter2", "hunter2"),
        ("access_token=aaaa", "aaaa"),
        ("api_key=bbbb", "bbbb"),
        ("apikey=cccc", "cccc"),
        ("secret=dddd", "dddd"),
        ("webhook_secret=eeee", "eeee"),
        ("GET /login?password=sekrit&user=admin HTTP/1.1", "sekrit"),
        ("https://example.test/callback?token=fffff&ok=1", "fffff"),
    ]
    for sample, secret in cases:
        redacted = redact_text(sample)
        assert secret not in redacted, sample
        assert "[REDACTED]" in redacted, sample


def test_redact_value_nested():
    data = {"a": ["token=abc", {"b": "api_key=zzz"}]}
    out = redact_value(data)
    assert "abc" not in str(out)
    assert "zzz" not in str(out)


def test_redaction_leaves_original_string_unchanged():
    original = "password=keep-original-object"
    redact_text(original)
    assert original == "password=keep-original-object"
