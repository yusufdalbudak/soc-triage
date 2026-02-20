"""Tests for soc_triage/config_loader.py — YAML config loading and validation."""

from pathlib import Path

import pytest

from soc_triage.config import TriageConfig
from soc_triage.config_loader import ConfigError, load_config

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# Valid overrides
# ---------------------------------------------------------------------------


def test_valid_override_changes_specified_field():
    config = load_config(FIXTURES / "valid_override.yaml")
    assert config.brute_force_threshold_medium == 3


def test_valid_override_second_field_changed():
    config = load_config(FIXTURES / "valid_override.yaml")
    assert config.repeated_auth_threshold == 5


def test_valid_override_unaffected_fields_keep_defaults():
    config = load_config(FIXTURES / "valid_override.yaml")
    defaults = TriageConfig()
    assert config.brute_force_window_minutes == defaults.brute_force_window_minutes
    assert config.brute_force_threshold_high == defaults.brute_force_threshold_high
    assert config.score_weight_critical == defaults.score_weight_critical


def test_partial_override_leaves_other_fields_at_defaults(tmp_path):
    f = tmp_path / "partial.yaml"
    f.write_text("repeated_auth_threshold: 20\n")
    config = load_config(f)
    assert config.repeated_auth_threshold == 20
    assert config.brute_force_window_minutes == TriageConfig().brute_force_window_minutes


# ---------------------------------------------------------------------------
# Empty / null document
# ---------------------------------------------------------------------------


def test_empty_file_returns_default_triageconfig(tmp_path):
    f = tmp_path / "empty.yaml"
    f.write_text("")
    assert load_config(f) == TriageConfig()


def test_yaml_null_document_returns_default_triageconfig(tmp_path):
    f = tmp_path / "null.yaml"
    f.write_text("null\n")
    assert load_config(f) == TriageConfig()


# ---------------------------------------------------------------------------
# Unknown keys
# ---------------------------------------------------------------------------


def test_unknown_key_raises_config_error():
    with pytest.raises(ConfigError, match="unknown config key"):
        load_config(FIXTURES / "unknown_key.yaml")


def test_unknown_key_named_in_error_message():
    with pytest.raises(ConfigError, match="nonexistent_key"):
        load_config(FIXTURES / "unknown_key.yaml")


def test_multiple_unknown_keys_all_listed(tmp_path):
    f = tmp_path / "multi.yaml"
    f.write_text("bad_alpha: 1\nbad_beta: 2\n")
    with pytest.raises(ConfigError) as exc_info:
        load_config(f)
    msg = str(exc_info.value)
    assert "bad_alpha" in msg
    assert "bad_beta" in msg


# ---------------------------------------------------------------------------
# Wrong types
# ---------------------------------------------------------------------------


def test_wrong_type_raises_config_error():
    with pytest.raises(ConfigError, match="expected int"):
        load_config(FIXTURES / "wrong_type.yaml")


def test_wrong_type_error_includes_key_name():
    with pytest.raises(ConfigError, match="brute_force_window_minutes"):
        load_config(FIXTURES / "wrong_type.yaml")


def test_wrong_type_error_includes_received_type():
    with pytest.raises(ConfigError, match="str"):
        load_config(FIXTURES / "wrong_type.yaml")


def test_float_value_rejected(tmp_path):
    f = tmp_path / "float.yaml"
    f.write_text("brute_force_window_minutes: 3.5\n")
    with pytest.raises(ConfigError, match="expected int"):
        load_config(f)


# ---------------------------------------------------------------------------
# Bool explicitly rejected
# ---------------------------------------------------------------------------


def test_bool_true_rejected(tmp_path):
    f = tmp_path / "bool.yaml"
    f.write_text("brute_force_window_minutes: true\n")
    with pytest.raises(ConfigError, match="bool"):
        load_config(f)


def test_bool_false_rejected(tmp_path):
    f = tmp_path / "bool.yaml"
    f.write_text("repeated_auth_threshold: false\n")
    with pytest.raises(ConfigError, match="bool"):
        load_config(f)


# ---------------------------------------------------------------------------
# Non-dict top-level value
# ---------------------------------------------------------------------------


def test_list_document_raises_config_error(tmp_path):
    f = tmp_path / "list.yaml"
    f.write_text("- item1\n- item2\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(f)


def test_scalar_document_raises_config_error(tmp_path):
    f = tmp_path / "scalar.yaml"
    f.write_text("42\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(f)


# ---------------------------------------------------------------------------
# Missing file
# ---------------------------------------------------------------------------


def test_missing_file_raises_file_not_found():
    with pytest.raises(FileNotFoundError):
        load_config(Path("/nonexistent/path/config.yaml"))


# ---------------------------------------------------------------------------
# Phase 1 parity — no --config means default TriageConfig unchanged
# ---------------------------------------------------------------------------


def test_default_triageconfig_unchanged():
    """Baseline: TriageConfig() defaults are unaffected by Phase 2A."""
    cfg = TriageConfig()
    assert cfg.brute_force_window_minutes == 10
    assert cfg.brute_force_threshold_medium == 5
    assert cfg.brute_force_threshold_high == 10
    assert cfg.brute_force_threshold_critical == 20
    assert cfg.repeated_auth_threshold == 10
    assert cfg.invalid_user_threshold_medium == 3
    assert cfg.invalid_user_threshold_high == 10
    assert cfg.score_weight_low == 1
    assert cfg.score_weight_medium == 3
    assert cfg.score_weight_high == 7
    assert cfg.score_weight_critical == 15
    assert cfg.risk_label_medium_min == 5
    assert cfg.risk_label_high_min == 15
    assert cfg.risk_label_critical_min == 30
