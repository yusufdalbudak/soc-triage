"""Load and validate a YAML configuration file into a TriageConfig instance."""

import typing
from pathlib import Path

from soc_triage.config import TriageConfig

_INSTALL_HINT = "PyYAML is required for --config. Install it with: pip install 'soc-triage[config]'"

# Valid field names mapped to their expected types, derived once from TriageConfig.
_KNOWN_FIELDS: dict[str, type] = typing.get_type_hints(TriageConfig)


class ConfigError(ValueError):
    """Raised when a config file cannot be loaded or fails validation."""


def load_config(path: Path) -> TriageConfig:
    """Parse *path* as YAML and return a validated TriageConfig.

    Raises:
        FileNotFoundError: if *path* does not exist (propagates from read_text).
        ConfigError: if PyYAML is absent, YAML is malformed, the top-level
            value is not a dict, any key is unknown, or any value has the
            wrong type.
    """
    try:
        import yaml
    except ImportError as exc:
        raise ConfigError(_INSTALL_HINT) from exc

    content = path.read_text()  # FileNotFoundError propagates to caller

    try:
        raw = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: failed to parse YAML: {exc}") from exc

    # Empty / null document — treat as no overrides
    if raw is None:
        raw = {}

    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: config must be a YAML mapping, got {type(raw).__name__}")

    # Report all unknown keys at once
    unknown = sorted(set(raw) - set(_KNOWN_FIELDS))
    if unknown:
        valid = ", ".join(sorted(_KNOWN_FIELDS))
        raise ConfigError(
            f"{path}: unknown config key(s): {', '.join(unknown)}.\nValid keys: {valid}"
        )

    # Type validation — all TriageConfig fields are int.
    # bool is a subclass of int in Python and must be rejected explicitly.
    errors: list[str] = []
    for key, value in raw.items():
        if isinstance(value, bool):
            errors.append(f"  '{key}': expected int, got bool ({value!r})")
        elif not isinstance(value, int):
            errors.append(f"  '{key}': expected int, got {type(value).__name__} ({value!r})")
    if errors:
        raise ConfigError(f"{path}: type error(s) in config:\n" + "\n".join(errors))

    return TriageConfig(**raw)
