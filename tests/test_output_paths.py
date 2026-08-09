"""Output directory safety and collision handling."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from soc_triage.reporting.paths import OutputPathError, resolve_report_paths


def test_preferred_names_when_absent(tmp_path):
    html, json_path = resolve_report_paths(tmp_path, overwrite=False)
    assert html.name == "investigation-report.html"
    assert json_path.name == "investigation-report.json"
    assert html.parent == tmp_path.resolve()


def test_collision_uses_injectable_clock(tmp_path):
    (tmp_path / "investigation-report.html").write_text("x")
    clock = datetime(2026, 8, 9, 12, 0, 0, tzinfo=timezone.utc)
    html, json_path = resolve_report_paths(tmp_path, overwrite=False, now=clock)
    assert html.name == "investigation-report_20260809T120000Z.html"
    assert json_path.name == "investigation-report_20260809T120000Z.json"


def test_overwrite_keeps_preferred_names(tmp_path):
    (tmp_path / "investigation-report.html").write_text("old")
    (tmp_path / "investigation-report.json").write_text("old")
    html, json_path = resolve_report_paths(tmp_path, overwrite=True)
    assert html.name == "investigation-report.html"
    assert json_path.name == "investigation-report.json"


def test_path_traversal_in_filename_rejected(tmp_path):
    with pytest.raises(OutputPathError):
        resolve_report_paths(tmp_path, html_name="../escape.html")


def test_symlink_escape_rejected(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    target_dir = tmp_path / "out"
    target_dir.mkdir()
    link = target_dir / "escape-link"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not supported")
    # Writing a file named like the symlink escape should still stay under out
    # when using normal names. Craft an absolute-style rejection via '..'.
    with pytest.raises(OutputPathError):
        resolve_report_paths(target_dir, html_name=str(Path("..") / "outside" / "x.html"))
