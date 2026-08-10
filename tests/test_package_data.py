"""Verify packaged YAML/HTML assets are available after install."""

import subprocess
import sys
import venv
from importlib import resources
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_template_and_mapping_available_in_editable_install():
    mapping = resources.files("soc_triage").joinpath("enrichment", "mitre_mappings.yaml")
    template = resources.files("soc_triage").joinpath(
        "reporting", "templates", "investigation.html"
    )
    assert mapping.is_file()
    assert template.is_file()
    text = mapping.read_text(encoding="utf-8")
    assert "BruteForceDetector" in text
    assert "rationale" in text
    html = template.read_text(encoding="utf-8")
    assert "table-scroll" in html
    assert "Source Risk" in html
    assert "|safe" not in html


@pytest.mark.slow
def test_wheel_install_exposes_assets_and_investigate_cli(tmp_path):
    """Build a wheel, install into a clean venv, smoke-test investigate."""
    dist = tmp_path / "dist"
    venv_dir = tmp_path / "venv"
    dist.mkdir()
    build = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(dist), str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    wheels = list(dist.glob("soc_triage-*.whl"))
    assert wheels, "wheel was not built"

    builder = venv.EnvBuilder(with_pip=True)
    builder.create(venv_dir)
    pip = venv_dir / ("Scripts" if sys.platform == "win32" else "bin") / "pip"
    python = venv_dir / ("Scripts" if sys.platform == "win32" else "bin") / "python"
    install = subprocess.run(
        [str(pip), "install", str(wheels[0])],
        capture_output=True,
        text=True,
        check=False,
    )
    assert install.returncode == 0, install.stderr

    probe = subprocess.run(
        [
            str(python),
            "-c",
            (
                "from importlib import resources;"
                "m=resources.files('soc_triage').joinpath('enrichment','mitre_mappings.yaml');"
                "t=resources.files('soc_triage').joinpath('reporting','templates','investigation.html');"
                "assert m.is_file() and t.is_file();"
                "html=t.read_text(encoding='utf-8');"
                "assert 'table-scroll' in html and 'Source Risk' in html and '|safe' not in html;"
                "print('assets-ok')"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert "assets-ok" in probe.stdout

    out = tmp_path / "reports"
    sample = ROOT / "data" / "sample_logs" / "auth.log.sample"
    cli = subprocess.run(
        [
            str(python),
            "-m",
            "soc_triage.cli",
            "investigate",
            "--file",
            str(sample),
            "--log-type",
            "auth",
            "--output-dir",
            str(out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli.returncode == 0, cli.stderr
    assert (out / "investigation-report.html").exists()
    assert (out / "investigation-report.json").exists()
