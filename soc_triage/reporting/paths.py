"""Safe output path resolution for investigation reports."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


class OutputPathError(ValueError):
    """Raised when an output path is unsafe or would overwrite unexpectedly."""


def _ensure_within_directory(candidate: Path, directory: Path) -> Path:
    """Resolve *candidate* and ensure it stays under *directory*."""
    resolved_dir = directory.resolve()
    resolved_candidate = candidate.resolve()
    try:
        resolved_candidate.relative_to(resolved_dir)
    except ValueError as exc:
        raise OutputPathError(
            f"Refusing to write outside output directory: {resolved_candidate}"
        ) from exc
    return resolved_candidate


def resolve_report_paths(
    output_dir: Path,
    *,
    overwrite: bool = False,
    now: datetime | None = None,
    html_name: str = "investigation-report.html",
    json_name: str = "investigation-report.json",
) -> tuple[Path, Path]:
    """Return collision-safe HTML/JSON paths inside *output_dir*.

    Uses preferred filenames when available. On collision without ``overwrite``,
    appends a UTC timestamp derived from *now* (injectable for tests).
    """
    if ".." in Path(html_name).parts or ".." in Path(json_name).parts:
        raise OutputPathError("Report filenames must not contain path traversal components")
    if Path(html_name).is_absolute() or Path(json_name).is_absolute():
        raise OutputPathError("Report filenames must be relative")

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    resolved_dir = output_dir.resolve()

    html_path = _ensure_within_directory(resolved_dir / html_name, resolved_dir)
    json_path = _ensure_within_directory(resolved_dir / json_name, resolved_dir)

    collision = (html_path.exists() or json_path.exists()) and not overwrite
    if collision:
        clock = now or datetime.now(timezone.utc)
        if clock.tzinfo is None:
            clock = clock.replace(tzinfo=timezone.utc)
        stamp = clock.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        stem_html = Path(html_name).stem
        stem_json = Path(json_name).stem
        html_path = _ensure_within_directory(
            resolved_dir / f"{stem_html}_{stamp}.html", resolved_dir
        )
        json_path = _ensure_within_directory(
            resolved_dir / f"{stem_json}_{stamp}.json", resolved_dir
        )
        # Extremely unlikely second collision with injectable clock in tests.
        if (html_path.exists() or json_path.exists()) and not overwrite:
            raise OutputPathError(
                f"Report files already exist and overwrite is disabled: "
                f"{html_path.name}, {json_path.name}"
            )

    if not overwrite:
        if html_path.exists() or json_path.exists():
            raise OutputPathError(
                "Report files already exist; re-run with --overwrite or choose another --output-dir"
            )

    return html_path, json_path
