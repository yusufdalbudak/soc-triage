"""Investigation reporting: normalization, sanitization, HTML/JSON writers."""

from soc_triage.reporting.investigation import (
    build_investigation_report,
    write_investigation_reports,
)

__all__ = ["build_investigation_report", "write_investigation_reports"]
