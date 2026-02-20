from soc_triage.models import Finding, IPRiskScore, Severity

_COLOR = {
    Severity.LOW: "\033[94m",  # blue
    Severity.MEDIUM: "\033[93m",  # yellow
    Severity.HIGH: "\033[91m",  # red
    Severity.CRITICAL: "\033[95m",  # magenta
}
_BOLD = "\033[1m"
_RESET = "\033[0m"


def _c(severity: Severity, text: str) -> str:
    return f"{_COLOR[severity]}{text}{_RESET}"


def print_summary(
    findings: list[Finding],
    scores: list[IPRiskScore],
    total_events: int,
    report_path: str,
) -> None:
    width = 52
    print(f"\n{_BOLD}{'=' * width}{_RESET}")
    print(f"{_BOLD}  SOC Log Triage — Analysis Report{_RESET}")
    print(f"{_BOLD}{'=' * width}{_RESET}")
    print(f"  Events parsed : {total_events}")
    print(f"  Total findings: {len(findings)}")
    print(f"  IPs flagged   : {len(scores)}")
    print(f"  Report saved  : {report_path}")

    print(f"\n{_BOLD}  Findings by Severity:{_RESET}")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        count = sum(1 for f in findings if f.severity == sev)
        bar = "█" * count
        print(f"    {_c(sev, f'{sev:<8}')}  {count:>3}  {bar}")

    print(f"\n{_BOLD}  Top Riskiest IPs:{_RESET}")
    if not scores:
        print("    (none detected)")
    for rank, score in enumerate(scores[:5], start=1):
        print(
            f"    {rank}. {_c(score.risk_label, f'{score.ip:<18}')}"
            f"  score={score.score:<4} [{score.risk_label}]"
        )

    print(f"\n{_BOLD}{'=' * width}{_RESET}\n")
