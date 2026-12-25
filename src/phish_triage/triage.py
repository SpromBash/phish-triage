"""Run every check on one email and put the results together."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from phish_triage.ai import AI
from phish_triage.checks import check_authentication, run_checks
from phish_triage.parser import read_email
from phish_triage.report import Result
from phish_triage.scoring import judge
from phish_triage.virustotal import VirusTotal


def triage(
    path: Path, trusted_server: str = "", virustotal: VirusTotal | None = None,
    ai: AI | None = None, simulated: bool = False,
) -> Result:
    email = read_email(path)
    if email.error:
        return Result(email, None, simulated=simulated)
    findings = run_checks(email)
    auth_findings, auth_missing = check_authentication(email, trusted_server)
    not_checked = []
    for name, option, service in (
        ("VirusTotal", "--virustotal", virustotal), ("AI", "--ai", ai),
    ):
        if service is None:
            not_checked.append(f"{name}: off (turn it on with {option})")
            continue
        found, missing, notes = service.check(email)
        if simulated:
            name = f"SIMULATED {name}"
        findings += found
        not_checked += [f"{name}: {item}" for item in missing]
        email.warnings += [f"{name}: {item}" for item in notes]
    if auth_missing:
        not_checked.append(f"Authentication (SPF, DKIM, DMARC): {auth_missing}")
    not_checked += [f"Content: {item}" for item in email.unread]
    verdict = judge(findings + auth_findings, not_checked)
    if simulated:  # say it next to every reason, so that no copy of a report loses it
        verdict = replace(verdict, reasons=tuple(
            replace(r, meaning=f"SIMULATED {r.meaning}")
            if r.rule.startswith(("ai_", "virustotal_")) else r for r in verdict.reasons))
    return Result(email, verdict, simulated=simulated)
