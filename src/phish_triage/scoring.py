"""Weights, thresholds and verdict. Everything that decides the result is on this page."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from phish_triage.checks import Finding

# rule: (points, what it means). Each rule counts once, however many times it appears.
# There are no negative points: nothing an attacker writes can lower the score.
RULES: dict[str, tuple[int, str]] = {
    "dmarc_fail": (25, "DMARC failed: the visible sender is not authenticated"),
    "spf_dkim_fail": (10, "SPF or DKIM failed"),
    "display_name": (20, "Sender name does not match its domain"),
    "reply_to": (15, "Replies go to another domain"),
    "return_path": (5, "Return-Path uses another domain"),
    "link_mismatch": (25, "Link shows one domain and goes to another"),
    "lookalike": (25, "Domain resembles a known brand"),
    "link_ip": (20, "Link goes to an IP address"),
    "link_punycode": (15, "Domain uses special characters (punycode)"),
    "links_elsewhere": (15, "No link goes to the sender's own domain"),
    "filler_text": (20, "Long random text, often used to confuse filters"),
    "link_shortener": (10, "Link shortener hides the destination"),
    "attachment_dangerous": (30, "Dangerous attachment type"),
    "attachment_double": (40, "Attachment with a double extension"),
    "virustotal_low": (15, "VirusTotal: 1 or 2 engines call a link malicious"),
    "virustotal_high": (40, "VirusTotal: 3 or more engines call a link malicious"),
    # Weaker than any link detection: a good domain can host one bad page.
    "virustotal_domain_low": (5, "VirusTotal: 1 or 2 engines call a domain malicious"),
    "virustotal_domain_high": (10, "VirusTotal: 3 or more engines call a domain malicious"),
    "ai_credentials": (15, "AI: asks for passwords, codes or card details"),
    "ai_money": (15, "AI: asks for money"),
    "ai_impersonation": (10, "AI: pretends to be someone else"),
    "ai_urgency": (5, "AI: pressure to act fast"),
    "ai_other": (5, "AI: other sign of deception"),
}
AI_MAX = 30  # all AI signs together: enough for "suspicious", never for "malicious"
VIRUSTOTAL_HIGH = 3  # engines
# Each group describes the same problem: only the first one that appears counts.
EXCLUSIVE = (
    ("attachment_double", "attachment_dangerous"),
    ("link_mismatch", "links_elsewhere"),
    ("virustotal_high", "virustotal_low", "virustotal_domain_high", "virustotal_domain_low"),
)

SUSPICIOUS = 30
MALICIOUS = 60

ACTIONS = {
    "low risk": "No strong signs found. If the user still has doubts, review it by hand.",
    "suspicious": "Keep it out of the inbox. Review the evidence by hand and confirm with the "
                  "sender through a known channel, not by replying.",
    "malicious": "Quarantine it. Look for the same sender, links and hashes in other mailboxes, "
                 "check if anyone clicked or opened it, and escalate.",
}
PARTIAL_LOW = "Do not close it yet: complete the missing checks or review it by hand."


@dataclass(frozen=True)
class Reason:
    rule: str
    points: int
    meaning: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Verdict:
    level: str
    score: int
    reasons: tuple[Reason, ...]
    not_checked: tuple[str, ...]  # a verdict with anything here is partial
    action: str


def judge(findings: Iterable[Finding], not_checked: Iterable[str] = ()) -> Verdict:
    evidence: dict[str, list[str]] = {}
    for finding in findings:
        evidence.setdefault(finding.rule, []).append(finding.evidence)
    for group in EXCLUSIVE:
        strongest, *others = [rule for rule in group if rule in evidence] or [""]
        for rule in others:
            evidence[strongest] += evidence.pop(rule)

    reasons = [Reason(rule, *RULES[rule], tuple(dict.fromkeys(seen)))
               for rule, seen in evidence.items()]
    reasons.sort(key=lambda r: -r.points)
    left = AI_MAX
    for i, reason in enumerate(reasons):
        if reason.rule.startswith("ai_"):
            if reason.points > left:
                reasons[i] = reason = replace(
                    reason, points=left, meaning=f"{reason.meaning} (AI maximum: {AI_MAX})")
            left -= reason.points
    score = sum(r.points for r in reasons)
    level = ("malicious" if score >= MALICIOUS
             else "suspicious" if score >= SUSPICIOUS else "low risk")
    missing = tuple(not_checked)
    action = PARTIAL_LOW if missing and level == "low risk" else ACTIONS[level]
    return Verdict(level, score, tuple(reasons), missing, action)
