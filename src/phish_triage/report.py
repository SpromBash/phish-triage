"""Show results in the terminal, in Markdown and in JSON. Links are always defanged."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass

from phish_triage.parser import Attachment, Email
from phish_triage.safe import clean, defang, markdown, safe_text, shorten
from phish_triage.scoring import MALICIOUS, SUSPICIOUS, Verdict

SIMULATED = "SIMULATED AI and SIMULATED VirusTotal: demo answers, not real results"
MAX_EVIDENCE = 3  # per reason; the JSON report keeps all


@dataclass(frozen=True)
class Result:
    email: Email
    verdict: Verdict | None  # None when the email could not be analysed
    simulated: bool = False  # demo: the AI and VirusTotal answers are not real
    without_ai: Verdict | None = None  # demo: to compare


def headline(verdict: Verdict) -> str:
    text = f"{verdict.level.upper()} ({verdict.score} points)"
    if verdict.not_checked:
        text += " - PARTIAL, some checks were not done"
    return text


def _sender(email: Email) -> str:
    return f"{safe_text(email.from_name)} <{defang(email.from_address) or '-'}>".strip()


def _evidence(items: Sequence[str]) -> list[str]:
    more = len(items) - MAX_EVIDENCE
    return [*items[:MAX_EVIDENCE], *([f"and {more} more"] if more > 0 else [])]


def terminal(result: Result) -> str:
    email, verdict = result.email, result.verdict
    lines = [f"=== {safe_text(email.path.name)}"]
    if verdict is None:
        return "\n".join([*lines, f"  NOT ANALYSED: {email.error}"])

    if result.simulated:
        lines.append(f"  {SIMULATED}")
    if result.without_ai:
        lines += [f"  Without AI:         {headline(result.without_ai)}",
                  f"  With SIMULATED AI:  {headline(verdict)}"]
    lines += [
        f"  VERDICT:  {headline(verdict)}",
        f"  From:     {_sender(email)}",
        f"  Subject:  {safe_text(email.subject) or '-'}",
        f"  Content:  {len(email.links)} link(s), {len(email.attachments)} attachment(s)",
        "  Reasons:" if verdict.reasons else "  Reasons:  none found",
    ]
    for reason in verdict.reasons:
        lines.append(f"    +{reason.points:<3} {reason.meaning}")
        lines += [f"         {item}" for item in _evidence(reason.evidence)]
    if verdict.not_checked:
        lines += ["  Not checked:", *(f"    - {item}" for item in verdict.not_checked)]
    lines += [f"  Note:     {warning}" for warning in email.warnings]
    lines.append(f"  Next:     {verdict.action}")
    return "\n".join(lines)


def summary(results: Sequence[Result]) -> str:
    counts = Counter(r.verdict.level if r.verdict else "not analysed" for r in results)
    order = ("malicious", "suspicious", "low risk", "not analysed")
    partial = sum(1 for r in results if r.verdict and r.verdict.not_checked)
    parts = [f"{counts[level]} {level}" for level in order if counts[level]]
    return f"{len(results)} email(s): {', '.join(parts)}. Partial verdicts: {partial}."


def to_markdown(results: Sequence[Result]) -> str:
    lines = [
        "# phish-triage report", "",
        summary(results), "",
        f"Suspicious from {SUSPICIOUS} points, malicious from {MALICIOUS}. "
        "Links are defanged on purpose.", "",
    ]
    if any(r.simulated for r in results):
        lines += [f"> **{SIMULATED}**", ""]
    for result in results:
        email, verdict = result.email, result.verdict
        lines += [f"## {markdown(safe_text(email.path.name))}", ""]
        if verdict is None:
            lines += [f"**Not analysed:** {markdown(email.error)}", ""]
            continue
        lines += [
            f"**{headline(verdict)}**", "",
            *([f"- Without AI: {headline(result.without_ai)}",
               f"- With SIMULATED AI: {headline(verdict)}"] if result.without_ai else []),
            f"- From: {markdown(_sender(email))}",
            f"- Reply-To: {markdown(defang(email.reply_to)) or 'none'}",
            f"- Return-Path: {markdown(defang(email.return_path)) or 'none'}",
            f"- Subject: {markdown(safe_text(email.subject)) or 'none'}",
            f"- Date: {markdown(safe_text(email.date)) or 'none'}", "",
            f"**Next action:** {verdict.action}", "",
        ]
        if verdict.reasons:
            lines += ["| Points | Reason | Evidence |", "|---:|---|---|"]
            for reason in verdict.reasons:
                proof = "<br>".join(markdown(item) for item in _evidence(reason.evidence))
                lines.append(f"| {reason.points} | {reason.meaning} | {proof} |")
            lines += [f"| **{verdict.score}** | **Total** | |", ""]
        else:
            lines += ["No signs found.", ""]
        for title, items in (
            ("Not checked", verdict.not_checked),
            ("Notes", email.warnings),
            ("Links", [defang(link.url) for link in email.links]),
            ("Attachments", [_attachment(a) for a in email.attachments]),
        ):
            if items:
                lines += [f"**{title}**", "", *(f"- {markdown(item)}" for item in items), ""]
    return "\n".join(lines)


def _attachment(item: Attachment) -> str:
    kind = shorten(clean(item.content_type))
    return f"{safe_text(item.name)} ({kind}, {item.size} bytes), sha256 {item.sha256}"


def to_json(results: Sequence[Result]) -> str:
    """The body of the email and its recipients are left out: the report may be shared."""
    emails = []
    for result in results:
        email, verdict = result.email, result.verdict
        entry: dict[str, object] = {"file": safe_text(email.path.name)}
        if result.simulated:
            entry["simulated"] = SIMULATED
        if result.without_ai:
            entry["without_ai"] = {
                "verdict": result.without_ai.level, "score": result.without_ai.score}
        if verdict is None:
            emails.append({**entry, "error": email.error})
            continue
        emails.append({
            **entry,
            "verdict": verdict.level,
            "score": verdict.score,
            "partial": bool(verdict.not_checked),
            "not_checked": verdict.not_checked,
            "action": verdict.action,
            "reasons": [asdict(reason) for reason in verdict.reasons],
            "from_name": safe_text(email.from_name),
            "from_address": defang(email.from_address),
            "reply_to": defang(email.reply_to),
            "return_path": defang(email.return_path),
            "subject": safe_text(email.subject),
            "date": safe_text(email.date),
            "links": [{"url": defang(x.url), "text": safe_text(x.text)} for x in email.links],
            "attachments": [
                {**asdict(a), "name": safe_text(a.name),
                 "content_type": shorten(clean(a.content_type))}
                for a in email.attachments
            ],
            "notes": email.warnings,
        })
    report = {
        "thresholds": {"suspicious": SUSPICIOUS, "malicious": MALICIOUS},
        "emails": emails,
    }
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
