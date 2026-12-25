"""Score one group of the corpus. It prints identifiers, points and rules: nothing else.

    python scripts/measure.py C:/path/outside/the/repo tuning [--virustotal]
    python scripts/measure.py C:/path/outside/the/repo reserved --virustotal

The reserved group can be measured only once: its result is saved and never repeated.
Emails from "mine" are never sent to VirusTotal, and the AI is not used at all.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from phish_triage.checks import check_authentication, run_checks
from phish_triage.cli import CACHE, setting
from phish_triage.parser import read_email
from phish_triage.scoring import judge
from phish_triage.virustotal import VirusTotal

# Who wrote the Authentication-Results header that can be believed, by source.
SERVERS = {"mine": "mx.google.com", "pot": "mx.microsoft.com"}
PRIVATE = {"mine"}  # never leaves this computer
LEVELS = ("low risk", "suspicious", "malicious")


def main() -> None:
    root, group, use_vt = Path(sys.argv[1]), sys.argv[2], "--virustotal" in sys.argv
    saved = root / f"result-{group}.json"
    if group == "reserved":
        if saved.exists():
            sys.exit("The reserved group was already measured. It is used only once.")
        if subprocess.run(["git", "status", "--porcelain", "src"], capture_output=True,
                          text=True, check=True).stdout:
            sys.exit("Commit the weights first: they must be frozen.")
    virustotal = None
    if use_vt:
        virustotal = VirusTotal(setting("VIRUSTOTAL_API_KEY"), CACHE)
    rows = []
    for item in json.loads((root / "manifest.json").read_text(encoding="utf-8"))["emails"]:
        if item["group"] == group:
            rows.append(measure(root, item, virustotal))
            print(line(rows[-1]), flush=True)
    for name in ("rules", "rules+auth", "rules+vt", "rules+auth+vt"):
        if use_vt or "vt" not in name:
            print(f"\n{name}\n{matrix(rows, name)}")
    # Public results: no file names, senders, subjects or evidence.
    saved.write_text(json.dumps(rows, indent=1), encoding="utf-8")


def measure(root: Path, item: dict[str, str], virustotal: VirusTotal | None) -> dict:
    email = read_email(root / item["file"])
    row = {"id": item["id"], "source": item["source"], "label": item["label"]}
    if email.error:
        return {**row, "error": True}
    found = run_checks(email)
    auth, auth_missing = check_authentication(email, SERVERS.get(item["source"], ""))
    vt, vt_missing, vt_notes = [], [], []
    if virustotal and item["source"] not in PRIVATE:
        vt, vt_missing, vt_notes = virustotal.check(email)
        row["vt"] = {"missing": vt_missing, "clean": len(vt_notes)}
    for name, findings in (("rules", found), ("rules+auth", found + auth),
                           ("rules+vt", found + vt), ("rules+auth+vt", found + auth + vt)):
        verdict = judge(findings)
        row[name] = {"score": verdict.score, "level": verdict.level,
                     "rules": {r.rule: r.points for r in verdict.reasons}}
    return {**row, "auth_checked": not auth_missing, "links": len(email.links),
            "attachments": len(email.attachments), "unread": len(email.unread)}


def line(row: dict) -> str:
    if "error" in row:
        return f"{row['id']}  not analysed"
    full = row["rules+auth+vt"]
    rules = ", ".join(f"{k} {v}" for k, v in full["rules"].items()) or "-"
    return (f"{row['id']}  {row['rules']['score']:>3} -> {full['score']:>3}  {full['level']:<10} "
            f"links {row['links']:>3}  {rules}")


def matrix(rows: list[dict], name: str) -> str:
    counts = Counter((r["label"], r[name]["level"]) for r in rows if "error" not in r)
    lines = [f"{'':<12}" + "".join(f"{level:>12}" for level in LEVELS)]
    lines += [f"{label:<12}" + "".join(f"{counts[label, level]:>12}" for level in LEVELS)
              for label in ("legitimate", "phishing")]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
