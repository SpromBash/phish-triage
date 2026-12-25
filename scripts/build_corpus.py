"""Choose the emails for the measurement and split them, before any score is seen.

    python scripts/build_corpus.py C:/path/outside/the/repo

That folder must have a "mine" folder with your own legitimate emails. Public samples are
downloaded next to it. The emails are never printed: only identifiers and counts.
The choice is random with a fixed seed, so nobody picks the easy ones.
"""

from __future__ import annotations

import hashlib
import io
import json
import random
import re
import sys
import tarfile
from pathlib import Path

import httpx

from phish_triage.checks import org_domain
from phish_triage.parser import Email, parse_email

SEED = 2026
PHISHING = 20
RECENT = 1_000  # choose among the newest samples of phishing_pot
OLD_LEGITIMATE = {"20030228_easy_ham_2": 4, "20030228_hard_ham": 2}
POT_API = "https://api.github.com/repos/rf-peixoto/phishing_pot/git/trees/"
POT_RAW = "https://raw.githubusercontent.com/rf-peixoto/phishing_pot/"
SPAMASSASSIN = "https://spamassassin.apache.org/old/publiccorpus/"


def main() -> None:
    root = Path(sys.argv[1]).resolve()
    repo = Path(__file__).resolve().parents[1]
    if root.is_relative_to(repo):
        sys.exit("The corpus must be outside the repository.")
    if (root / "manifest.json").exists():
        sys.exit("There is already a manifest. The split is made only once.")
    public = root / "public"
    public.mkdir(exist_ok=True)
    chance = random.Random(SEED)
    http = httpx.Client(timeout=60, follow_redirects=False)
    items: list[dict[str, str]] = []

    mine = sorted((root / "mine").glob("*.eml"),
                  key=lambda p: hashlib.sha256(p.read_bytes()).hexdigest())
    chance.shuffle(mine)
    add(items, "mine", "legitimate", [str(p.relative_to(root)) for p in mine])

    files = []
    for archive, count in OLD_LEGITIMATE.items():
        data = get(http, f"{SPAMASSASSIN}{archive}.tar.bz2")
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:  # read in memory, never extracted
            names = sorted(m.name for m in tar if m.isfile() and "cmds" not in m.name)
            for number, name in enumerate(chance.sample(names, count)):
                target = public / f"{archive}-{number}.eml"
                target.write_bytes(tar.extractfile(name).read())
                files.append(str(target.relative_to(root)))
    add(items, "old", "legitimate", files)

    tree = get(http, POT_API + "main")
    commit = json.loads(tree)["sha"]
    folder = next(x["sha"] for x in json.loads(tree)["tree"] if x["path"] == "email")
    listing = json.loads(get(http, POT_API + folder))
    numbers = sorted(int(m[1]) for x in listing["tree"]
                     if (m := re.fullmatch(r"sample-(\d+)\.eml", x["path"])))
    candidates = numbers[-RECENT:]
    chance.shuffle(candidates)
    files, seen = [], set()
    for number in candidates:
        data = get(http, f"{POT_RAW}main/email/sample-{number}.eml")
        email = parse_email(data, Path("x"))
        campaign = {_domain(email), email.subject.strip().lower()} - {""}
        if campaign & seen:  # one email per sender or subject
            continue
        seen |= campaign
        target = public / f"pot-{number}.eml"
        target.write_bytes(data)
        files.append(str(target.relative_to(root)))
        if len(files) == PHISHING:
            break
    add(items, "pot", "phishing", files)

    for source in ("mine", "old", "pot"):  # the same mix in both groups
        group = [x for x in items if x["source"] == source]
        for number, item in enumerate(group):
            item["group"] = "tuning" if number % 2 == 0 else "reserved"
    (root / "manifest.json").write_text(json.dumps(
        {"seed": SEED, "phishing_pot_tree": commit, "phishing_pot_total": len(numbers),
         "listing_truncated": listing["truncated"], "emails": items}, indent=1), encoding="utf-8")
    for group in ("tuning", "reserved"):
        print(group, {s: sum(x["group"] == group and x["source"] == s for x in items)
                      for s in ("mine", "old", "pot")})


def _domain(email: Email) -> str:
    return org_domain(email.from_address.rpartition("@")[2].lower())


def add(items: list[dict[str, str]], source: str, label: str, files: list[str]) -> None:
    items += [{"id": f"{source}-{n:02}", "source": source, "label": label, "file": file}
              for n, file in enumerate(files, 1)]


def get(http: httpx.Client, url: str) -> bytes:
    response = http.get(url)
    response.raise_for_status()
    return response.content


if __name__ == "__main__":
    main()
