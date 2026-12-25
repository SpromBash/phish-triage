"""Look for data of your private emails in the repository, the reports and the git history.

    python scripts/find_leaks.py C:/path/outside/the/repo/mine [repo]

It searches for the senders, subjects, file names and every address of those emails.
It prints how many matches there are and in which file, never the data itself.
Exit code: 0 if there are none, 1 if there are some.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Iterator
from email import message_from_bytes
from pathlib import Path

from phish_triage.brands import BRANDS
from phish_triage.parser import read_email

ADDRESS = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")
SKIP = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}


def main() -> None:
    emails = sorted(Path(sys.argv[1]).glob("*.eml"))
    repo = Path(sys.argv[2] if len(sys.argv) > 2 else ".").resolve()
    if not emails:
        sys.exit("No emails in that folder: nothing was checked.")
    values = private_values(emails)
    # A sender whose whole name is a brand of our public list says nothing private.
    brands = values & set(BRANDS)
    values -= brands
    # Whole words only: a sender called "Ana" must not match "analyse".
    found = re.compile("|".join(rf"(?<!\w){re.escape(v)}(?!\w)"
                                for v in sorted(values, key=len, reverse=True)))
    places = total = 0
    for place, text in [*files(repo), *history(repo)]:
        places += 1
        # The path itself could be the name of a private file.
        if count := len(found.findall(plain(f"{place}\n{text}"))):
            total += count
            print(f"{count} match(es) in {place if not found.search(plain(place)) else '(path)'}")
    print(f"{len(emails)} emails, {len(values)} private values, {places} places: "
          f"{total} match(es). Not searched: {len(brands)} sender name(s) that are just a "
          "brand of brands.py.")
    sys.exit(1 if total else 0)


def private_values(paths: list[Path]) -> set[str]:
    values = set()
    for path in paths:
        email = read_email(path)
        message = message_from_bytes(path.read_bytes())
        headers = "\n".join(str(v) for v in message.values())
        links = "\n".join(link.url for link in email.links)
        values |= {path.stem, email.from_name, email.subject, email.subject[:60]}
        values |= set(ADDRESS.findall(f"{headers}\n{email.to}\n{email.text}\n{links}"))
        values |= {email.from_address, email.reply_to, email.return_path}
    return {v for v in map(plain, values) if len(v) >= 4}


def plain(text: str) -> str:
    """Undo what the reports do to a text, so that a disguised copy is found too."""
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
    text = text.replace("\\", "").replace("[.]", ".")
    return " ".join(text.split()).lower()


def files(repo: Path) -> Iterator[tuple[str, str]]:
    """Every file on disk, also the ones that git ignores: reports, cache and notes."""
    for path in repo.rglob("*"):
        parts = path.relative_to(repo).parts
        # .env is not opened: it only holds keys.
        if path.is_file() and not SKIP & set(parts) and path.name != ".env":
            yield "/".join(parts), path.read_bytes().decode("utf-8", "replace")


def history(repo: Path) -> Iterator[tuple[str, str]]:
    """Every object that git keeps, even if no commit uses it any more."""
    def git(*args: str, data: bytes = b"") -> bytes:
        return subprocess.run(["git", "-C", str(repo), *args], input=data,
                              capture_output=True, check=True).stdout

    names = dict(line.partition(" ")[::2] for line in
                 git("rev-list", "--all", "--objects").decode("utf-8", "replace").splitlines())
    listing = git("cat-file", "--batch-all-objects", "--batch-check").decode().splitlines()
    for sha, kind, _ in (line.split() for line in listing):
        if kind != "tree":  # trees only hold file names, which are searched as paths
            name = names.get(sha) or kind
            yield f"history {sha[:8]} {name}", git("cat-file", kind, sha).decode("utf-8", "replace")


if __name__ == "__main__":
    main()
