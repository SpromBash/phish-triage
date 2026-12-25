"""Ask VirusTotal what it already knows about a link.

It only reads existing reports (GET /urls/{id}). Nothing is ever submitted for analysis,
because submissions are shared with third parties. The question itself also reveals the
link, so links that seem to carry personal data are not sent.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

import httpx

from phish_triage.checks import Finding, is_ip, org_domain, split_host
from phish_triage.parser import Email
from phish_triage.safe import defang
from phish_triage.scoring import VIRUSTOTAL_HIGH

API = "https://www.virustotal.com/api/v3/urls/"
# Free quota, checked on 2026-12-25: https://docs.virustotal.com/reference/public-vs-premium-api
PER_MINUTE = 4
PER_DAY = 500
MAX_PER_EMAIL = 10
MAX_URL = 1_000
CACHE_SECONDS = 24 * 3600


class Stop(Exception):
    """VirusTotal cannot be used for the rest of this run."""


class VirusTotal:
    def __init__(
        self,
        key: str,
        cache: Path,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], float] = time.time,
        say: Callable[[str], None] = lambda text: None,
    ) -> None:
        self._cache_file, self._sleep, self._now, self._say = cache, sleep, now, say
        self._stopped = ""  # why no more questions are asked
        self._cache = self._load()
        if not key:
            self._stopped = "no VIRUSTOTAL_API_KEY in .env"
        elif not re.fullmatch(r"[!-~]+", key):
            self._stopped, key = "the API key in .env has invalid characters", ""
        # No redirects and no proxy settings: the key only travels to virustotal.com.
        self._http = httpx.Client(
            headers={"x-apikey": key}, transport=transport,
            follow_redirects=False, trust_env=False, timeout=20,
        )

    def check(self, email: Email) -> tuple[list[Finding], list[str], list[str]]:
        """Findings, what could not be checked, and notes."""
        findings: list[Finding] = []
        missing: dict[str, int] = {}
        clean: list[int] = []  # dates of the reports without detections
        urls = dict.fromkeys(x.url for x in email.links if split_host(x.url)[1])
        asked = 0
        for url in urls:
            problem = private_reason(url, email.to)
            if not problem and asked >= MAX_PER_EMAIL:
                problem = f"over the limit of {MAX_PER_EMAIL} per email"
            report = None
            if not problem:
                asked += 1
                try:
                    report = self._lookup(url)
                    problem = "" if report else "unknown to VirusTotal, which does not mean clean"
                except Stop as exc:
                    problem = str(exc)
            if problem:
                missing[problem] = missing.get(problem, 0) + 1
            elif report["malicious"]:
                high = report["malicious"] >= VIRUSTOTAL_HIGH
                findings.append(Finding(
                    "virustotal_high" if high else "virustotal_low",
                    f"{report['malicious']} of {report['engines']} engines, "
                    f"{_day(report['date'])}: {defang(url)}",
                ))
            else:
                clean.append(report["date"])
        notes = []
        if clean:
            notes.append(f"{len(clean)} link(s) without detections, oldest report from "
                         f"{_day(min(clean))}. This adds no trust.")
        return findings, [f"{n} link(s) {reason}" for reason, n in missing.items()], notes

    # --- one question ---------------------------------------------------------

    def _lookup(self, url: str) -> dict[str, int] | None:
        """The numbers of an existing report, or None if VirusTotal does not have one."""
        name = hashlib.sha256(url.encode()).hexdigest()  # the cache does not store links
        saved = self._cache["reports"].get(name)
        if saved and self._now() - saved["saved"] < CACHE_SECONDS:
            return saved["report"]
        if self._stopped:
            raise Stop(self._stopped)

        self._wait_for_quota()
        link_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            response = self._http.get(API + link_id)
        except httpx.HTTPError as exc:  # do not wait for a timeout on every other link
            self._stopped = f"connection failed ({type(exc).__name__})"
            raise Stop(self._stopped) from None
        if response.status_code == 404:
            report = None
        elif response.status_code == 200:
            report = _read_report(response)
        else:
            reasons = {401: "API key rejected", 403: "API key without permission",
                       429: "quota used up"}
            code = response.status_code
            if code in reasons:
                self._stopped = reasons[code]
            raise Stop(reasons.get(code, f"unexpected answer (HTTP {code})"))
        self._cache["reports"][name] = {"saved": self._now(), "report": report}
        self._save()
        return report

    def _wait_for_quota(self) -> None:
        """Count the calls of earlier runs too: the quota belongs to the key."""
        midnight = self._now() // 86400 * 86400  # VirusTotal resets the day at 00:00 UTC
        calls = [t for t in self._cache["calls"] if t >= midnight or t > self._now() - 60]
        if sum(t >= midnight for t in calls) >= PER_DAY:
            self._stopped = "daily quota used up"
            raise Stop(self._stopped)
        if len(calls) >= PER_MINUTE:
            wait = calls[-PER_MINUTE] + 61 - self._now()
            if 0 < wait <= 61:
                self._say(f"VirusTotal: waiting {wait:.0f} s (free quota: {PER_MINUTE} per minute)")
                self._sleep(wait)
        self._cache["calls"] = [*calls, self._now()]
        self._save()

    # --- cache ----------------------------------------------------------------

    def _load(self) -> dict:
        try:
            data = json.loads(self._cache_file.read_text(encoding="utf-8"))
            if isinstance(data["calls"], list) and isinstance(data["reports"], dict):
                return data
        except (OSError, ValueError, KeyError, TypeError):
            pass  # no cache yet, or a damaged one: start again
        return {"calls": [], "reports": {}}

    def _save(self) -> None:
        self._cache_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._cache_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(self._cache), encoding="utf-8")
        temporary.replace(self._cache_file)


def _read_report(response: httpx.Response) -> dict[str, int] | None:
    try:
        attributes = response.json()["data"]["attributes"]
        stats = {k: int(v) for k, v in attributes["last_analysis_stats"].items()}
        report = {"malicious": stats["malicious"], "engines": sum(stats.values()),
                  "date": int(attributes["last_analysis_date"])}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Stop("report in an unexpected format") from None
    return report if report["engines"] else None  # never analysed: unknown


def _day(timestamp: int) -> str:
    return f"{datetime.fromtimestamp(timestamp, UTC):%Y-%m-%d}"


# --- privacy -----------------------------------------------------------------


def private_reason(url: str, recipients: str = "") -> str:
    """Why a link must not be sent to a third party, or an empty string.

    Many phishing links carry the victim's address or a token, and asking would leak it.
    When in doubt it does not ask: "not checked" is better than a leak.
    """
    user, host = split_host(url)
    if len(url) > MAX_URL:
        return "not sent: too long"
    if _internal(host):
        return "not sent: internal address"
    path = re.sub(r"^https?://[^/?#]*", "", url, flags=re.IGNORECASE)
    if user or re.search(r"[?#]", path):
        return "not sent: may carry personal data or a token"
    subdomain = "" if is_ip(host) else host.removesuffix(org_domain(host))
    text = unquote(unquote(f"{subdomain}/{path}"))
    names = [m.lower() for m in re.findall(r"([\w.+-]+)@", recipients)]
    pieces = [p for p in re.split(r"[/._\-~+,;:=]+", text) if p]
    if (
        "@" in text
        or re.search(r"[0-9a-f-]{16,}", re.sub(r"[^0-9a-f/-]", "/", text.lower()))
        or any(_looks_random(p) for p in pieces)
        or any(n in text.lower() if len(n) >= 5 else n in map(str.lower, pieces) for n in names)
    ):
        return "not sent: may carry personal data or a token"
    return ""


def _looks_random(piece: str) -> bool:
    has_digit = re.search(r"\d", piece)
    has_letter = re.search(r"[^\W\d_]", piece)
    return bool(
        re.search(r"\d{6}", piece)
        or (len(piece) >= 10 and has_digit and has_letter)
        or (len(piece) >= 12 and re.search(r"[a-z][A-Z]", piece))
    )


def _internal(host: str) -> bool:
    try:
        return not ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return "." not in host or host.endswith((".local", ".internal", ".lan", ".localhost"))
