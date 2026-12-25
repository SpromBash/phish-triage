"""Ask VirusTotal what it already knows about a link, or only about its domain.

It only reads existing reports (GET /urls/{id} and GET /domains/{domain}). Nothing is ever
submitted for analysis, because submissions are shared with third parties. The question
itself also reveals the link, so when a link seems to carry personal data only its domain
is asked about. If the domain seems to carry them too, nothing is sent.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import time
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import getaddresses
from pathlib import Path
from urllib.parse import unquote

import httpx

from phish_triage.checks import Finding, is_ip, org_domain, split_host
from phish_triage.parser import Email
from phish_triage.safe import defang
from phish_triage.scoring import VIRUSTOTAL_HIGH

API = "https://www.virustotal.com/api/v3/"
# Free quota, checked on 2026-12-25: https://docs.virustotal.com/reference/public-vs-premium-api
PER_MINUTE = 4
PER_DAY = 500
MAX_PER_EMAIL = 10  # links and domains together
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
        clean: dict[str, list[int]] = {"link": [], "domain": []}  # dates of the reports
        # Each question once, with the number of links it speaks for.
        questions: dict[tuple[str, str], int] = {}

        def not_done(reason: str, links: int = 1) -> None:
            missing[reason] = missing.get(reason, 0) + links

        for url in dict.fromkeys(x.url for x in email.links if split_host(x.url)[1]):
            question = ("link", url)
            if reason := private_reason(url, email.to):
                host = split_host(url)[1]
                if private_domain(host, email.to):
                    not_done(f"not sent, nor their domain: {reason}")
                    continue
                not_done(f"not sent, only their domain is asked about: {reason}")
                question = ("domain", host)
            questions[question] = questions.get(question, 0) + 1

        for number, ((kind, value), links) in enumerate(questions.items()):
            about = "" if kind == "link" else "whose domain is "
            if number >= MAX_PER_EMAIL:
                not_done(f"{about}over the limit of {MAX_PER_EMAIL} questions per email", links)
                continue
            try:
                report = self._lookup(kind, value)
            except Stop as exc:
                not_done(f"{about and 'without domain result: '}{exc}", links)
                continue
            if report is None:
                not_done(f"{about}unknown to VirusTotal, which does not mean clean", links)
            elif report["malicious"]:
                size = "high" if report["malicious"] >= VIRUSTOTAL_HIGH else "low"
                rule = f"virustotal_{size}" if kind == "link" else f"virustotal_domain_{size}"
                label = "" if kind == "link" else "domain only, the link was not checked: "
                findings.append(Finding(
                    rule, f"{label}{report['malicious']} of {report['engines']} engines, "
                          f"{_day(report['date'])}: {defang(value)}",
                ))
            else:
                clean[kind].append(report["date"])

        notes = []
        for kind, dates in clean.items():
            if dates:
                label = "" if kind == "link" else " (domain only, their links were not checked)"
                notes.append(f"{len(dates)} {kind}(s) without detections{label}, oldest report "
                             f"from {_day(min(dates))}. This adds no trust.")
        return findings, [f"{n} link(s) {reason}" for reason, n in missing.items()], notes

    # --- one question ---------------------------------------------------------

    def _lookup(self, kind: str, value: str) -> dict[str, int] | None:
        """The numbers of an existing report, or None if VirusTotal does not have one."""
        # The cache stores a hash, not the link or the domain.
        name = hashlib.sha256(f"{kind} {value}".encode()).hexdigest()
        saved = self._cache["reports"].get(name)
        if saved and self._now() - saved["saved"] < CACHE_SECONDS:
            return saved["report"]
        if self._stopped:
            raise Stop(self._stopped)

        self._wait_for_quota()
        if kind == "link":
            path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("=")
        else:
            path = "domains/" + value
        try:
            response = self._http.get(API + path)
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
        return "too long"
    if _internal(host):
        return "internal address"
    path = re.sub(r"^https?://[^/?#]*", "", url, flags=re.IGNORECASE)
    if user or re.search(r"[?#]", path) or _personal(f"{_subdomain(host)}/{path}", recipients):
        return "may carry personal data or a token"
    return ""


def private_domain(host: str, recipients: str = "") -> bool:
    """True if not even the domain may be sent."""
    return (
        _internal(host)
        or is_ip(host)  # an IP address is not a domain
        or not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", host)
        or len(host) > 253
        # A registered name such as shop2024.test is not random by itself, but may be a person's.
        or _personal(_subdomain(host), recipients)
        or _names_recipient(host, recipients)
    )


def _subdomain(host: str) -> str:
    return "" if is_ip(host) else host.removesuffix(org_domain(host))


def _pieces(text: str) -> list[str]:
    return [p for p in re.split(r"[/._\-~+,;:=]+", text) if p]


def _personal(text: str, recipients: str) -> bool:
    text = unquote(unquote(text))
    return bool(
        "@" in text
        or re.search(r"[0-9a-f-]{16,}", re.sub(r"[^0-9a-f/-]", "/", text.lower()))
        or any(_looks_random(p) for p in _pieces(text))
        or _names_recipient(text, recipients)
    )


def _names_recipient(text: str, recipients: str) -> bool:
    text = plain(text)
    names = {plain(m) for m in re.findall(r"([\w.+-]+)@", recipients)}
    names |= recipient_names(recipients)
    return any(n in text if len(n) >= 5 else n in _pieces(text) for n in names)


# Words of a name or address that are too common to be replaced in the text.
COMMON = set("admin contact contacto del email hello hola info las los mail office sales "
             "soporte support the van ventas von".split())


def recipient_names(recipients: str) -> set[str]:
    """Words of the recipient's name and of their address, before the @."""
    words = []
    for name, address in getaddresses([recipients]):
        words += re.findall(r"[^\W\d_]{3,}", f"{name} {address.partition('@')[0]}")
    return {plain(w) for w in words} - COMMON


def plain(word: str) -> str:
    """José -> jose."""
    word = unicodedata.normalize("NFKD", word)
    return "".join(c for c in word if not unicodedata.combining(c)).casefold()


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
