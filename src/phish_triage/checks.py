"""Local signs of deception. No internet: only what the email itself says.

Each check returns findings (which rule, and the evidence). Points live in scoring.py.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from urllib.parse import unquote

from phish_triage.brands import BRANDS
from phish_triage.parser import URL_IN_TEXT, Attachment, Email, Link
from phish_triage.safe import defang, safe_text


@dataclass(frozen=True)
class Finding:
    rule: str  # a key of scoring.RULES
    evidence: str  # already safe to show


Brands = Mapping[str, frozenset[str]]

SHORTENERS = frozenset(
    "bit.ly buff.ly cutt.ly goo.gl is.gd lnkd.in ow.ly rb.gy rebrand.ly s.id shorturl.at t.co "
    "t.ly tiny.cc tinyurl.com v.gd".split()
)
# Files that run code, mount a disk, carry macros, or open a page outside the mail filter.
DANGEROUS = frozenset(
    "appinstaller bat chm cmd com cpl docm dotm exe hta htm html img iso jar js jse lnk msi msix "
    "one pif pptm ps1 rdp reg scr shtml svg url vbe vbs vhd vhdx wsf wsh xlam xll xlsm".split()
)
DANGEROUS_TYPES = frozenset(
    "application/hta application/javascript application/x-dosexec application/x-msdownload "
    "text/html text/javascript".split()
)
HARMLESS_LOOKING = frozenset(
    "csv doc docx gif jpeg jpg mp3 mp4 pdf png ppt pptx rtf txt xls xlsx zip".split()
)
# Only common endings: "report.pdf" or "J.Smith" in a text are not domains.
COMMON_TLDS = frozenset(
    "app ar au biz br ca cat ch cl cloud cn co com de dev edu es eu example fr gob gov ie in info "
    "io it jp me mx net nl online org pe pl pt ru shop site store test uk us xyz".split()
)
SECOND_LEVEL = frozenset("ac co com edu gob gov net nom org".split())
FILLER = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{100,}")
DOMAIN = re.compile(r"(?<![\w.\-/=])(?:[^\W_](?:[\w-]*[^\W_])?\.)+([^\W\d_]{2,})(?![\w-])")


def run_checks(email: Email, brands: Brands = BRANDS) -> list[Finding]:
    return [
        *_check_sender(email, brands),
        *_check_links(email.links, brands),
        *_check_destinations(email),
        *_check_text(email.text),
        *(finding for item in email.attachments for finding in _check_attachment(item)),
    ]


# --- authentication ----------------------------------------------------------


def check_authentication(email: Email, trusted_server: str) -> tuple[list[Finding], str]:
    """Findings, and why the check is incomplete (empty when it was done).

    An attacker can write their own Authentication-Results. Servers add theirs on top, so
    only the highest one signed with the name of the user's own server is believed.
    """
    if not trusted_server:
        return [], "no trusted server given"
    for header in email.auth_results:
        server, results = _parse_auth(header)
        if server == trusted_server.lower():
            break
    else:
        return [], "no result from the trusted server"

    findings = []
    if results.get("dmarc") == "fail":
        findings.append(Finding("dmarc_fail", "dmarc=fail"))
    else:
        failed = [f"{m}={results[m]}" for m in ("spf", "dkim")
                  if results.get(m) in ("fail", "softfail")]
        if failed:
            findings.append(Finding("spf_dkim_fail", ", ".join(failed)))
    absent = [m.upper() for m in ("spf", "dkim", "dmarc")
              if results.get(m, "temperror") in ("temperror", "permerror")]
    return findings, f"no valid result for {', '.join(absent)}" if absent else ""


def _parse_auth(header: str) -> tuple[str, dict[str, str]]:
    # Comments and quoted text can hold anything, even "dmarc=pass": remove them first.
    header = re.sub(r'"(?:\\.|[^"\\])*"', "", header)
    while (shorter := re.sub(r"\([^()]*\)", "", header)) != header:
        header = shorter
    server, *entries = header.split(";")
    results: dict[str, str] = {}
    for entry in entries:
        if m := re.match(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", entry, re.IGNORECASE):
            method, value = m[1].lower(), m[2].lower()
            # An email can carry several DKIM signatures: one valid signature is enough.
            if results.get(method) != "pass":
                results[method] = value
    return (server.split() or [""])[0].lower(), results


# --- sender ------------------------------------------------------------------


def _check_sender(email: Email, brands: Brands) -> Iterator[Finding]:
    sender = _domain_of(email.from_address)
    for rule, address in (("reply_to", email.reply_to), ("return_path", email.return_path)):
        other = _domain_of(address)
        if sender and other and org_domain(other) != org_domain(sender):
            yield Finding(rule, f"From uses {defang(sender)}, this one uses {defang(other)}")

    shown = [d for d in _domains_in(email.from_name) if org_domain(d) != org_domain(sender)]
    words = re.findall(r"\w+", email.from_name.lower())
    joined = "".join(words)  # finds "Agencia Tributaria" too
    claimed = [b for b, own in brands.items()
               if (b in words or (len(b) >= 8 and b in joined)) and org_domain(sender) not in own]
    if shown or claimed:
        name = safe_text(email.from_name)
        yield Finding("display_name", f'"{name}" writes from {defang(sender) or "no address"}')

    if brand := lookalike(sender, brands):
        yield Finding("lookalike", f"sender {defang(sender)} resembles {brand}")


def _domain_of(address: str) -> str:
    return address.rpartition("@")[2].lower().rstrip(".")


# --- links -------------------------------------------------------------------


def _check_links(links: list[Link], brands: Brands) -> Iterator[Finding]:
    for link in links:
        user, host = split_host(link.url)
        if not host:
            continue
        shown = defang(link.url)
        # What the reader sees: the visible text, or a fake domain before an "@".
        for domain in dict.fromkeys(_domains_in(link.text) + _domains_in(user)):
            if org_domain(domain) != org_domain(host):
                yield Finding("link_mismatch", f"shows {defang(domain)}, goes to {defang(host)}")
        if is_ip(host):
            yield Finding("link_ip", shown)
        elif not host.isascii() or any(p.startswith("xn--") for p in host.split(".")):
            yield Finding("link_punycode", f"{defang(host)} reads as {defang(_unicode(host))}")
        if host.removeprefix("www.") in SHORTENERS:
            yield Finding("link_shortener", shown)
        if brand := lookalike(host, brands):
            yield Finding("lookalike", f"link {defang(host)} resembles {brand}")


def _check_destinations(email: Email) -> Iterator[Finding]:
    """Weak sign: newsletters sent through another company do this too."""
    sender = org_domain(_domain_of(email.from_address))
    # An IP address has its own rule.
    hosts = {h for link in email.links if (h := split_host(link.url)[1]) and not is_ip(h)}
    others = sorted({org_domain(h) for h in hosts})
    if sender and others and sender not in others:
        yield Finding("links_elsewhere",
                      f"sender {defang(sender)}, links to {defang(', '.join(others[:3]))}")


def _check_text(text: str) -> Iterator[Finding]:
    for m in FILLER.finditer(URL_IN_TEXT.sub(" ", text)):  # long links are normal
        if all(re.search(kind, m[0]) for kind in ("[a-z]", "[A-Z]", "[0-9]")):
            yield Finding("filler_text", f'{len(m[0])} letters without spaces: "{m[0][:20]}..."')
            return


def split_host(url: str) -> tuple[str, str]:
    """(text before "@", host) of a web address, as a browser would read it."""
    m = re.match(r"https?://([^/?#]*)", url, re.IGNORECASE)
    if not m:
        return "", ""
    user, _, host = unquote(m[1]).rpartition("@")
    host = host if host.startswith("[") else host.partition(":")[0]
    host = unicodedata.normalize("NFKC", host).replace("\u3002", ".")
    return user, host.lower().rstrip(".")


def is_ip(host: str) -> bool:
    if host.startswith("["):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Browsers also accept 3221225991 or 0xc0.0.2.7 as an IP address.
        return re.fullmatch(r"\d+|0x[0-9a-f]*", host.rpartition(".")[2]) is not None


def _domains_in(text: str) -> list[str]:
    """Domains written in a text. From a full URL only its host counts, not its path."""
    hosts = [split_host(m[0] if "//" in m[0] else f"http://{m[0]}")[1]
             for m in URL_IN_TEXT.finditer(text)]
    rest = DOMAIN.finditer(URL_IN_TEXT.sub(" ", text))
    return [h for h in hosts if h] + [
        m[0].lower() for m in rest if m[1].lower() in COMMON_TLDS]


def org_domain(host: str) -> str:
    """mail.shop.co.uk -> shop.co.uk. A simple rule, not the full Public Suffix List."""
    labels = host.lower().split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return ".".join(labels[-size:])


# --- brands ------------------------------------------------------------------

SIMILAR = str.maketrans("013457аеорсхуіѕ", "oleastaeopcxyis")


def lookalike(host: str, brands: Brands) -> str:
    """The brand that a domain imitates, or an empty string."""
    own = org_domain(host)
    if not host or is_ip(host) or any(own in domains for domains in brands.values()):
        return ""
    readable = _plain(_unicode(host))
    main = _plain(_unicode(own)).split(".")[0]
    for brand in brands:
        if brand in re.split(r"[.-]", readable):  # paypal-login.test, paypal.com.evil.test
            return brand
        if len(brand) >= 8 and brand in main:  # microsoftsupport.test
            return brand
        if len(brand) >= 6 and _one_typo(main, brand):  # paypall.test
            return brand
    return ""


def _plain(text: str) -> str:
    """Undo common look-alike characters: paypa1 -> paypal, rnicrosoft -> microsoft."""
    decomposed = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in decomposed if not unicodedata.combining(c))
    return text.translate(SIMILAR).replace("rn", "m").replace("vv", "w")


def _unicode(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            # If it is not valid punycode, leave it as written.
            with contextlib.suppress(ValueError):
                label = label[4:].encode("ascii").decode("punycode")
        labels.append(label)
    return ".".join(labels)


def _one_typo(word: str, target: str) -> bool:
    """One letter added, missing, changed, or two neighbours swapped."""
    if word == target or abs(len(word) - len(target)) > 1:
        return word == target
    i = next((n for n, (a, b) in enumerate(zip(word, target, strict=False)) if a != b),
             min(len(word), len(target)))
    a, b = word[i:], target[i:]
    return a[1:] == b[1:] or a[1:] == b or a == b[1:] or (a[:2] == b[1::-1] and a[2:] == b[2:])


# --- attachments -------------------------------------------------------------


def _check_attachment(item: Attachment) -> Iterator[Finding]:
    # Windows ignores spaces and dots at the end of a name; invisible marks only disguise it.
    name = "".join(c for c in item.name if unicodedata.category(c) not in ("Cc", "Cf"))
    parts = [p.strip() for p in name.rstrip(" .").lower().split(".")]
    if len(parts) > 1 and parts[-1] in DANGEROUS:
        double = len(parts) > 2 and parts[-2] in HARMLESS_LOOKING
        yield Finding("attachment_double" if double else "attachment_dangerous",
                      safe_text(item.name))
    elif item.content_type in DANGEROUS_TYPES:
        yield Finding("attachment_dangerous", f"{safe_text(item.name)} ({item.content_type})")
