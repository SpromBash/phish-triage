"""Make text written by an attacker safe to show."""

from __future__ import annotations

import re
import unicodedata

from phish_triage.parser import URL_IN_TEXT

MAX_FIELD = 200


def clean(text: str) -> str:
    """Make invisible characters visible: terminal codes, and marks that reverse text."""
    text = re.sub(r"[\t\r\n]+", " ", text)
    return "".join(
        c if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else _escape(c)
        for c in text
    )


def _escape(char: str) -> str:
    code = ord(char)
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def shorten(text: str) -> str:
    return text if len(text) <= MAX_FIELD else text[:MAX_FIELD] + "... (cut)"


def _defang(address: str) -> str:
    address = re.sub(
        r"^http(s?)", lambda m: "hxxp" + m[1].lower(), clean(address), flags=re.IGNORECASE
    )
    return address.replace(".", "[.]")


def defang(address: str) -> str:
    """https://a.test -> hxxps://a[.]test. Also for domains and email addresses."""
    return shorten(_defang(address))


def safe_text(text: str) -> str:
    """Free text from the email: cleaned, shortened, and with its links defanged."""
    return shorten(URL_IN_TEXT.sub(lambda m: _defang(m.group()), clean(text)))


def markdown(text: str) -> str:
    """Escape Markdown, so that the email cannot add links, images or headings to a report."""
    return re.sub(r"([\\`*_{}\[\]()<>#+\-!|~&$])", r"\\\1", text)
