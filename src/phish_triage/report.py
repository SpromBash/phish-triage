"""Show an email without letting it act on the reader's terminal."""

from __future__ import annotations

import re
import unicodedata

from phish_triage.parser import URL_IN_TEXT, Email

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


def defang(address: str) -> str:
    """https://a.test -> hxxps://a[.]test. Also for domains and email addresses."""
    address = re.sub(
        r"^http(s?)", lambda m: "hxxp" + m[1].lower(), clean(address), flags=re.IGNORECASE
    )
    return address.replace(".", "[.]")


def safe_text(text: str) -> str:
    """Free text from the email: cleaned, shortened, and with its links defanged."""
    text = URL_IN_TEXT.sub(lambda m: defang(m.group()), clean(text))
    return shorten(text)


def shorten(text: str) -> str:
    return text if len(text) <= MAX_FIELD else text[:MAX_FIELD] + "... (cut)"


def render(email: Email) -> str:
    lines = [f"=== {safe_text(email.path.name)}"]
    if email.error:
        return "\n".join([*lines, f"  NOT ANALYSED: {email.error}"])

    sender = f"{safe_text(email.from_name)} <{shorten(defang(email.from_address)) or '-'}>".strip()
    lines += [
        f"  From:         {sender}",
        f"  Reply-To:     {shorten(defang(email.reply_to)) or '-'}",
        f"  Return-Path:  {shorten(defang(email.return_path)) or '-'}",
        f"  Subject:      {safe_text(email.subject) or '-'}",
        f"  Date:         {safe_text(email.date) or '-'}",
        f"  Auth results: {len(email.auth_results)} header(s), not verified",
        f"  Links:        {len(email.links)}",
    ]
    for link in email.links:
        label = f'"{safe_text(link.text)}" -> ' if link.text else ""
        lines.append(f"    - {label}{shorten(defang(link.url))}")
    lines.append(f"  Attachments:  {len(email.attachments)}")
    for item in email.attachments:
        kind = shorten(clean(item.content_type))
        lines.append(f"    - {safe_text(item.name)} ({kind}, {item.size} bytes)")
        lines.append(f"      sha256 {item.sha256}")
    lines += [f"  ! {warning}" for warning in email.warnings]
    return "\n".join(lines)
