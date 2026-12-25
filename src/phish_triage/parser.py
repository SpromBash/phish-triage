"""Turn an .eml file into plain data. Nothing here opens a link or runs an attachment.

Every byte of the email is written by a possible attacker, so reading is defensive:
what cannot be read becomes a warning, never a crash and never silence.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header, make_header
from email.headerregistry import HeaderRegistry
from email.message import Message
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

MAX_EMAIL_BYTES = 25 * 1024 * 1024
MAX_HEADER_CHARS = 2_000
# Python's HTML reader can take minutes on markup broken on purpose.
MAX_HTML_SECONDS = 3.0  # per email
HTML_CHUNK = 4_096
MAX_HTML_TAG = 2_000_000  # characters of one unfinished tag or comment
MAX_LINKS = 100
MAX_PARTS = 200

IGNORED_SCHEMES = ("mailto:", "tel:", "sms:", "cid:", "#")
URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)


@dataclass(frozen=True)
class Link:
    url: str
    text: str = ""  # what the reader sees; empty for a URL written in plain text


@dataclass(frozen=True)
class Attachment:
    name: str
    content_type: str
    size: int
    sha256: str


@dataclass
class Email:
    path: Path
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    subject: str = ""
    date: str = ""
    auth_results: list[str] = field(default_factory=list)  # top of the email first
    text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # content left out: makes the verdict partial
    warnings: list[str] = field(default_factory=list)  # other oddities
    error: str = ""  # set when the email could not be analysed at all


def find_emails(path: Path) -> list[Path]:
    """The file itself, or the .eml files directly inside a folder."""
    if path.is_dir():
        return sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() == ".eml")
    return [path]


def read_email(path: Path) -> Email:
    try:
        if path.stat().st_size > MAX_EMAIL_BYTES:
            return Email(path, error=f"larger than {MAX_EMAIL_BYTES // 1024**2} MB")
        return parse_email(path.read_bytes(), path)
    except OSError as exc:
        return Email(path, error=f"cannot read the file ({type(exc).__name__})")
    except Exception as exc:  # a hostile email must not stop the rest of the folder
        return Email(path, error=f"cannot parse the email ({type(exc).__name__})")


def parse_email(raw: bytes, path: Path = Path("-")) -> Email:
    if not raw.strip():
        return Email(path, error="empty file")
    msg = message_from_bytes(raw)
    if not msg.keys():
        return Email(path, error="no headers: this does not look like an email")

    email = Email(path)
    for name in ("From", "Reply-To", "Return-Path", "To", "Subject"):
        if len(_unfold(msg.get(name, ""))) > MAX_HEADER_CHARS:
            email.unread.append(f"{name} header is abnormally long: it was not interpreted")
    senders = _addresses(msg, "From")
    email.from_name, email.from_address = senders[0]
    email.reply_to = _addresses(msg, "Reply-To")[0][1]
    email.return_path = _addresses(msg, "Return-Path")[0][1]
    email.to = _header(msg, "To")
    email.subject = _header(msg, "Subject")
    email.date = _header(msg, "Date")
    email.auth_results = [_unfold(v) for v in msg.get_all("Authentication-Results", [])]
    if not email.from_address:
        email.warnings.append("no valid From address")
    if len(msg.get_all("From", [])) > 1 or len(senders) > 1:
        email.warnings.append("more than one sender in From: only the first one was read")

    _read_body(msg, email)
    return email


# --- headers -----------------------------------------------------------------


def _unfold(value: object) -> str:
    return re.sub(r"[\r\n]+", "", str(value)).strip()


def _header(msg: Message, name: str) -> str:
    raw = _unfold(msg.get(name, ""))
    if len(raw) > MAX_HEADER_CHARS:
        return raw
    try:
        return str(HeaderRegistry()(name, raw))
    except Exception:  # the stdlib parser can raise on malformed headers
        return raw


def _addresses(msg: Message, name: str) -> list[tuple[str, str]]:
    """(display name, address) pairs of a header. Always at least one, maybe empty.

    The address is located before decoding the name. Decoding first would let an
    encoded name such as "boss@bank.test <boss@bank.test>" pass as the address.
    """
    raw = _unfold(msg.get(name, ""))
    if len(raw) > MAX_HEADER_CHARS:
        return [("", "")]
    try:
        found = [(a.display_name, a.addr_spec) for a in HeaderRegistry()(name, raw).addresses]
    except Exception:  # Return-Path is not parsed as an address, or the header is malformed
        display, address = parseaddr(raw)
        found = [(_decode_words(display), address)]
    return [(n, a if "@" in a else "") for n, a in found] or [("", "")]


def _decode_words(value: str) -> str:
    if len(value) > MAX_HEADER_CHARS:
        return value
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


# --- body, links and attachments ---------------------------------------------


def _leaf_parts(msg: Message) -> Iterator[Message]:
    """Parts in reading order. An attached email stays one part: it is not opened."""
    pending = [msg]
    while pending:
        part = pending.pop()
        if part.get_content_maintype() == "multipart" and part.is_multipart():
            pending.extend(reversed(part.get_payload()))
        else:
            yield part


def _read_body(msg: Message, email: Email) -> None:
    plain: list[str] = []
    html: list[str] = []
    for number, part in enumerate(_leaf_parts(msg), 1):
        if number > MAX_PARTS:
            email.unread.append(f"more than {MAX_PARTS} parts: the rest were not read")
            break
        try:
            _read_part(part, email, plain, html)
        except Exception as exc:
            email.unread.append(f"part {number} could not be read ({type(exc).__name__})")
        if part.defects:
            names = ", ".join(sorted({type(d).__name__ for d in part.defects}))
            email.warnings.append(f"part {number} is malformed ({names})")

    links: list[Link] = []
    texts: list[str] = []
    deadline = time.monotonic() + MAX_HTML_SECONDS
    for source in html:
        page = _HtmlReader()
        unread = page.read(source, deadline)
        links += page.links
        if unread:
            email.unread.append("HTML broken or too complex: part was only searched for URLs")
            links += [Link(url) for url in _urls_in(unread)]
        links += [Link(url) for url in _urls_in(page.loose_text())]
        texts.append(page.all_text())
    for source in plain:
        links += [Link(url) for url in _urls_in(source)]

    # The plain part usually repeats the HTML links: keep the ones with visible text.
    with_text = {link.url for link in links if link.text}
    unique = [x for x in dict.fromkeys(links) if x.text or x.url not in with_text]
    if len(unique) > MAX_LINKS:
        email.unread.append(f"{len(unique)} links found: only the first {MAX_LINKS} were kept")
    email.links = unique[:MAX_LINKS]
    email.text = "\n".join(plain + texts).strip()
    if not email.text and not email.attachments:
        email.warnings.append("the email has no readable content")


def _read_part(part: Message, email: Email, plain: list[str], html: list[str]) -> None:
    kind = part.get_content_type()
    name = _decode_words(part.get_filename("") or "")
    is_attachment = part.get_content_disposition() == "attachment" or bool(name)

    if part.is_multipart():  # an attached email (message/rfc822)
        data = b"".join(p.as_bytes() for p in part.get_payload())
        email.unread.append("contains an attached email: extract it and analyse it separately")
        is_attachment = True
    else:
        data = part.get_payload(decode=True) or b""

    if is_attachment or kind not in ("text/plain", "text/html"):
        if data or name:
            digest = hashlib.sha256(data).hexdigest()
            email.attachments.append(Attachment(name or "(no name)", kind, len(data), digest))
        return

    charset = part.get_content_charset("utf-8")
    try:
        content = data.decode(charset, errors="replace")
    except (LookupError, ValueError):
        content = data.decode("utf-8", errors="replace")
        email.warnings.append("unknown text encoding: read as UTF-8")
    (html if kind == "text/html" else plain).append(content)


def _urls_in(text: str) -> list[str]:
    return [_normalise(m.group().rstrip(".,;:!?)]}")) for m in URL_IN_TEXT.finditer(text)]


def _normalise(url: str) -> str:
    """Write the URL as a browser would read it, so tricks in its spelling do not hide it."""
    url = re.sub(r"[\t\r\n]", "", url).strip("".join(map(chr, range(33))))
    address, mark, rest = re.match(r"([^?#]*)([?#]?)(.*)", url, re.DOTALL).groups()
    if re.match(r"https?:|[\\/]{2}|www\.", address, re.IGNORECASE):
        address = address.replace("\\", "/")
        address = re.sub(r"^(https?):/*", lambda m: m[1].lower() + "://", address, flags=re.I)
        address = re.sub(r"^(?=//)", "https:", address)
        address = re.sub(r"^(?=www\.)", "http://", address, flags=re.IGNORECASE)
    return address + mark + rest


class _OutOfTime(Exception):
    pass


class _HtmlReader(HTMLParser):
    """Collects links with their visible text. Never loads anything."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[Link] = []
        self._base = ""
        self._href: str | None = None
        self._label: list[str] = []
        self._all: list[str] = []
        self._loose: list[str] = []
        self._hidden = 0  # inside <script> or <style>

    def read(self, source: str, deadline: float) -> str:
        """Read in small pieces until the deadline. Returns what was left unread."""
        self._deadline = deadline
        position = 0
        finished = False
        with contextlib.suppress(_OutOfTime):
            while position < len(source) and len(self.rawdata) <= MAX_HTML_TAG:
                self._check_time()
                position += HTML_CHUNK
                self.feed(source[position - HTML_CHUNK : position])
            self._check_time()
            if self._take_held():
                self.goahead(0)
            # rawdata is the unfinished tail. close() is slow on a long one, so it is skipped.
            if position >= len(source) and len(self.rawdata) <= HTML_CHUNK:
                self.close()
                finished = True
        self._take_held()
        self.finish()
        return "" if finished else self.rawdata + source[position:]

    def _take_held(self) -> bool:
        """Recent Python versions hold back the end of a long unfinished piece: recover it."""
        held = getattr(self, "_pending", None)
        if not held:
            return False
        self.rawdata += "".join(held)
        held.clear()
        return True

    def _check_time(self, *_: object) -> None:
        if time.monotonic() >= self._deadline:
            raise _OutOfTime

    # Python can read several MB in one step, so the clock is also checked inside it.
    handle_comment = handle_decl = handle_pi = unknown_decl = _check_time

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._check_time()
        # Browsers keep the first of two attributes with the same name.
        values = {name: value or "" for name, value in reversed(attrs)}
        if tag in ("script", "style"):
            self._hidden += 1
        elif tag == "base" and not self._base:
            self._base = _normalise(values.get("href", ""))
        elif tag == "a":
            self.finish()
            self._href = values.get("href")
        elif tag == "area":
            self._add(values.get("href", ""), values.get("alt", ""))
        elif tag == "form":
            self._add(values.get("action", ""), "")
        elif tag in ("br", "p", "div", "tr", "td", "li"):
            self.handle_data(" ")

    def handle_endtag(self, tag: str) -> None:
        self._check_time()
        if tag in ("script", "style"):
            self._hidden = max(0, self._hidden - 1)
        elif tag == "a":
            self.finish()

    def handle_data(self, data: str) -> None:
        if self._hidden:
            return
        self._all.append(data)
        if self._href is None:
            self._loose.append(data)
        else:
            self._label.append(data)

    def finish(self) -> None:
        """Close the current <a>, also when its end tag is missing."""
        if self._href is not None:
            self._add(self._href, " ".join("".join(self._label).split()))
            self._loose.append(" ")
        self._href, self._label = None, []

    def _add(self, href: str, text: str) -> None:
        url = _normalise(href)
        if not url or url.lower().startswith(IGNORED_SCHEMES):
            return
        if self._base:
            # A malformed address is kept as written: it is evidence.
            with contextlib.suppress(ValueError):
                url = urljoin(self._base, url)
        self.links.append(Link(url, text))

    def all_text(self) -> str:
        return re.sub(r"[ \t]+", " ", "".join(self._all)).strip()

    def loose_text(self) -> str:
        """Text outside links."""
        return "".join(self._loose)
