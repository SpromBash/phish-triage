from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from phish_triage import parser
from phish_triage.parser import Link, find_emails, parse_email, read_email

FIXTURES = Path(__file__).parent / "fixtures"


def mail(body: str = "hi", kind: str = "text/plain", headers: str = "From: a@a.test\n") -> bytes:
    return f"{headers}Content-Type: {kind}; charset=utf-8\n\n{body}".encode()


def html_links(body: str) -> list[Link]:
    return parse_email(mail(body, "text/html")).links


def test_reads_a_complete_email() -> None:
    email = read_email(FIXTURES / "phishing.eml")
    assert (email.from_name, email.from_address) == ("Example Bank", "security@bank.test")
    assert (email.reply_to, email.return_path) == ("help@other.test", "bounce@mailer.test")
    assert email.subject == "Tu cuenta está bloqueada"
    assert len(email.auth_results) == 1
    assert email.links == [Link("http://192.0.2.7/login", "https://www.bank.test")]
    [attachment] = email.attachments
    assert (attachment.name, attachment.size) == ("factura.pdf.exe", 5)
    assert attachment.sha256 == hashlib.sha256(b"hello").hexdigest()
    assert "Verifica tu cuenta" in email.text
    assert email.warnings == []


# --- headers


def test_an_address_hidden_in_the_encoded_name_is_not_the_sender() -> None:
    header = "From: =?utf-8?q?boss=40bank=2Etest_=3Cboss=40bank=2Etest=3E?= <x@evil.test>\n"
    email = parse_email(mail(headers=header))
    assert email.from_address == "x@evil.test"
    assert "boss@bank.test" in email.from_name


def test_two_from_headers_are_reported() -> None:
    email = parse_email(mail(headers="From: a@a.test\nFrom: b@b.test\n"))
    assert email.from_address == "a@a.test"
    assert any("more than one sender" in w for w in email.warnings)


@pytest.mark.parametrize("value", ["", "<>", "nobody", "<@>,;:", "=?utf-8?b?%%%?=", "a@[", '"'])
def test_malformed_from_does_not_crash(value: str) -> None:
    email = parse_email(mail(headers=f"From: {value}\nSubject: x\n"))
    assert email.error == ""
    assert email.subject == "x"


# --- links


def test_links_from_html_and_text() -> None:
    assert html_links('<a href="https://a.test/x"><b>Click</b> here</a> or https://b.test.') == [
        Link("https://a.test/x", "Click here"), Link("https://b.test"),
    ]
    assert parse_email(mail("see (https://a.test/x), www.b.test")).links == [
        Link("https://a.test/x"), Link("http://www.b.test"),
    ]


@pytest.mark.parametrize(("href", "expected"), [
    ("https:\\\\evil.test\\a", "https://evil.test/a"),
    ("HTTPS:/evil.test", "https://evil.test"),
    ("//evil.test/a", "https://evil.test/a"),
    (" ht\ntps://evil.test", "https://evil.test"),
    ("https&#58;//evil.test", "https://evil.test"),
    ("https://a.test/?next=b\\c", "https://a.test/?next=b\\c"),
    ("javascript:alert(1)", "javascript:alert(1)"),
])
def test_disguised_links_are_read_like_a_browser(href: str, expected: str) -> None:
    assert html_links(f'<a href="{href}">x</a>') == [Link(expected, "x")]


def test_forms_unclosed_links_and_base() -> None:
    assert html_links('<form action="https://evil.test/post"><input></form>') == [
        Link("https://evil.test/post")]
    assert html_links('<a href="https://a.test">one<a href="https://b.test">two') == [
        Link("https://a.test", "one"), Link("https://b.test", "two")]
    assert html_links('<base href="https://evil.test/"><a href="login">x</a>') == [
        Link("https://evil.test/login", "x")]


def test_harmless_schemes_and_scripts_are_ignored() -> None:
    body = '<a href="mailto:a@a.test">m</a><a href="#top">t</a><script>"https://s.test"</script>'
    assert html_links(body) == []


def test_link_limit_is_reported() -> None:
    email = parse_email(mail("\n".join(f"https://a.test/{n}" for n in range(150))))
    assert len(email.links) == parser.MAX_LINKS
    assert any("150 links found" in w for w in email.unread)


# --- attachments and odd content


def test_attached_email_is_listed_but_not_opened() -> None:
    raw = (b"From: a@a.test\nContent-Type: multipart/mixed; boundary=B\n\n--B\n"
           b"Content-Type: message/rfc822\n\nFrom: x@x.test\n\nhttps://inner.test\n--B--\n")
    email = parse_email(raw)
    assert [a.content_type for a in email.attachments] == ["message/rfc822"]
    assert email.links == []
    assert any("attached email" in w for w in email.unread)


def test_encoded_attachment_name() -> None:
    raw = (b"From: a@a.test\nContent-Type: application/pdf\n"
           b'Content-Disposition: attachment; filename="=?utf-8?b?ZmFjdHVyYS5leGU=?="\n\nx')
    assert parse_email(raw).attachments[0].name == "factura.exe"


@pytest.mark.parametrize("charset", ["nope", "zlib", "idna", "undefined"])
def test_unknown_charset_is_reported(charset: str) -> None:
    raw = f"From: a@a.test\nContent-Type: text/plain; charset={charset}\n\nhola ".encode() + b"\xff"
    email = parse_email(raw)
    assert "hola" in email.text
    assert any("encoding" in w for w in email.warnings)


def test_empty_broken_and_binary_files() -> None:
    assert parse_email(b" \n").error == "empty file"
    assert read_email(FIXTURES / "broken.eml").error.startswith("no headers")
    assert parse_email(bytes(range(256)) * 10).error
    assert parse_email(b"From: a@a.test\n\n").warnings == ["the email has no readable content"]


def test_unterminated_multipart_is_reported() -> None:
    email = parse_email(b"From: a@a.test\nContent-Type: multipart/mixed\n\nhttps://a.test")
    assert any("malformed" in w for w in email.warnings)


def test_oversized_and_missing_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "big.eml"
    file.write_bytes(mail("x" * 2000))
    monkeypatch.setattr(parser, "MAX_EMAIL_BYTES", 1000)
    assert "larger than" in read_email(file).error
    assert "cannot read" in read_email(tmp_path / "missing.eml").error


def test_find_emails(tmp_path: Path) -> None:
    for name in ("b.eml", "a.EML", "notes.txt"):
        (tmp_path / name).write_bytes(b"")
    assert [p.name for p in find_emails(tmp_path)] == ["a.EML", "b.eml"]


@pytest.mark.parametrize("junk", [
    "<!--", "<a ", "<a href='x", "</a ", "<![CDATA[", "<!", "<script>", "<div>", "&#",
])
def test_hostile_html_does_not_hang(junk: str) -> None:
    start = time.perf_counter()
    email = parse_email(mail(junk * (1_000_000 // len(junk)), "text/html"))
    assert time.perf_counter() - start < 10
    assert email.error == ""


def test_links_in_unread_html_are_still_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parser, "MAX_HTML_SECONDS", -1.0)  # out of time from the start
    email = parse_email(mail('<a href="https://evil.test/x">x</a>', "text/html"))
    assert Link("https://evil.test/x") in email.links
    assert any("HTML broken" in w for w in email.unread)


def test_long_normal_html_is_read_completely() -> None:
    picture = f'<img src="data:image/png;base64,{"A" * 300_000}">'
    email = parse_email(mail(picture + '<a href="https://a.test">end</a>', "text/html"))
    assert email.links == [Link("https://a.test", "end")]
    assert email.warnings == []


def test_a_link_at_the_end_of_long_broken_html_is_not_lost() -> None:
    broken = f'<img src="{"A" * 300_000} https://evil.test/x '  # the tag never ends
    email = parse_email(mail(broken, "text/html"))
    assert Link("https://evil.test/x") in email.links
    assert any("HTML broken" in w for w in email.unread)


LINKS = '<a href="https://a.test">x</a>' * 250_000  # 7.5 MB
HALF = 4_096 * 2**11  # where recent Python versions stop to read an unfinished piece


@pytest.mark.parametrize("source", [
    # Much work arrives at once: a long comment that ends late, followed by many tags.
    LINKS[:6_000_000] + "<!--" + "A" * (HALF - 4) + "-->" + LINKS,
    LINKS[:6_000_000] + "<!--" + "A" * (HALF - 4) + "-->" + "<!---->" * 1_000_000,
    "<a " * 7_000_000,  # one tag that never ends
], ids=["late-links", "late-comments", "endless-tag"])
def test_long_hostile_html_respects_the_time_limit(source: str) -> None:
    page = parser._HtmlReader()
    start = time.monotonic()
    unread = page.read(source + " https://evil.test/end ", start + parser.MAX_HTML_SECONDS)
    # The clock cannot stop a single search inside Python: one second of margin for it.
    assert time.monotonic() - start < parser.MAX_HTML_SECONDS + 1
    assert "https://evil.test/end" in unread + page.loose_text()


@pytest.mark.parametrize("piece", ["<a>", "</a>", "<!--x-->", "<!doctype x>", "<?x>"])
def test_the_clock_is_checked_inside_a_long_step(piece: str) -> None:
    page = parser._HtmlReader()
    page._deadline = 0.0  # already out of time
    with pytest.raises(parser._OutOfTime):
        page.feed(piece)


def test_two_senders_in_one_from_header() -> None:
    email = parse_email(mail(headers="From: a@a.test, b@b.test\n"))
    assert email.from_address == "a@a.test"
    assert any("more than one sender" in w for w in email.warnings)


@pytest.mark.parametrize("junk", ["a@", "(", '"', "<", "=?utf-8?q?a?= ", "a,", "\\", "[", "a:"])
def test_hostile_headers_do_not_hang(junk: str) -> None:
    value = junk * (200_000 // len(junk))
    start = time.perf_counter()
    parse_email(mail(headers=f"From: {value}\nSubject: {value}\nTo: {value}\n"))
    assert time.perf_counter() - start < 10
