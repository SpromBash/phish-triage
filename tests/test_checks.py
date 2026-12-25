from __future__ import annotations

import time
from pathlib import Path

import pytest

from phish_triage.checks import (
    check_authentication,
    lookalike,
    org_domain,
    run_checks,
    split_host,
)
from phish_triage.parser import Attachment, Email, Link

BRANDS = {"examplebank": frozenset({"examplebank.test"}), "acmepay": frozenset({"acmepay.test"})}


def rules(**fields: object) -> list[str]:
    fields = {"from_address": "a@shop.test", **fields}
    return [f.rule for f in run_checks(Email(Path("x.eml"), **fields), BRANDS)]


def link_rules(url: str, text: str = "") -> list[str]:
    found = rules(links=[Link(url, text)])
    return [r for r in found if r != "links_elsewhere"]  # it looks at all links together


def attachment_rules(name: str, kind: str = "application/octet-stream") -> list[str]:
    return rules(attachments=[Attachment(name, kind, 1, "0" * 64)])


# --- authentication


def auth(*headers: str, server: str = "mx.example.com") -> tuple[list[str], str]:
    findings, missing = check_authentication(Email(Path("x"), auth_results=list(headers)), server)
    return [f.rule for f in findings], missing


GOOD = "mx.example.com; spf=pass smtp.mailfrom=a.test; dkim=pass header.d=a.test; dmarc=pass"


def test_authentication_needs_a_trusted_server() -> None:
    forged = GOOD.replace("pass", "fail")
    assert auth(forged, server="") == ([], "no trusted server given")
    assert auth(forged, server="mx.other.test") == ([], "no result from the trusted server")
    assert auth(server="mx.example.com") == ([], "no result from the trusted server")


def test_authentication_results() -> None:
    assert auth(GOOD) == ([], "")
    assert auth(GOOD.replace("dmarc=pass", "dmarc=fail")) == (["dmarc_fail"], "")
    assert auth(GOOD.replace("spf=pass", "spf=softfail")) == (["spf_dkim_fail"], "")
    # All three fail: DMARC already includes the other two.
    assert auth(GOOD.replace("pass", "fail")) == (["dmarc_fail"], "")


def test_only_the_top_header_of_the_trusted_server_is_believed() -> None:
    real = GOOD.replace("pass", "fail")
    assert auth("other.test; dmarc=pass", real, GOOD) == (["dmarc_fail"], "")


def test_pass_hidden_in_a_comment_or_quotes_is_ignored() -> None:
    header = 'mx.example.com; dmarc=fail (x; dmarc=pass (y); dmarc=pass) a="; dmarc=pass"; spf=pass'
    assert auth(header) == (["dmarc_fail"], "no valid result for DKIM")


def test_missing_and_failed_lookups_are_not_a_pass() -> None:
    assert auth("mx.example.com; none") == ([], "no valid result for SPF, DKIM, DMARC")
    assert auth(GOOD.replace("dmarc=pass", "dmarc=temperror"))[1] == "no valid result for DMARC"


# --- sender


def test_reply_to_and_return_path() -> None:
    assert rules(reply_to="x@other.test", return_path="b@mail.test") == ["reply_to", "return_path"]
    assert rules(reply_to="x@help.shop.test", return_path="b@bounce.shop.test") == []
    assert rules() == []


@pytest.mark.parametrize(("name", "expected"), [
    ("ExampleBank Support", ["display_name"]),
    ("boss@examplebank.test", ["display_name"]),
    ("www.other.test", ["display_name"]),
    ("Shop.test", []),
    ("Dr. J.Smith, report.pdf", []),
    ("", []),
])
def test_display_name(name: str, expected: list[str]) -> None:
    assert rules(from_name=name) == expected


def test_a_brand_writing_from_its_own_domain_is_fine() -> None:
    assert rules(from_name="ExampleBank", from_address="a@mail.examplebank.test") == []


# --- links


@pytest.mark.parametrize(("url", "text", "expected"), [
    ("https://evil.test/", "https://www.bank.test/login", ["link_mismatch"]),
    ("https://evil.test/", "bank.test", ["link_mismatch"]),
    ("https://bank.test@evil.test/", "Log in", ["link_mismatch"]),
    ("https://www.bank.test/a", "bank.test", []),
    ("https://a.test/?u=b.test", "https://a.test/?u=b.test", []),
    ("https://a.test/b.com", "a.test/b.com", []),
    ("https://a.test/x", "Download report.pdf", []),
])
def test_visible_text_against_destination(url: str, text: str, expected: list[str]) -> None:
    assert link_rules(url, text) == expected


@pytest.mark.parametrize("host", [
    "192.0.2.7", "192.0.2.7:8080", "3221225991", "0xc0000207", "0xc0.0.2.7", "0300.0.2.7",
    "[2001:db8::1]", "user@192.0.2.7", "%31%39%32.0.2.7",
])
def test_ip_addresses_in_any_notation(host: str) -> None:
    assert link_rules(f"http://{host}/x") == ["link_ip"]


def test_punycode_and_shorteners() -> None:
    assert link_rules("https://xn--espaa-rta.test/") == ["link_punycode"]
    assert link_rules("https://españa.test/") == ["link_punycode"]
    assert link_rules("https://bit.ly/abc") == ["link_shortener"]
    assert link_rules("https://notbit.ly/abc") == []


def test_not_a_web_address() -> None:
    assert split_host("javascript:alert(1)") == ("", "")
    assert link_rules("javascript:alert('https://bank.test')", "x") == []


# --- brands


@pytest.mark.parametrize("host", [
    "examplebank.example.net", "examplebank-login.test", "www.examplebank.test.evil.test",
    "examp1ebank.test", "exampelbank.test", "examplebannk.test", "myexamplebank.test",
    "acmepаy.test",  # with a Cyrillic "а"
    "xn--acmepy-6nf.test", "acrnepay.test",
])
def test_lookalike_domains(host: str) -> None:
    assert lookalike(host, BRANDS)


@pytest.mark.parametrize("host", [
    "examplebank.test", "login.examplebank.test", "example.com", "bank.test", "acme.test",
    "192.0.2.7", "", "localhost",
])
def test_domains_that_are_not_lookalikes(host: str) -> None:
    assert lookalike(host, BRANDS) == ""


@pytest.mark.parametrize(("brand", "official", "fake"), [
    ("Correos", "correos.es", "correos-envio.test"),
    ("Agencia Tributaria", "sede.agenciatributaria.gob.es", "agenciatributaria-renta.test"),
    ("DGT", "sede.dgt.gob.es", "dgt-multas.test"),
    ("CaixaBank", "www.caixabank.es", "caixabank-clientes.test"),
    ("BBVA", "www.bbva.es", "bbva.acceso.test"),
    ("Santander", "www.bancosantander.es", "santander-seguro.test"),
])
def test_spanish_brands(brand: str, official: str, fake: str) -> None:
    def seen(name: str, domain: str) -> list[str]:
        email = Email(Path("x"), from_name=name, from_address=f"a@{domain}")
        return [f.rule for f in run_checks(email)]

    assert seen(f"{brand} informa", official) == []
    assert seen(f"{brand} informa", fake) == ["display_name", "lookalike"]
    assert seen(f"{brand} informa", "shop.test") == ["display_name"]


def test_org_domain() -> None:
    assert org_domain("a.b.shop.co.uk") == "shop.co.uk"
    assert org_domain("a.b.shop.test") == "shop.test"
    assert org_domain("shop.es") == "shop.es"


# --- attachments


@pytest.mark.parametrize(("name", "expected"), [
    ("invoice.exe", ["attachment_dangerous"]),
    ("invoice.pdf.exe", ["attachment_double"]),
    ("invoice.PDF   .EXE. ", ["attachment_double"]),
    ("invoice\u202efdp.exe", ["attachment_dangerous"]),
    ("macro.docm", ["attachment_dangerous"]),
    ("report.v2.pdf", []),
    ("backup.tar.gz", []),
    ("exe", []),
])
def test_attachments(name: str, expected: list[str]) -> None:
    assert attachment_rules(name) == expected


def test_dangerous_type_with_an_innocent_name() -> None:
    assert attachment_rules("invoice", "application/x-msdownload") == ["attachment_dangerous"]


@pytest.mark.parametrize("junk", ["a", "a.", "a-", "-a.", "www.", "é"])
def test_hostile_text_does_not_hang(junk: str) -> None:
    text = junk * (300_000 // len(junk))
    start = time.perf_counter()
    rules(from_name=text, links=[Link(f"https://{text}/", text)])
    assert time.perf_counter() - start < 10


@pytest.mark.parametrize(("links", "found"), [
    (["https://other.test/"], True),
    (["https://other.test/", "https://mail.shop.test/"], False),
    (["http://203.0.113.5/"], False),  # an IP address has its own rule
    ([], False),
])
def test_links_that_never_go_to_the_sender(links: list[str], found: bool) -> None:
    email = Email(Path("x"), from_address="a@shop.test", links=[Link(u) for u in links])
    assert ("links_elsewhere" in {f.rule for f in run_checks(email)}) is found


@pytest.mark.parametrize(("text", "found"), [
    ("Hello " + "aB3" * 40, True),
    ("Hello " + "a" * 500, False),
    ("aB3" * 20, False),
    ("https://shop.test/" + "aB3" * 100, False),
])
def test_random_filler_text(text: str, found: bool) -> None:
    rules = {f.rule for f in run_checks(Email(Path("x"), text=text))}
    assert ("filler_text" in rules) is found
