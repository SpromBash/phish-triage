from __future__ import annotations

import shutil
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from phish_triage.cli import app
from phish_triage.parser import parse_email
from phish_triage.report import Result, terminal
from phish_triage.safe import clean, defang, safe_text
from phish_triage.scoring import judge

FIXTURES = Path(__file__).parent / "fixtures"


def run(*args: object):
    return CliRunner().invoke(app, [str(a) for a in args])


def test_a_broken_email_does_not_stop_the_folder() -> None:
    result = run("analyze", FIXTURES)
    assert result.exit_code == 0
    assert "NOT ANALYSED: no headers" in result.output
    assert "hxxp://192[.]0[.]2[.]7/login" in result.output


def test_output_never_contains_a_live_link() -> None:
    output = run("analyze", FIXTURES / "phishing.eml").output
    assert "http://" not in output and "https://" not in output


def test_the_email_is_not_modified_and_nothing_is_extracted(tmp_path: Path) -> None:
    file = tmp_path / "mail.eml"
    shutil.copy(FIXTURES / "phishing.eml", file)
    before = file.read_bytes()
    assert run("analyze", tmp_path).exit_code == 0
    assert file.read_bytes() == before
    assert list(tmp_path.iterdir()) == [file]


def test_empty_folder(tmp_path: Path) -> None:
    assert run("analyze", tmp_path).exit_code == 2


def test_the_network_watch_works(forbidden_events: list[str]) -> None:
    with pytest.raises(OSError), socket.socket() as s:
        s.settimeout(0.2)
        s.connect(("127.0.0.1", 9))
    assert "socket.connect" in forbidden_events
    forbidden_events.clear()


def test_terminal_codes_and_reversed_names_become_visible() -> None:
    assert clean("a\x1b[2Jb\x07") == "a\\u001b[2Jb\\u0007"
    assert clean("factura\u202efdp.exe") == "factura\\u202efdp.exe"


def test_defang() -> None:
    assert defang("HTTPS://a.test/x.html") == "hxxps://a[.]test/x[.]html"
    assert safe_text("go to https://a.test now, 3.50") == "go to hxxps://a[.]test now, 3.50"


def test_hostile_fields_are_harmless_and_short() -> None:
    raw = ("From: \x1b[31mx <a@a.test>\nSubject: \x1b]0;pwn\x07 http://a.test\n"
           "Content-Type: text/html\n\n"
           f'<a href="https://a.test/{"x" * 5000}">\x1b[2Jhttps://b.test</a>')
    output = terminal(Result(parse_email(raw.encode()), judge([])))
    assert "\x1b" not in output and "\x07" not in output and "http" not in output
    assert max(map(len, output.splitlines())) < 700
