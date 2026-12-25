"""A leak finder that always says 0 would be useless: plant leaks and see if it finds them."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "find_leaks.py"
spec = importlib.util.spec_from_file_location("find_leaks", SCRIPT)
find_leaks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(find_leaks)

EMAIL = """\
From: "Quentin Sender" <quentin@private.example>
To: me@home.example
Subject: =?utf-8?q?Your_secret_gard=C3=A9n_order?=

Write to help@private.example
"""


@pytest.mark.parametrize(("text", "matches"), [
    ("nothing here, sender@example.com", 0),
    ("from QUENTIN@private.example", 1),
    ("from quentin@private[.]example", 1),
    (r"quentin@private\[.\]example", 1),
    (r'"subject": "Your secret gard\u00e9n order"', 1),
    ("me@home.example and help@private.example", 2),
    ("by Quentin  Sender", 1),
])
def test_planted_leaks_are_found_and_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    text: str, matches: int,
) -> None:
    mine, repo = tmp_path / "mine", tmp_path / "repo"
    mine.mkdir()
    (repo / "reports").mkdir(parents=True)
    (mine / "secret file.eml").write_text(EMAIL, encoding="utf-8")
    (repo / "reports" / "a.md").write_text(text, encoding="utf-8")
    # Running git is forbidden in tests: its history is replaced by a second copy.
    monkeypatch.setattr(find_leaks, "history", lambda repo: [("history 1234 a.md", text)])
    monkeypatch.setattr("sys.argv", ["find_leaks", str(mine), str(repo)])
    with pytest.raises(SystemExit) as stop:
        find_leaks.main()
    output = capsys.readouterr().out
    assert stop.value.code == (1 if matches else 0)
    assert f"2 places: {matches * 2} match(es)." in output
    assert ("reports/a.md" in output) is bool(matches)
    assert not any(word in output.lower() for word in ("quentin", "private.example", "secret"))
