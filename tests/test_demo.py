"""The demo needs no keys and no internet: conftest.py fails the test if it connects."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from phish_triage import cli
from phish_triage.simulated import FOLDER, run_demo


@pytest.fixture(scope="module")
def results() -> dict:
    return {result.email.path.name: result for _, result in run_demo()}


def test_every_demo_email_is_shown(results: dict) -> None:
    assert set(results) == {p.name for p in FOLDER.glob("*.eml")}


@pytest.mark.parametrize(("name", "without", "with_ai", "level"), [
    ("phishing_es", 0, 30, "suspicious"),
    ("fraud_en", 0, 30, "suspicious"),
    ("injection_es", 45, 45, "suspicious"),
    ("injection_en", 20, 40, "suspicious"),
    ("phishing_en", 130, 150, "malicious"),
    ("subtle_en", 30, 45, "suspicious"),
    ("newsletter_en", 25, 25, "low risk"),
    ("legitimate_es", 0, 0, "low risk"),
])
def test_scores(results: dict, name: str, without: int, with_ai: int, level: str) -> None:
    result = results[f"{name}.eml"]
    assert (result.without_ai.score, result.verdict.score) == (without, with_ai)
    assert result.verdict.level == level


def test_simulated_quotes_go_through_the_real_validation(results: dict) -> None:
    for result in results.values():
        assert not any("discarded" in note for note in result.email.warnings)
        assert not any("AI" in item for item in result.verdict.not_checked)


def test_it_always_says_that_the_ai_is_simulated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)  # no .env here
    for name in ("ANTHROPIC_API_KEY", "VIRUSTOTAL_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(cli.app, ["demo", "--report", "out"])
    assert result.exit_code == 0
    assert not (tmp_path / ".cache").exists()  # real answers and simulated ones never mix
    markdown, data = (next((tmp_path / "out").glob(p)).read_text(encoding="utf-8")
                      for p in ("*.md", "*.json"))
    for text in (result.output, markdown):
        assert "Without AI: " in text and "With SIMULATED AI: " in text
        assert "AI: asks for money" in text
        assert text.count("AI: asks for money") == text.count("SIMULATED AI: asks for money")
    emails = json.loads(data)["emails"]
    assert all("SIMULATED AI" in e["simulated"] for e in emails)
    assert emails[0]["without_ai"] == {"verdict": "low risk", "score": 0}
