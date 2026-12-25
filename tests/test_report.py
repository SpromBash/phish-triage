from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from phish_triage.cli import app, triage
from phish_triage.report import summary, terminal, to_json, to_markdown

FIXTURES = Path(__file__).parent / "fixtures"
HOSTILE = (
    "From: \"![x](https://evil.test/p.png)\" <a@shop.test>\n"
    "Subject: </td><script>alert(1)</script> [click](https://evil.test) | `code` \x1b[2J\n"
    "Content-Type: text/html\n\n"
    '<a href="https://evil.test/a|b`c)">[x](https://bank.test)</a>'
)


def hostile(tmp_path: Path):
    file = tmp_path / "x](y).eml"
    file.write_text(HOSTILE, encoding="utf-8")
    return triage(file)


def test_verdict_says_it_is_partial_and_what_is_missing() -> None:
    text = terminal(triage(FIXTURES / "phishing.eml"))
    assert "PARTIAL" in text
    for name in ("VirusTotal", "AI", "Authentication"):
        assert f"- {name}" in text


def test_content_left_out_makes_the_verdict_partial(tmp_path: Path) -> None:
    file = tmp_path / "many.eml"
    file.write_text("From: a@a.test\n\n" + "\n".join(f"https://a.test/{n}" for n in range(150)))
    assert any(i.startswith("Content: 150 links") for i in triage(file).verdict.not_checked)


def test_reports_never_contain_live_links_or_markup(tmp_path: Path) -> None:
    results = [hostile(tmp_path), triage(FIXTURES / "phishing.eml")]
    for text in (to_markdown(results), to_json(results), terminal(results[0])):
        assert "http://" not in text and "https://" not in text and "\x1b" not in text
    page = to_markdown(results)
    assert "<script>" not in page and "](" not in page.replace("\\](", "").replace("]\\(", "")


def test_markdown_table_adds_up() -> None:
    result = triage(FIXTURES / "phishing.eml", "mx.example.com")
    page = to_markdown([result])
    rows = [line.split(" | ")[0].strip("| ") for line in page.splitlines() if line.startswith("| ")]
    points = [int(cell) for cell in rows if cell.isdigit()]
    assert sum(points) == result.verdict.score
    assert f"**{result.verdict.score}**" in page


def test_json_report_leaves_out_recipients_and_body() -> None:
    text = to_json([triage(FIXTURES / "phishing.eml"), triage(FIXTURES / "broken.eml")])
    first, second = json.loads(text)["emails"]  # sorted by the caller
    assert first["score"] == sum(r["points"] for r in first["reasons"])
    assert first["partial"] is True
    assert second == {"file": "broken.eml", "error": second["error"]}
    assert "ana@example" not in text.lower() and "Verifica" not in text


def test_report_files_are_only_written_on_request(tmp_path: Path) -> None:
    run = CliRunner().invoke
    target = tmp_path / "out"
    assert run(app, ["analyze", str(FIXTURES)]).exit_code == 0
    assert not target.exists()
    assert run(app, ["analyze", str(FIXTURES), "--report", str(target)]).exit_code == 0
    assert sorted(p.suffix for p in target.iterdir()) == [".json", ".md"]


def test_summary() -> None:
    results = [triage(FIXTURES / "broken.eml"), triage(FIXTURES / "phishing.eml")]
    assert summary(results) == (
        "2 email(s): 1 malicious, 1 not analysed. Partial verdicts: 1.")
