from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from phish_triage.checks import Finding
from phish_triage.scoring import MALICIOUS, RULES, SUSPICIOUS, judge


def found(*rules: str) -> list[Finding]:
    return [Finding(rule, f"proof of {rule}") for rule in rules]


def test_every_score_is_the_sum_of_its_reasons() -> None:
    for pair in itertools.combinations(RULES, 2):
        verdict = judge(found(*pair))
        assert verdict.score == sum(r.points for r in verdict.reasons)
        assert all(r.evidence for r in verdict.reasons)


def test_nothing_lowers_the_score() -> None:
    assert all(points > 0 for points, _ in RULES.values())


@pytest.mark.parametrize(("rules", "score", "level"), [
    ((), 0, "low risk"),
    (("link_mismatch",), 25, "low risk"),
    (("attachment_dangerous",), SUSPICIOUS, "suspicious"),
    (("link_mismatch", "display_name", "link_shortener"), 55, "suspicious"),
    (("attachment_double", "display_name"), MALICIOUS, "malicious"),
])
def test_levels(rules: tuple[str, ...], score: int, level: str) -> None:
    verdict = judge(found(*rules))
    assert (verdict.score, verdict.level) == (score, level)


def test_a_repeated_rule_counts_once_and_keeps_its_evidence() -> None:
    verdict = judge([Finding("link_ip", "one"), Finding("link_ip", "two")])
    assert verdict.score == 20
    assert verdict.reasons[0].evidence == ("one", "two")


def test_both_attachment_rules_count_as_the_highest() -> None:
    verdict = judge(found("attachment_dangerous", "attachment_double"))
    assert verdict.score == 40
    assert len(verdict.reasons[0].evidence) == 2


def test_missing_checks_do_not_change_the_score_but_change_the_advice() -> None:
    complete, partial = judge([]), judge([], ["AI: off"])
    assert complete.score == partial.score == 0
    assert partial.not_checked == ("AI: off",)
    assert "Do not close it yet" in partial.action
    assert "Do not close it yet" not in complete.action


def test_the_documentation_shows_the_real_points() -> None:
    page = (Path(__file__).parents[1] / "docs/how-it-works.md").read_text(encoding="utf-8")
    rows = {line for line in page.splitlines() if line.startswith("| ")}
    assert all(f"| {points} | {meaning} |" in rows for points, meaning in RULES.values())
