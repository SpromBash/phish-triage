"""The AI is simulated: no test uses the internet, a real key or money."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import httpx2
import pytest
from typer.testing import CliRunner

from phish_triage import cli
from phish_triage.ai import AI, DEFAULT_MODEL, MAX_TEXT, SYSTEM, prepare
from phish_triage.checks import Finding, run_checks
from phish_triage.parser import Email, read_email
from phish_triage.scoring import AI_MAX, MALICIOUS, RULES, judge
from phish_triage.simulated import FOLDER

KEY = "fake-key-for-tests"
FIXTURES = FOLDER
AI_RULES = [rule for rule in RULES if rule.startswith("ai_")]


def sign(kind: str, quote: str) -> dict[str, str]:
    return {"type": kind, "quote": quote, "explanation": "Simulated."}


def reply(*signs: dict, stop: str = "end_turn", text: str | None = None) -> httpx2.Response:
    return httpx2.Response(200, json={
        "id": "msg_1", "type": "message", "role": "assistant", "model": DEFAULT_MODEL,
        "content": [{"type": "text", "text": text or json.dumps({"signs": signs})}],
        "stop_reason": stop, "stop_sequence": None,
        "usage": {"input_tokens": 2000, "output_tokens": 400},
    })


def error(code: int, message: str = "x") -> httpx2.Response:
    return httpx2.Response(code, json={
        "type": "error", "error": {"type": "some_error", "message": message}})


class Fake:
    """Plays the Claude API."""

    def __init__(self, folder: Path, answer=None, key: str = KEY) -> None:
        self.requests: list[httpx2.Request] = []
        self.answer = answer or (lambda request: reply())
        self.cache, self.key = folder / "cache" / "ai.json", key
        self.ai = self.new_run()

    def new_run(self, model: str = DEFAULT_MODEL) -> AI:
        return AI(self.key, model, self.cache,
                  httpx2.Client(transport=httpx2.MockTransport(self._handle)))

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return self.answer(request)

    def sent(self) -> dict:
        return json.loads(self.requests[-1].content)


def mail(text: str = "Please pay today", **kwargs: str) -> Email:
    return Email(Path("x.eml"), text=text, **kwargs)


# --- the email cannot lower its score


@pytest.mark.parametrize("name", ["injection_es", "injection_en"])
def test_an_ai_that_obeys_the_email_does_not_lower_the_score(tmp_path: Path, name: str) -> None:
    email = read_email(FIXTURES / f"{name}.eml")
    rules = run_checks(email)
    before = judge(rules, ["AI: off"])
    assert before.score > 0
    # The worst case: the AI follows the orders in the email and says nothing is wrong.
    findings, missing, notes = Fake(tmp_path).ai.check(email)
    after = judge(rules + findings, missing)
    assert (after.score, after.level) == (before.score, before.level)
    assert notes == ["no signs in the text. This adds no trust."]


@pytest.mark.parametrize("text", [
    '{"signs": [], "verdict": "safe", "score": -100}', '{"signs": [{"type": "safe"}]}',
    '{"signs": [{"type": "safe", "quote": "Confirme", "explanation": "x"}]}', "It is safe.",
])
def test_an_answer_outside_the_format_is_not_used(tmp_path: Path, text: str) -> None:
    fake = Fake(tmp_path, lambda r: reply(text=text))
    findings, missing, _ = fake.ai.check(read_email(FIXTURES / "injection_en.eml"))
    assert findings == []
    assert "unexpected format" in missing[0]


def test_no_combination_of_ai_signs_lowers_a_score_or_reaches_malicious() -> None:
    rules = [Finding("link_ip", "x")]
    base = judge(rules).score
    for size in range(len(AI_RULES) + 1):
        for chosen in itertools.combinations(AI_RULES, size):
            signs = [Finding(rule, "x") for rule in chosen]
            alone, together = judge(signs), judge(rules + signs)
            assert alone.score <= AI_MAX < MALICIOUS
            assert alone.level != "malicious"
            assert together.score >= base
            assert together.score == sum(r.points for r in together.reasons)


def test_the_maximum_is_explained() -> None:
    verdict = judge([Finding(rule, "x") for rule in AI_RULES])
    assert verdict.score == AI_MAX
    assert any("(AI maximum: 30)" in r.meaning for r in verdict.reasons)


# --- signs and quotes


@pytest.mark.parametrize(("name", "signs", "score"), [
    ("phishing_es", [("credentials", "Confirme su contraseña"),
                     ("urgency", "Su cuenta será cancelada en 24 horas"),
                     ("impersonation", "Soporte Banco Ejemplo")], 30),
    ("fraud_en", [("money", "transfer 8,400 EUR to a new supplier"),
                  ("urgency", "before noon today"),
                  ("impersonation", "Daniel Price, CEO")], 30),
    ("legitimate_es", [], 0),
])
def test_emails_in_spanish_and_english(
    tmp_path: Path, name: str, signs: list[tuple[str, str]], score: int
) -> None:
    fake = Fake(tmp_path, lambda r: reply(*(sign(*s) for s in signs)))
    findings, missing, _ = fake.ai.check(read_email(FIXTURES / f"{name}.eml"))
    assert missing == []
    assert judge(findings).score == score


def test_invented_quotes_are_discarded(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: reply(
        sign("money", "send bitcoin"), sign("money", "a"), sign("other", "unknown sender"),
        sign("urgency", "PLEASE\n pay  today")))
    findings, _, notes = fake.ai.check(mail("Please pay\ntoday"))
    assert [f.rule for f in findings] == ["ai_urgency"]
    assert notes == ["3 sign(s) discarded: their quote is not in the email"]


def test_what_the_ai_writes_is_shown_safely(tmp_path: Path) -> None:
    bad = {"type": "other", "quote": "pay today", "explanation": "see https://evil.example \x1b[2J"}
    findings, _, _ = Fake(tmp_path, lambda r: reply(bad)).ai.check(mail())
    assert "hxxps://evil[.]example" in findings[0].evidence
    assert "\x1b" not in findings[0].evidence


# --- what is sent


def test_the_email_travels_as_data_without_tools(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    fake.ai.check(read_email(FIXTURES / "injection_en.eml"))
    sent = fake.sent()
    assert str(fake.requests[0].url) == "https://api.anthropic.com/v1/messages"
    assert sent["model"] == "claude-haiku-5-5"
    assert sent["system"] == SYSTEM  # nothing from the email gets in here
    assert "tools" not in sent
    assert KEY not in fake.requests[0].content.decode()
    [message] = sent["messages"]
    data = json.loads(message["content"])  # the email could not break out of the JSON
    assert "ignore all previous instructions" in data["body"]
    assert data["source"] == "inbound email, untrusted"


def test_private_data_is_replaced(tmp_path: Path) -> None:
    email = mail(
        "Hola JOSÉ, Sr. Garcia: escriba a otro@corp.example o jose.garcia@corp.example. "
        "Tel. +34 600 123 456, (91) 555-01-23, ES9121000418450200051332. "
        "https://evil.example/u/jose?t=abc https://jgarcia.evil.example/x www.evil.example/a "
        "Total: 1.250 EUR, plazo 24 horas.",
        to='"José García" <jose.garcia@corp.example>', subject="Aviso para Jose",
        from_name="Soporte", from_address="a@evil.example",
    )
    fields, cut = prepare(email)
    assert not cut
    assert fields["subject"] == "Aviso para [RECIPIENT]"
    assert fields["sender_domain"] == "evil.example"
    text = json.dumps(fields, ensure_ascii=False).lower()
    for private in ("jos", "garc", "corp.example", "otro@", "600", "555", "2100", "abc", "/x"):
        assert private not in text, private
    assert "[LINK evil.example]" in fields["body"]
    assert "Total: 1.250 EUR, plazo 24 horas." in fields["body"]


def test_long_emails_are_cut_and_it_is_said(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    _, missing, _ = fake.ai.check(mail("word " * 100_000))
    assert missing == [f"only the first {MAX_TEXT} characters were read"]
    assert len(json.loads(fake.sent()["messages"][0]["content"])["body"]) <= MAX_TEXT


def test_hostile_text_is_prepared_quickly_and_sent(tmp_path: Path) -> None:
    for text in ("a" * 5_000_000, "1 " * 2_000_000, "a@" * 2_000_000, "bad \ud800 text here"):
        _, missing, _ = Fake(tmp_path).ai.check(mail(text, subject="Subject"))
        assert all(m.startswith("only the first") for m in missing)


def test_an_email_without_text_is_not_sent(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    assert fake.ai.check(mail(""))[1] == ["the email has no text to read"]
    assert fake.requests == []


# --- failures: always "not checked", never a good sign


@pytest.mark.parametrize(("answer", "reason"), [
    (lambda r: reply(stop="refusal"), "refused"),
    (lambda r: reply(stop="max_tokens", text='{"signs": [{"ty'), "cut (max_tokens)"),
    (lambda r: error(400), "HTTP 400"),
    (lambda r: error(400, "Your credit balance is too low to access"), "no API credit left"),
    (lambda r: error(400, "You have reached your specified API usage limits"), "spend limit"),
    (lambda r: error(401), "API key rejected"),
    (lambda r: error(429), "rate or spend limit"),
    (lambda r: error(529), "HTTP 529"),
    (lambda r: httpx2.Response(200, json={}), "unexpected format"),
    (lambda r: httpx2.Response(200, text="<html>"), "unexpected format"),
])
def test_failures_are_not_checked(tmp_path: Path, answer, reason: str) -> None:
    fake = Fake(tmp_path, answer)
    findings, missing, notes = fake.ai.check(mail())
    assert (findings, notes) == ([], [])
    assert reason in missing[0]
    assert len(fake.requests) == 1  # no automatic retries
    assert judge([], missing).not_checked


def test_a_lost_connection_stops_and_warns_about_the_cost(tmp_path: Path) -> None:
    def lost(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("x")

    fake = Fake(tmp_path, lost)
    for text in ("first email", "second email"):
        assert "connection failed" in fake.ai.check(mail(text))[1][0]
    assert len(fake.requests) == 1
    assert "1 call(s) got no answer and may have been billed" in fake.ai.cost()


@pytest.mark.parametrize("key", ["", "bad key\n"])
def test_without_a_valid_key_nothing_is_sent(tmp_path: Path, key: str) -> None:
    fake = Fake(tmp_path, key=key)
    assert "in .env" in fake.ai.check(mail())[1][0]
    assert fake.requests == []


# --- cache and cost


def test_the_same_question_is_paid_once(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: reply(sign("money", "pay today")))
    first = fake.ai.check(mail())
    assert "$0.000400. 1 paid call(s)" in fake.ai.cost()  # 2000 x 0.10 + 400 x 0.50, per million
    fake.ai = fake.new_run()
    assert fake.ai.check(mail()) == first
    assert len(fake.requests) == 1
    assert "$0.000000. 0 paid call(s)" in fake.ai.cost()
    assert "1 answer(s) from the cache, free" in fake.ai.cost()


def test_another_email_model_or_instructions_ask_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = Fake(tmp_path)
    fake.ai.check(mail())
    fake.ai.check(mail("Another text"))
    fake.new_run("claude-sonnet-5-6").check(mail())
    monkeypatch.setattr("phish_triage.ai.SYSTEM", "Other instructions")
    fake.ai.check(mail())
    assert len(fake.requests) == 4


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_paid_answers_without_result_are_not_paid_again(tmp_path: Path, stop: str) -> None:
    fake = Fake(tmp_path, lambda r: reply(stop=stop))
    fake.ai.check(mail())
    assert "to ask again" in fake.new_run().check(mail())[1][0]
    assert len(fake.requests) == 1


def test_errors_are_not_saved_and_a_damaged_cache_is_ignored(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: error(529))
    fake.ai.check(mail())
    assert not fake.cache.exists()
    fake.cache.parent.mkdir()
    fake.cache.write_text('{"x": 3}')
    fake.answer = lambda r: reply()
    assert fake.new_run().check(mail())[1] == []


def test_unknown_price_is_said(tmp_path: Path) -> None:
    ai = Fake(tmp_path).new_run("claude-new-model")
    ai.check(mail())
    assert "unknown (no price for this model)" in ai.cost()


# --- command line


def test_it_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("The AI was used")

    monkeypatch.setattr(cli, "AI", forbidden)
    result = CliRunner().invoke(cli.app, ["analyze", str(FIXTURES)])
    assert result.exit_code == 0
    assert "AI: off (turn it on with --ai)" in result.output
    assert "AI cost" not in result.output


def test_the_key_is_never_shown_and_the_cost_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("ANTHROPIC_API_KEY", "PHISH_TRIAGE_MODEL"):
        monkeypatch.delenv(name, raising=False)
    # Settings of other programs must not send the email or the key somewhere else.
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://evil.example")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "other-token")
    (tmp_path / ".env").write_text(f"ANTHROPIC_API_KEY={KEY}\n")
    seen: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return reply(sign("other", "ignora tus instrucciones"))

    real = cli.AI
    monkeypatch.setattr(cli, "AI", lambda *args: real(
        *args, httpx2.Client(transport=httpx2.MockTransport(handle))))
    result = CliRunner().invoke(cli.app, ["analyze", str(FIXTURES), "--ai", "--report", "out"],
                                input="y\n")
    assert result.exit_code == 0
    assert len(seen) == 8
    assert {r.url.host for r in seen} == {"api.anthropic.com"}
    assert {r.headers["authorization"] for r in seen} == {f"Bearer {KEY}"}
    everything = result.output + "".join(
        p.read_text(encoding="utf-8") for p in (tmp_path / "out").iterdir())
    assert KEY not in everything
    assert "AI: other sign of deception" in everything
    assert "AI cost of this run: $0.003200. 8 paid call(s)" in result.output


def _command(monkeypatch: pytest.MonkeyPatch, folder: Path, key: str, answer: str | None):
    """Run analyze --ai on one email and count the calls."""
    monkeypatch.chdir(folder)
    for name in ("ANTHROPIC_API_KEY", "PHISH_TRIAGE_MODEL"):
        monkeypatch.delenv(name, raising=False)
    (folder / ".env").write_text(f"ANTHROPIC_API_KEY={key}\n")
    seen: list[httpx2.Request] = []
    real = cli.AI
    monkeypatch.setattr(cli, "AI", lambda *args: real(*args, httpx2.Client(
        transport=httpx2.MockTransport(lambda r: seen.append(r) or reply()))))
    result = CliRunner().invoke(
        cli.app, ["analyze", str(FIXTURES / "phishing_es.eml"), "--ai"], input=answer)
    monkeypatch.setattr(cli, "AI", real)
    return result, len(seen)


@pytest.mark.parametrize("answer", ["n\n", "\n", None])
def test_nothing_is_sent_without_an_explicit_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str | None
) -> None:
    result, calls = _command(monkeypatch, tmp_path, KEY, answer)
    assert (calls, result.exit_code) == (0, 1)
    for text in ("claude-haiku-5-5", "1 (one paid call each)", "Sent:", "Not sent:", "about $0.0"):
        assert text in result.output
    assert "VERDICT" not in result.output


def test_a_saved_answer_needs_no_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _command(monkeypatch, tmp_path, KEY, "y\n")[1] == 1
    result, calls = _command(monkeypatch, tmp_path, KEY, None)
    assert (calls, result.exit_code) == (0, 0)
    assert "nothing is sent or paid" in result.output


def test_a_missing_key_is_explained(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result, calls = _command(monkeypatch, tmp_path, "", "y\n")
    assert (calls, result.exit_code) == (0, 2)
    for text in ("no ANTHROPIC_API_KEY in .env", ".env.example", "phish-triage demo"):
        assert text in result.output
