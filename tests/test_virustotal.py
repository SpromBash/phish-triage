"""VirusTotal is simulated: no test uses the internet or a real key."""

from __future__ import annotations

import base64
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from phish_triage import cli
from phish_triage.parser import Email, Link
from phish_triage.report import Result, terminal, to_json
from phish_triage.scoring import RULES, judge
from phish_triage.virustotal import VirusTotal, private_domain, private_reason

KEY = "fake-key-for-tests"
API = "https://www.virustotal.com/api/v3/"
DAY = 1_790_000_000 // 86400 * 86400


class Fake:
    """Plays VirusTotal and the clock."""

    def __init__(self, folder: Path, answer=None, key: str = KEY) -> None:
        self.requests: list[httpx.Request] = []
        self.time, self.waits = float(DAY + 3600), []
        self.answer = answer or (lambda request: report(0))
        self.cache = folder / "cache" / "vt.json"
        self.key = key
        self.vt = self.new_run()

    def new_run(self) -> VirusTotal:
        return VirusTotal(self.key, self.cache, httpx.MockTransport(self._handle),
                          sleep=self._sleep, now=lambda: self.time)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.answer(request)

    def _sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.time += seconds

    def check(self, *urls: str):
        return self.vt.check(Email(Path("x.eml"), links=[Link(u) for u in urls]))


def report(malicious: int, harmless: int = 60) -> httpx.Response:
    stats = {"malicious": malicious, "suspicious": 0, "harmless": harmless, "undetected": 10,
             "timeout": 0}
    return httpx.Response(200, json={"data": {"attributes": {
        "last_analysis_stats": stats, "last_analysis_date": DAY}}})


def urls(count: int) -> list[str]:
    return [f"https://evil.example/{n}" for n in range(count)]


def test_three_detections_add_40_points_and_stay_suspicious(tmp_path: Path) -> None:
    findings, missing, _ = Fake(tmp_path, lambda r: report(3)).check("https://evil.example/")
    verdict = judge(findings, missing)
    assert (verdict.score, verdict.level) == (40, "suspicious")
    assert "3 of 73 engines" in verdict.reasons[0].evidence[0]
    assert "hxxps://evil[.]example/" in verdict.reasons[0].evidence[0]


@pytest.mark.parametrize(("malicious", "score"), [(0, 0), (1, 15), (2, 15), (3, 40), (50, 40)])
def test_points_by_number_of_engines(tmp_path: Path, malicious: int, score: int) -> None:
    findings, _, _ = Fake(tmp_path, lambda r: report(malicious)).check("https://evil.example/")
    assert judge(findings).score == score


def test_several_bad_links_count_once(tmp_path: Path) -> None:
    answers = iter([report(1), report(9), report(4)])
    findings, _, _ = Fake(tmp_path, lambda r: next(answers)).check(*urls(3))
    assert judge(findings).score == 40


def test_it_only_reads_existing_reports_from_virustotal(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    fake.check("https://evil.example/a")
    [request] = fake.requests
    expected = base64.urlsafe_b64encode(b"https://evil.example/a").decode().strip("=")
    assert request.method == "GET"
    assert str(request.url) == f"https://www.virustotal.com/api/v3/urls/{expected}"
    assert request.headers["x-apikey"] == KEY


def test_redirects_are_not_followed(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: httpx.Response(302, headers={"Location": "https://evil.example"}))
    _, missing, _ = fake.check("https://evil.example/a")
    assert len(fake.requests) == 1
    assert missing == ["1 link(s) unexpected answer (HTTP 302)"]


def test_unknown_is_not_clean(tmp_path: Path) -> None:
    not_found = httpx.Response(404, json={"error": {"code": "NotFoundError", "message": "x"}})
    for answer in (not_found, report(0, harmless=-10)):  # no report, or never analysed
        fake = Fake(tmp_path / str(answer.status_code), lambda r, a=answer: a)
        findings, missing, notes = fake.check("https://evil.example/a")
        assert findings == [] and notes == []
        assert missing == ["1 link(s) unknown to VirusTotal, which does not mean clean"]


def test_no_detections_is_only_a_note(tmp_path: Path) -> None:
    findings, missing, notes = Fake(tmp_path).check("https://shop.example/")
    assert (findings, missing) == ([], [])
    assert "adds no trust" in notes[0]


# --- failures


@pytest.mark.parametrize(("status", "reason"), [
    (401, "API key rejected"), (403, "API key without permission"), (429, "quota used up"),
])
def test_key_and_quota_errors_stop_the_questions(tmp_path: Path, status: int, reason: str) -> None:
    fake = Fake(tmp_path, lambda r: httpx.Response(status))
    _, missing, _ = fake.check(*urls(3))
    assert len(fake.requests) == 1
    assert missing == [f"3 link(s) {reason}"]


def test_no_connection(tmp_path: Path) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach it with {KEY}")

    _, missing, _ = Fake(tmp_path, fail).check(*urls(2))
    assert missing == ["2 link(s) connection failed (ConnectError)"]


@pytest.mark.parametrize("body", ["", "[]", '{"data": {}}', '{"data": {"attributes": null}}'])
def test_unexpected_reports(tmp_path: Path, body: str) -> None:
    _, missing, _ = Fake(tmp_path, lambda r: httpx.Response(200, text=body)).check(*urls(1))
    assert missing == ["1 link(s) report in an unexpected format"]


@pytest.mark.parametrize("key", ["", "with space", "eñe"])
def test_missing_or_bad_key_asks_nothing(tmp_path: Path, key: str) -> None:
    fake = Fake(tmp_path, key=key)
    _, missing, _ = fake.check(*urls(1))
    assert fake.requests == []
    assert ".env" in missing[0]


# --- quota and cache


def test_four_per_minute_also_between_runs(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    fake.check(*urls(4))
    assert fake.waits == []
    fake.vt = fake.new_run()
    fake.check("https://other.example/")
    assert [round(w) for w in fake.waits] == [61]


def test_daily_quota_and_reset(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    fake.vt._cache["calls"] = [fake.time - 100] * 500
    assert fake.check(*urls(1))[1] == ["1 link(s) daily quota used up"]
    fake.time += 86400
    fake.vt = fake.new_run()
    assert fake.check(*urls(1))[1] == []


def test_limit_per_email(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    _, missing, _ = fake.check(*urls(12))
    assert len(fake.requests) == 10
    assert missing == ["2 link(s) over the limit of 10 questions per email"]


def test_cache_saves_questions_and_does_not_store_links_or_the_key(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: report(5))
    first = fake.check("https://evil.example/a")
    fake.vt = fake.new_run()
    assert fake.check("https://evil.example/a") == first
    assert len(fake.requests) == 1
    saved = fake.cache.read_text()
    assert "evil.example" not in saved and KEY not in saved
    fake.time += 25 * 3600
    fake.check("https://evil.example/a")
    assert len(fake.requests) == 2


def test_damaged_cache_is_ignored(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    fake.check("https://evil.example/a")
    fake.cache.write_text("{broken")
    fake.vt = fake.new_run()
    assert fake.check("https://evil.example/a")[1] == []


# --- privacy


@pytest.mark.parametrize("url", [
    "https://evil.example/?email=ana@corp.example", "https://evil.example/?id=7",
    "https://evil.example/#YW5hQGNvcnAuZXhhbXBsZQ", "https://ana@evil.example/",
    "https://evil.example/ana%40corp.example", "https://evil.example/ana%2540corp.example",
    "https://evil.example/u/ana", "https://evil.example/garcia-lopez",
    "https://evil.example/reset/a8F3kQ9zLm2", "https://evil.example/600123456",
    "https://evil.example/123e4567-e89b-12d3-a456-426614174000",
    "https://evil.example/YWJjZGVmZ2hpamts", "https://a8f3kq9zlm2.evil.example/",
    "http://192.168.1.10/login", "http://intranet/login", "http://printer.local/",
    "https://evil.example/" + "a/" * 600,
])
def test_links_that_are_never_sent(tmp_path: Path, url: str) -> None:
    fake = Fake(tmp_path)
    email = Email(Path("x"), links=[Link(url)],
                  to="Ana <ana@corp.example>, garcia-lopez@corp.example")
    _, missing, _ = fake.vt.check(email)
    assert missing[0].startswith("1 link(s) not sent")
    assert all(str(r.url) == f"{API}domains/evil.example" for r in fake.requests)


@pytest.mark.parametrize("url", [
    "https://evil.example/", "http://8.8.8.8/login.php", "https://www.shop.example/how-to-pay",
    "https://analytics.example/banana", "https://secure2024login.example/index.html",
])
def test_ordinary_links_can_be_sent(url: str) -> None:
    assert private_reason(url, "ana@corp.example") == ""


# --- only the domain

TOKEN = "https://login.evil.example/reset?token=abc"


def test_private_links_ask_only_about_their_domain(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: report(5))
    findings, missing, _ = fake.check(TOKEN, "https://login.evil.example/other?id=2")
    [request] = fake.requests  # one question for both links
    assert request.method == "GET"
    assert str(request.url) == f"{API}domains/login.evil.example"
    assert missing == ["2 link(s) not sent, only their domain is asked about: "
                       "may carry personal data or a token"]
    assert findings[0].evidence.startswith("domain only, the link was not checked: 5 of 75")
    assert "token" not in findings[0].evidence


@pytest.mark.parametrize(("malicious", "score"), [(0, 0), (1, 5), (2, 5), (3, 10), (50, 10)])
def test_domain_points(tmp_path: Path, malicious: int, score: int) -> None:
    findings, _, _ = Fake(tmp_path, lambda r: report(malicious)).check(TOKEN)
    assert judge(findings).score == score


def test_a_domain_always_weighs_less_than_a_link() -> None:
    assert RULES["virustotal_domain_high"][0] < RULES["virustotal_low"][0]


def test_link_and_domain_detections_do_not_add_up(tmp_path: Path) -> None:
    findings, _, _ = Fake(tmp_path, lambda r: report(9)).check("https://a.example/", TOKEN)
    verdict = judge(findings)
    assert verdict.score == 40
    assert len(verdict.reasons[0].evidence) == 2


@pytest.mark.parametrize("url", [
    "https://a8f3kq9zlm2.evil.example/?x=1", "https://ana.evil.example/?x=1",
    "https://garcia-lopez.example/?x=1", "https://600123456.evil.example/?x=1",
    "https://123e4567-e89b-12d3-a456-426614174000.evil.example/",
    "http://8.8.8.8/?x=1", "http://intranet/?x=1", "http://printer.local/?x=1",
    "https://españa.example/?x=1", "https://evil.example%2F..%2Furls/?x=1",
])
def test_domains_that_are_never_sent(tmp_path: Path, url: str) -> None:
    fake = Fake(tmp_path)
    email = Email(Path("x"), links=[Link(url)], to="ana@corp.example, garcia-lopez@corp.example")
    _, missing, _ = fake.vt.check(email)
    assert fake.requests == []
    assert missing[0].startswith("1 link(s) not sent, nor their domain")


@pytest.mark.parametrize("host", ["jgarcia.evil.example", "josé.evil.example"])
def test_parts_of_the_recipient_name_are_private(host: str) -> None:
    assert private_domain(host, '"José García" <jose.garcia@corp.example>')


def test_domain_without_report_or_detections(tmp_path: Path) -> None:
    unknown = Fake(tmp_path / "a", lambda r: httpx.Response(404)).check(TOKEN)
    assert unknown[1][1] == ("1 link(s) whose domain is unknown to VirusTotal, "
                             "which does not mean clean")
    clean = Fake(tmp_path / "b").check(TOKEN)
    assert len(clean[1]) == 1  # the link itself is still not checked
    assert "domain only, their links were not checked" in clean[2][0]


def test_domains_share_quota_limit_and_cache(tmp_path: Path) -> None:
    fake = Fake(tmp_path)
    links = [*urls(6), *(f"https://d{n}.example/?x=1" for n in range(6))]
    _, missing, _ = fake.check(*links)
    assert len(fake.requests) == 10
    assert len(fake.waits) == 2
    assert "2 link(s) whose domain is over the limit of 10 questions per email" in missing
    fake.vt = fake.new_run()
    fake.check(*links)
    assert len(fake.requests) == 10
    assert "d1.example" not in fake.cache.read_text()


# --- command line


def test_it_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("VirusTotal was used")

    monkeypatch.setattr(cli, "VirusTotal", forbidden)
    result = CliRunner().invoke(cli.app, ["analyze", "tests/fixtures/phishing.eml"])
    assert result.exit_code == 0
    assert "VirusTotal: off" in result.output


def test_the_key_is_read_from_env_file_and_never_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = Path("tests/fixtures/virustotal_check.eml").resolve()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    (tmp_path / ".env").write_text(f"VIRUSTOTAL_API_KEY={KEY}\n")
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return report(0)

    real = cli.VirusTotal
    monkeypatch.setattr(cli, "VirusTotal", lambda key, cache, **kw: real(
        key, cache, transport=httpx.MockTransport(handle), **kw))
    result = CliRunner().invoke(
        cli.app, ["analyze", str(fixture), "--virustotal", "--report", "out"])
    assert result.exit_code == 0
    assert [r.headers["x-apikey"] for r in seen] == [KEY, KEY]  # one link and one domain
    everything = result.output + "".join(
        p.read_text(encoding="utf-8") for p in (tmp_path / "out").iterdir())
    assert KEY not in everything
    assert "1 link(s) not sent" in everything


def test_result_is_explained_in_reports(tmp_path: Path) -> None:
    fake = Fake(tmp_path, lambda r: report(7))
    email = Email(Path("x.eml"), links=[Link("https://evil.example/a")])
    findings, missing, _ = fake.vt.check(email)
    result = Result(email, judge(findings, missing))
    assert "+40  VirusTotal: 3 or more engines" in terminal(result)
    assert '"virustotal_high"' in to_json([result])
