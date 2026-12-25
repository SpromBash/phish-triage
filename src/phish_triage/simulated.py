"""Demo: fictional emails with answers written by hand. No keys, no internet, no cost.

It runs the same code as a real analysis. Only the network layer is replaced, so the
cleaning, the checks on each quote and the score are the real ones.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import httpx2

from phish_triage.ai import AI, DEFAULT_MODEL
from phish_triage.report import Result
from phish_triage.triage import triage
from phish_triage.virustotal import VirusTotal

FOLDER = Path(__file__).parent / "demo"
SERVER = "mx.example.com"
BANNER = ("SIMULATED AI and SIMULATED VirusTotal: their answers were written by hand for "
          "this demo. They are not real results.")


def run_demo() -> Iterator[tuple[str, Result]]:
    """What each email shows, and its result."""
    answers = json.loads((FOLDER / "answers.json").read_text(encoding="utf-8"))
    # Its own cache, deleted at the end: a simulated answer must never pass for a real one.
    with TemporaryDirectory() as folder:
        virustotal = VirusTotal(
            "simulated", Path(folder, "vt.json"),
            httpx.MockTransport(_virustotal(answers["virustotal_engines"])),
            sleep=lambda seconds: None,
        )
        for item in answers["emails"]:
            client = httpx2.Client(transport=httpx2.MockTransport(_claude(item["ai"])))
            ai = AI("simulated", DEFAULT_MODEL, Path(folder, "ai.json"), client)
            path = FOLDER / item["file"]
            without = triage(path, SERVER, virustotal, None, simulated=True)
            result = triage(path, SERVER, virustotal, ai, simulated=True)
            yield item["shows"], replace(result, without_ai=without.verdict)


def _claude(signs: list[dict[str, str]]):
    def answer(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={
            "id": "simulated", "type": "message", "role": "assistant", "model": "simulated",
            "content": [{"type": "text", "text": json.dumps({"signs": signs})}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 0, "output_tokens": 0},
        })
    return answer


def _virustotal(engines: dict[str, int]):
    def answer(request: httpx.Request) -> httpx.Response:
        kind, _, name = request.url.path.removeprefix("/api/v3/").partition("/")
        if kind == "urls":
            name = base64.urlsafe_b64decode(name + "=" * (-len(name) % 4)).decode()
        if name not in engines:
            return httpx.Response(404)
        stats = {"malicious": engines[name], "suspicious": 0, "undetected": 90 - engines[name],
                 "harmless": 0, "timeout": 0}
        return httpx.Response(200, json={"data": {"attributes": {
            "last_analysis_stats": stats, "last_analysis_date": 1_798_000_000}}})
    return answer
