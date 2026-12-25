"""Command line."""

from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from dotenv import dotenv_values

from phish_triage.ai import AI, DEFAULT_MODEL
from phish_triage.parser import find_emails, read_email
from phish_triage.report import Result, summary, terminal, to_json, to_markdown
from phish_triage.simulated import BANNER, run_demo
from phish_triage.triage import triage
from phish_triage.virustotal import VirusTotal

# Errors must never print variables: one of them holds the API key.
app = typer.Typer(
    add_completion=False, no_args_is_help=True, pretty_exceptions_show_locals=False
)
CACHE = Path(".cache/virustotal.json")
AI_CACHE = Path(".cache/ai.json")


NO_KEY = """\
--ai needs your own Claude API key: {problem}.
  1. Create it here. The API is paid, apart from any Claude subscription:
     https://platform.claude.com/keys/api-keys
  2. Copy .env.example to .env and write the key after ANTHROPIC_API_KEY=
     Git ignores .env. Do not write the key in the command line.
Nothing was analysed. Without --ai the rules work for free.
To see the AI part for free, without keys or internet: phish-triage demo"""


@app.callback()
def main() -> None:
    """Suspicious email triage. Never opens links or attachments."""
    # Old Windows consoles cannot print every character: escape it instead of failing.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")


def setting(name: str) -> str:
    """From the environment or, if missing, from the .env file in the current folder."""
    return (os.environ.get(name) or dotenv_values(".env").get(name) or "").strip()


@app.command()
def analyze(
    path: Annotated[Path, typer.Argument(exists=True, help="An .eml file or a folder of them.")],
    trusted_server: Annotated[str, typer.Option(
        help="Name of the mail server that received the email, as written at the start of its "
             "Authentication-Results header. Without it, SPF, DKIM and DMARC are not used.",
    )] = "",
    virustotal: Annotated[bool, typer.Option(
        "--virustotal",
        help="Look up the links in VirusTotal. This shows them to VirusTotal: links that seem "
             "to carry personal data or tokens are not sent, only their domain.",
    )] = False,
    ai: Annotated[bool, typer.Option(
        "--ai",
        help="Ask Claude for signs of deception. This costs money and sends the text of the "
             "email to Anthropic, without addresses, long numbers or the recipient's name.",
    )] = False,
    report: Annotated[Path | None, typer.Option(
        file_okay=False, help="Folder where a Markdown and a JSON report are written.",
    )] = None,
) -> None:
    """Score emails and explain each verdict."""
    files = find_emails(path)
    if not files:
        typer.echo("No .eml files in that folder.", err=True)
        raise typer.Exit(2)
    client = None
    if virustotal:
        client = VirusTotal(setting("VIRUSTOTAL_API_KEY"), CACHE,
                            say=lambda text: typer.echo(text, err=True))
    reader = None
    if ai:
        reader = AI(setting("ANTHROPIC_API_KEY"), setting("PHISH_TRIAGE_MODEL") or DEFAULT_MODEL,
                    AI_CACHE)
        if reader.problem:
            typer.echo(NO_KEY.format(problem=reader.problem), err=True)
            raise typer.Exit(2)
        calls, plan = reader.plan([read_email(file) for file in files])
        typer.echo(plan)
        if calls:  # anything but an explicit yes stops here, before sending or paying
            typer.confirm("Send this to Anthropic and pay for it?", abort=True)
        typer.echo()
    results = []
    for file in files:
        results.append(triage(file, trusted_server, client, reader))
        typer.echo(terminal(results[-1]) + "\n")
    typer.echo(summary(results))
    if reader:
        typer.echo(reader.cost())
    if report:
        write_reports(results, report)


@app.command()
def demo(
    report: Annotated[Path | None, typer.Option(
        file_okay=False, help="Folder where a Markdown and a JSON report are written.",
    )] = None,
) -> None:
    """Free demo with fictional emails and SIMULATED AI. No keys, no internet."""
    typer.echo(f"{BANNER}\n")
    results = []
    for shows, result in run_demo():
        results.append(result)
        typer.echo(f"{terminal(result)}\n  Shows:    {shows}\n")
    typer.echo(f"{summary(results)}\n{BANNER}")
    if report:
        write_reports(results, report)


def write_reports(results: list[Result], report: Path) -> None:
    report.mkdir(parents=True, exist_ok=True)
    stem = report / f"phish-triage-{datetime.now():%Y%m%d-%H%M%S}"
    for suffix, text in ((".md", to_markdown(results)), (".json", to_json(results))):
        stem.with_suffix(suffix).write_text(text, encoding="utf-8", newline="\n")
        typer.echo(f"Report: {stem.with_suffix(suffix)}")
