"""Command line."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer

from phish_triage.parser import find_emails, read_email
from phish_triage.report import render

app = typer.Typer(add_completion=False, no_args_is_help=True)


@app.callback()
def main() -> None:
    """Suspicious email triage. Never opens links or attachments."""
    # Old Windows consoles cannot print every character: escape it instead of failing.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")


@app.command()
def analyze(
    path: Annotated[Path, typer.Argument(exists=True, help="An .eml file or a folder of them.")],
) -> None:
    """Read emails and show their headers, links and attachments."""
    files = find_emails(path)
    if not files:
        typer.echo("No .eml files in that folder.", err=True)
        raise typer.Exit(2)
    for file in files:
        typer.echo(render(read_email(file)) + "\n")
