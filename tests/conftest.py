"""Every test fails if the program touches the network or starts another program."""

from __future__ import annotations

import platform
import sys
from collections.abc import Iterator

import pytest

FORBIDDEN = (
    "socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto",
    "subprocess.Popen", "os.system", "os.startfile", "webbrowser.open",
)
_seen: list[str] = []


def _watch(event: str, args: tuple[object, ...]) -> None:
    if event.startswith(FORBIDDEN):
        _seen.append(event)


# Python 3.11 runs the Windows command "ver" the first time it is asked for the system version,
# and the Anthropic SDK asks. Python remembers the answer, so it is asked here, before watching.
platform.uname()

# An audit hook sees the attempt even if the program catches the resulting error.
sys.addaudithook(_watch)


@pytest.fixture
def forbidden_events() -> list[str]:
    return _seen


@pytest.fixture(autouse=True)
def no_network_no_processes() -> Iterator[None]:
    _seen.clear()
    yield
    assert _seen == [], f"forbidden actions: {_seen}"
