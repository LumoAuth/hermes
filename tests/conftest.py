from __future__ import annotations

import ipaddress
import json
import os
import socket
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from lumoauth_hermes.environment import Env  # noqa: E402

VECTORS = TESTS / "contract" / "vectors"


def vectors(name: str):
    """One vendored vector file (tests/contract/vectors/<name>.json)."""
    return json.loads((VECTORS / f"{name}.json").read_text(encoding="utf-8"))


def vector_env(os_name: str = "posix") -> Env:
    """The machine that every vector assumes (vectors/environment.json)."""
    data = vectors("environment")
    windows = os_name == "windows"
    if windows:
        data = data["windows"]
    hermes = data["hermes"]
    return Env(
        home=data["home"],
        hermes_home=hermes["hermesHome"],
        guard_home=hermes["guardHome"],
        cwd=hermes["cwd"],
        plugin_dirs=(hermes["pluginDir"],),
        hermes_root=hermes["hermesHome"],
        case_insensitive=windows,
        resolve_symlinks=False,
        windows=windows,
    )


@pytest.fixture
def venv_env() -> Env:
    return vector_env()


@pytest.fixture
def guard_home(tmp_path, monkeypatch) -> Path:
    home = tmp_path / "guard"
    monkeypatch.setenv("LUMOAUTH_GUARD_HOME", str(home))
    return home


@pytest.fixture
def hermes_home(tmp_path, monkeypatch) -> Path:
    home = tmp_path / "hermes-home"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    return home


# ── No test may reach a host that is not this machine ───────────────────────

class NonLocalConnection(RuntimeError):
    """A test tried to resolve or reach a host that is not loopback."""


#: What the guard stopped during the current test. A test fails when this is not empty at its end,
#: also when the code under test caught the error.
NETWORK_VIOLATIONS: list[str] = []


def _is_loopback(host: object) -> bool:
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    host = host.strip("[]").split("%", 1)[0]
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _refuse(what: str) -> None:
    NETWORK_VIOLATIONS.append(what)
    raise NonLocalConnection(f"{what}: tests may only use loopback (127.0.0.1, ::1, localhost)")


@pytest.fixture(scope="session", autouse=True)
def _loopback_only():
    """Every connection and every name lookup of the suite must stay on this machine."""
    real_connect, real_connect_ex, real_getaddrinfo = socket.socket.connect, socket.socket.connect_ex, \
        socket.getaddrinfo

    def check(sock: socket.socket, address: object) -> None:
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            host = address[0] if isinstance(address, tuple) and address else address
            if not _is_loopback(host):
                _refuse(f"connection to {host!r}")

    def connect(self, address):
        check(self, address)
        return real_connect(self, address)

    def connect_ex(self, address):
        check(self, address)
        return real_connect_ex(self, address)

    def getaddrinfo(host, *args, **kwargs):
        if host is not None and not _is_loopback(host):
            _refuse(f"name lookup of {host!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = connect, connect_ex, getaddrinfo
    try:
        yield
    finally:
        socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = real_connect, real_connect_ex, \
            real_getaddrinfo


@pytest.fixture(autouse=True)
def _no_host_but_loopback(_loopback_only):
    NETWORK_VIOLATIONS.clear()
    yield
    stopped = list(NETWORK_VIOLATIONS)
    NETWORK_VIOLATIONS.clear()
    if stopped:
        pytest.fail("this test tried to leave the machine: " + "; ".join(stopped))


@pytest.fixture
def network_violations() -> list[str]:
    """The list that the guard fills, for the test of the guard itself."""
    return NETWORK_VIOLATIONS


def file_mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))
