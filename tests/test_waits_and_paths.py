"""What can change while the owner decides, and how Hermes opens a path (SPEC §4.4, §5.4, §11.7)."""

from __future__ import annotations

import os
import sys
import time
import types
from dataclasses import replace
from pathlib import Path

import pytest

from helpers import call_kwargs, set_up_guard
from lumoauth_hermes import approval_text, hard_rules
from lumoauth_hermes.classify import classify
from lumoauth_hermes.environment import Env, session_env
from mock_lumoauth import MockLumoAuth


@pytest.fixture
def mock():
    server = MockLumoAuth().start()
    yield server
    server.stop()


@pytest.fixture
def machine(tmp_path) -> Env:
    """A home directory with the files of the Guard, of Hermes and of SSH, and a project folder."""
    home = tmp_path.resolve() / "ada"
    project = home / "project"
    for folder in (project, home / ".lumoauth/guard/hermes", home / ".hermes", home / ".ssh", home / "share"):
        folder.mkdir(parents=True)
    (home / ".lumoauth/guard/hermes/agent-key.pem").write_text("x")
    (home / ".ssh/id_rsa").write_text("x")
    (project / "notes.txt").write_text("x")
    return Env(home=str(home), hermes_home=str(home / ".hermes"), guard_home=str(home / ".lumoauth/guard/hermes"),
               cwd=str(project), hermes_root=str(home / ".hermes"))


def rule_of(env: Env, tool: str, args: dict) -> hard_rules.HardRule:
    cls = classify(tool, args, env)
    return hard_rules.evaluate(cls, cls.call_args, env)


# ── While the owner decides ─────────────────────────────────────────────────

def waiting_guard(tmp_path, mock, change, **config):
    """A Guard whose owner approves at the first poll; ``change(setup)`` runs before the answer is read."""
    mock.state.approval_delivery = ["inbox", "push"]
    mock.state.approval_statuses.extend(["approved"])
    s = set_up_guard(tmp_path, mock, approvals="lumoauth", **config)
    s.guard.sleep = lambda _seconds: change(s)
    return s


def test_a_call_of_an_agent_that_was_suspended_meanwhile_does_not_run(tmp_path, mock):
    def suspend(s):
        mock.state.status = "suspended"
        assert s.guard.refresh_snapshot()

    s = waiting_guard(tmp_path, mock, suspend)
    answer = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "make deploy"}))
    assert answer["action"] == "block" and "status: suspended" in answer["message"]
    assert len(mock.state.approvals) == 1 and mock.state.redeems == [], "the approval is not used"
    assert s.guard.flush()
    assert [(r["decision"], r["outcome"]) for r in mock.state.receipts] == [("blocked", "not_run")]


def test_a_lock_that_was_set_meanwhile_stops_the_call(tmp_path, mock):
    s = waiting_guard(tmp_path, mock, lambda s: s.home.lock())
    answer = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "make deploy"}))
    assert "Locked by the owner" in answer["message"] and mock.state.redeems == []


def test_a_link_that_changed_meanwhile_does_not_lead_to_a_protected_file(tmp_path, mock):
    def swap(s):
        link.unlink()
        link.symlink_to(Path(s.env.guard_home) / "agent-key.pem")

    s = waiting_guard(tmp_path, mock, swap)
    project = Path(s.env.cwd)
    (project / "notes.txt").write_text("x")
    link = project / "link.txt"
    link.symlink_to(project / "notes.txt")
    answer = s.guard.pre_tool_call(**call_kwargs("write_file", {"path": str(link), "content": "x"}))
    assert answer["action"] == "block" and mock.state.redeems == []
    assert len(mock.state.approvals) == 1


def test_a_rule_that_the_owner_was_not_shown_stops_the_call(tmp_path, mock):
    def swap(s):
        link.unlink()
        link.symlink_to(Path(s.env.cwd) / ".env")

    s = waiting_guard(tmp_path, mock, swap)
    project = Path(s.env.cwd)
    (project / "notes.txt").write_text("x")
    link = project / "link.txt"
    link.symlink_to(project / "notes.txt")
    answer = s.guard.pre_tool_call(**call_kwargs("write_file", {"path": str(link), "content": "x"}))
    assert "a rule that the owner was not shown protects this call now" in answer["message"]
    assert mock.state.redeems == []


# ── The directory of the session ────────────────────────────────────────────

def hermes_with_cwd(monkeypatch, cwds: dict) -> None:
    tools = types.ModuleType("tools")
    tools.__path__ = []
    paths = types.ModuleType("tools.file_tools_paths")
    paths._authoritative_workspace_root = cwds.get
    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "tools.file_tools_paths", paths)


def test_a_relative_path_is_read_from_the_directory_of_the_session(tmp_path, mock, monkeypatch):
    s = set_up_guard(tmp_path, mock)
    hermes_with_cwd(monkeypatch, {"task-1": str(Path(s.env.home) / ".ssh")})
    kwargs = call_kwargs("read_file", {"path": "id_ed25519"})
    kwargs["task_id"] = "task-1"
    answer = s.guard.pre_tool_call(**kwargs)
    assert answer["action"] == "block" and "protected" in answer["message"].lower()


@pytest.mark.parametrize("cwd, expected", [("~/share", "{home}/share"), (None, None), ("relative", None), ("", None)])
def test_the_directory_that_hermes_names(machine, monkeypatch, cwd, expected):
    hermes_with_cwd(monkeypatch, {"default": cwd})
    env = session_env(machine, "")
    if expected is None:
        assert env is machine
    else:
        assert env.cwd == expected.replace("{home}", machine.home) and machine.cwd in env.other_cwds


def test_outside_hermes_the_directory_of_the_process_counts(machine):
    assert session_env(machine, "task-1") is machine


# ── Paths, as Hermes opens them ─────────────────────────────────────────────

def test_dot_segments_after_a_link_are_read_as_the_system_reads_them(machine):
    os.symlink(os.path.join(machine.home, "share"), os.path.join(machine.cwd, "link"))
    climbs = f"{machine.cwd}/link/../.ssh/id_rsa"
    assert Path(climbs).read_text() == "x"  # the system opens the protected file
    assert rule_of(machine, "read_file", {"path": climbs}).rule == "deny"
    assert rule_of(machine, "read_file", {"path": "link/../.ssh/id_rsa"}).rule == "deny"
    assert rule_of(machine, "terminal", {"command": "cat link/../.ssh/id_rsa"}).rule == "deny"


def test_a_link_to_a_protected_file_that_does_not_exist_yet_is_followed(machine):
    link = os.path.join(machine.cwd, "keys")
    os.symlink(os.path.join(machine.home, ".ssh", "authorized_keys"), link)
    assert rule_of(machine, "write_file", {"path": link, "content": "x"}).cls == "secrets"


@pytest.mark.skipif(not os.path.isdir("/proc/self/cwd"), reason="this system has no /proc")
def test_the_working_directory_of_a_process_is_followed(machine, monkeypatch):
    monkeypatch.chdir(machine.cwd)
    assert rule_of(machine, "read_file", {"path": "/proc/self/cwd/../.ssh/id_rsa"}).cls == "secrets"


@pytest.mark.parametrize("path", ["~ada/.ssh/id_rsa", "../.ssh/id_rsa", "file://{home}/.ssh/id_rsa",
                                  "file://{home}/%2Essh/id_rsa"])
def test_every_spelling_of_a_protected_path_is_found(machine, path):
    assert rule_of(machine, "read_file", {"path": path.replace("{home}", machine.home)}).cls == "secrets"


@pytest.mark.parametrize("path", ["src, ~/.ssh", "src ~/.ssh", "src,../.ssh"])
def test_every_folder_of_a_search_is_checked(machine, path):
    assert rule_of(machine, "search_files", {"pattern": "KEY", "path": path}).cls == "secrets"


@pytest.mark.parametrize("header", ["*** Update File: {p}", "***Update File:{p}", "*** Move File: a.txt -> {p}",
                                    "*** Add File: {p}", "*** Delete File:   {p}  "])
def test_every_patch_header_that_hermes_reads_is_checked(machine, header):
    patch = "*** Begin Patch\n" + header.replace("{p}", "~/.ssh/authorized_keys") + "\n@@\n+x\n*** End Patch"
    assert rule_of(machine, "patch", {"mode": "patch", "patch": patch}).cls == "secrets"


def test_a_plain_project_path_needs_nothing(machine):
    assert rule_of(machine, "read_file", {"path": "notes.txt"}).rule is None
    assert rule_of(machine, "search_files", {"pattern": "KEY", "path": "."}).rule is None
    assert rule_of(replace(machine, cwd=machine.home), "read_file", {"path": "project/notes.txt"}).rule is None


# ── The time that a long value takes ────────────────────────────────────────

@pytest.mark.parametrize("value", [
    "key" * 30000, "token" + " " * 90000, "-----BEGIN PRIVATE KEY-----" + " a1B" * 20000 + "!", "--key-" * 15000,
    "key=" * 25000, "--key " * 15000, "://" + "a" * 90000,
], ids=["word", "blanks", "pem", "flag", "assignments", "flags", "url"])
def test_a_long_value_does_not_take_long(value):
    started = time.perf_counter()
    approval_text.build(tool="terminal", capability="shell:exec", risk="execute", why="x", args={"command": value},
                        command_args=("command",), command=value)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("command", ["a/" * 40000, "~/" * 40000, "cat " + "../" * 30000, "x;" * 60000,
                                     "$HOME" * 20000, "*/" * 30000])
def test_a_long_command_does_not_take_long(machine, command):
    started = time.perf_counter()
    rule_of(machine, "terminal", {"command": command})
    assert time.perf_counter() - started < 10
