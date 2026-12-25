"""A LumoAuth approval asks the agent's own owner (SPEC §7.5): the request names nobody.

The stand-in server refuses a request that carries ``on_behalf_of``. So a test that reaches a person
through LumoAuth also proves that the plugin does not send the member.
"""

from __future__ import annotations

import logging

import pytest

from helpers import call_kwargs, post_kwargs, set_up_guard
from lumoauth_hermes import doctor
from lumoauth_hermes import guard as guard_module
from lumoauth_hermes.canonical import call_sha256
from lumoauth_hermes.guard import CREATE_REFUSALS, INBOX_ONLY, delivery_text, inbox_only
from lumoauth_hermes.status import chat_status, format_text, gather
from mock_lumoauth import MockLumoAuth

APP = ["inbox", "push"]
INBOX = ["inbox"]
#: The refusals of the create request that have a sentence of their own, with the server's status.
REFUSALS = [(400, "on_behalf_of_required"), (409, "owner_unavailable"), (403, "plan_limit_reached"),
            (429, "too_many_pending_approvals"), (429, "limit_exceeded")]
REFUSAL_IDS = [f"{status} {code}" for status, code in REFUSALS]


@pytest.fixture
def mock():
    server = MockLumoAuth().start()
    yield server
    server.stop()


def _approvals_check(s) -> doctor.Check:
    return {c.id: c for c in doctor.run(home=s.home, offline=True)}["guard.approvals"]


def _shift_clock(monkeypatch, seconds: float) -> None:
    real = guard_module.time.monotonic
    monkeypatch.setattr(guard_module.time, "monotonic", lambda: real() + seconds)


# ── The request ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("approvals", ["lumoauth", "auto"])
def test_the_request_names_nobody(tmp_path, mock, approvals):
    s = set_up_guard(tmp_path, mock, approvals=approvals)
    mock.state.approval_delivery = APP
    mock.state.approval_statuses.extend(["approved"])
    args = {"command": "make deploy"}
    assert s.guard.pre_tool_call(**call_kwargs("terminal", args)) is None
    [request] = mock.state.approvals
    assert sorted(request) == ["authorization_details", "expires_in", "impact", "meta", "reason", "task_id"]
    assert "on_behalf_of" not in request
    assert request["authorization_details"]["call_sha256"] == call_sha256("terminal", args)
    assert mock.state.errors == []


def test_the_stand_in_refuses_a_request_that_names_a_user(tmp_path, mock):
    s = set_up_guard(tmp_path, mock)
    assert s.guard.pre_tool_call(**call_kwargs("read_file", {"path": "a"})) is None  # the client exists now
    response = s.guard.client.request_approval({"task_id": "hermes-1", "reason": "x", "impact": "low",
                                                "on_behalf_of": "usr_1", "meta": {}})
    assert response.status_code == 403 and response.json() == {"error": "delegation_not_permitted"}
    assert mock.state.errors == ["approval request carries on_behalf_of"]


@pytest.mark.parametrize("approvals", ["lumoauth", "auto"])
def test_a_config_without_the_switch_and_without_an_owner_still_asks_through_lumoauth(tmp_path, mock, approvals):
    s = set_up_guard(tmp_path, mock, configure=False)
    data = mock.config(s.key.kid, approvals=approvals)
    del data["canActOnBehalfOfUsers"], data["ownerUserId"]
    s.home.write_config(data)
    mock.state.approval_delivery = APP
    mock.state.approval_statuses.extend(["approved"])
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"})) is None
    assert len(mock.state.approvals) == 1 and len(mock.state.redeems) == 1
    assert mock.state.errors == []


@pytest.mark.parametrize("switch", [True, False])
def test_the_switch_changes_nothing(tmp_path, mock, switch):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth", canActOnBehalfOfUsers=switch)
    mock.state.approval_statuses.extend(["approved"])
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"})) is None
    assert "on_behalf_of" not in mock.state.approvals[0]
    assert _approvals_check(s).level == "ok"


# ── Where the request went ──────────────────────────────────────────────────

@pytest.mark.parametrize("delivery,where,only_inbox", [
    (["inbox"], "the LumoAuth approvals inbox", True),
    (["inbox", "push"], "the LumoAuth app and the LumoAuth approvals inbox", False),
    (["inbox", "slack", "push"], "the LumoAuth app, Slack and the LumoAuth approvals inbox", False),
    (["inbox", "discord"], "Discord and the LumoAuth approvals inbox", False),
    (["inbox", "inbox"], "the LumoAuth approvals inbox", True),
    ([], "LumoAuth", False), (None, "LumoAuth", False), ("inbox", "LumoAuth", False),
])
def test_the_inbox_is_part_of_where_the_owner_answers(delivery, where, only_inbox):
    assert delivery_text(delivery) == where
    assert inbox_only(delivery) is only_inbox


def test_lumoauth_with_the_inbox_only_waits_and_runs_after_approval_and_redemption(tmp_path, mock, caplog):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth")
    mock.state.approval_delivery = INBOX
    mock.state.approval_statuses.extend(["pending", "pending", "approved"])
    seen = []

    def sleep(_seconds):
        seen.append((s.home.read_status() or {}).get("waiting"))
        seen.append(chat_status(s.guard, s.home))
        seen.append(format_text(gather(s.home, live=False)))

    s.guard.sleep = sleep
    args = {"command": "make deploy"}
    with caplog.at_level(logging.INFO, logger="lumoauth_hermes"):
        assert s.guard.pre_tool_call(**call_kwargs("terminal", args)) is None
    assert mock.state.approval_polls == 3, "the Guard waited for the answer in the inbox"
    [redeem] = mock.state.redeems
    assert redeem["body"] == {"call_sha256": call_sha256("terminal", args)}
    # One line of the log says where the owner answers.
    url = f"{mock.base}/orgs/acme/account/agent-actions/"
    lines = [r.getMessage() for r in caplog.records if "waiting for approval" in r.getMessage()]
    assert len(lines) == 1
    assert "waiting for approval in the LumoAuth approvals inbox (shell:exec)." in lines[0]
    assert f"{INBOX_ONLY}. The owner answers at {url}" in lines[0]
    # The same in status.json, `/lumoauth` and `hermes lumoauth status`, while the call waits.
    [waiting] = seen[0]
    assert waiting["where"] == "the LumoAuth approvals inbox" and waiting["url"].startswith(url)
    assert "Waiting for approval in the LumoAuth approvals inbox: terminal. The owner answers at " + url in seen[1]
    assert "for approval in the LumoAuth approvals inbox: terminal (shell:exec)" in seen[2]
    assert "The owner answers at " + url in seen[2]
    assert (s.home.read_status() or {}).get("waiting") == []
    s.guard.post_tool_call(**post_kwargs("terminal", args))
    assert s.guard.flush()
    assert (mock.state.receipts[0]["decision"], mock.state.receipts[0]["outcome"]) == ("approved", "succeeded")


def test_lumoauth_with_the_inbox_only_names_the_inbox_after_a_refusal(tmp_path, mock):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth")
    mock.state.approval_statuses.extend(["denied"])
    result = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))
    assert result["action"] == "block"
    assert "the owner refused it (asked in the LumoAuth approvals inbox)" in result["message"]


@pytest.mark.parametrize("url", ["javascript:alert(1)", "http://example.com/x", "https://user:pw@example.com/x",
                                 "https://example.com/a\nb", 7, None])
def test_an_address_that_is_not_a_plain_https_address_is_not_shown(tmp_path, mock, url, caplog, monkeypatch):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth")
    assert s.guard.pre_tool_call(**call_kwargs("read_file", {"path": "a"})) is None  # the client exists now
    real = s.guard.client.request_approval

    def with_url(body, timeout=None):
        response = real(body, timeout=timeout)
        answer = response.json()
        answer["approval_url"] = url
        monkeypatch.setattr(response, "json", lambda: answer)
        return response

    monkeypatch.setattr(s.guard.client, "request_approval", with_url)
    mock.state.approval_statuses.extend(["pending", "approved"])
    seen = []
    s.guard.sleep = lambda _seconds: seen.append((s.home.read_status() or {}).get("waiting"))
    with caplog.at_level(logging.INFO, logger="lumoauth_hermes"):
        assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c2")) is None
    assert seen[0][0]["url"] == ""
    assert not [r for r in caplog.records if "The owner answers at" in r.getMessage()]


# ── `auto` and a request that reached only the inbox ────────────────────────

def test_auto_with_the_inbox_only_asks_in_hermes_and_not_again_within_the_hour(tmp_path, mock, monkeypatch, caplog):
    s = set_up_guard(tmp_path, mock)   # the default: approvals auto, the switch off
    mock.state.approval_delivery = INBOX
    with caplog.at_level(logging.INFO, logger="lumoauth_hermes"):
        first = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))
    assert first["action"] == "approve" and first["rule_key"] == "lumoauth:shell:exec"
    assert len(mock.state.approvals) == 1
    assert mock.state.approval_polls == 0, "the Guard does not wait for the inbox"
    assert mock.state.redeems == [], "nothing redeems the request, so an answer to it runs nothing"
    said = [r.getMessage() for r in caplog.records if "inbox_only" in r.getMessage()]
    assert len(said) == 1 and INBOX_ONLY in said[0]
    # The calls of the next hour go to Hermes's prompt, without a request to LumoAuth.
    for number in range(2, 5):
        later = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "y"}, call_id=f"c{number}"))
        assert later["action"] == "approve"
    _shift_clock(monkeypatch, guard_module.INBOX_ONLY_SECONDS - 60)
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "z"}, call_id="c5"))["action"] == "approve"
    assert len(mock.state.approvals) == 1, "no second create request within the hour"
    # Status and doctor say why Hermes asks.
    problem = (s.home.read_status() or {})["approvalProblem"]
    assert problem["code"] == "inbox_only" and problem["text"].startswith(INBOX_ONLY)
    assert f"last problem at {problem['at']} (inbox_only): {INBOX_ONLY}." in format_text(gather(s.home, live=False))
    assert f"Last approval problem (inbox_only): {INBOX_ONLY}." in chat_status(s.guard, s.home)
    check = _approvals_check(s)
    assert check.level == "ok" and INBOX_ONLY in check.finding
    assert mock.state.errors == []


def test_auto_asks_lumoauth_again_after_the_hour(tmp_path, mock, monkeypatch):
    s = set_up_guard(tmp_path, mock)
    mock.state.approval_delivery = INBOX
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))["action"] == "approve"
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c2"))["action"] == "approve"
    assert len(mock.state.approvals) == 1
    _shift_clock(monkeypatch, guard_module.INBOX_ONLY_SECONDS + 1)
    # Still no app and no channel: one request, then Hermes's prompt for another hour.
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c3"))["action"] == "approve"
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c4"))["action"] == "approve"
    assert len(mock.state.approvals) == 2
    # The owner installed the app in the meantime: after the next hour, LumoAuth asks there.
    _shift_clock(monkeypatch, guard_module.INBOX_ONLY_SECONDS + 1)
    mock.state.approval_delivery = APP
    mock.state.approval_statuses.extend(["approved"])
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c5")) is None
    assert len(mock.state.approvals) == 3 and len(mock.state.redeems) == 1
    assert (s.home.read_status() or {})["approvalProblem"] is None


def test_the_hour_is_for_auto_only(tmp_path, mock):
    s = set_up_guard(tmp_path, mock)
    mock.state.approval_delivery = INBOX
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))["action"] == "approve"
    # The owner sets `approvals` to `lumoauth`: every call asks through LumoAuth, also within the hour.
    s.home.write_config(mock.config(s.key.kid, approvals="lumoauth"))
    mock.state.approval_statuses.extend(["approved"])
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c2")) is None
    assert len(mock.state.approvals) == 2 and len(mock.state.redeems) == 1


@pytest.mark.parametrize("delivery", [["inbox", "push"], ["inbox", "slack"], ["inbox", "discord"], ["push"]])
def test_auto_with_an_app_or_a_channel_waits_for_lumoauth(tmp_path, mock, delivery):
    s = set_up_guard(tmp_path, mock)
    mock.state.approval_delivery = delivery
    mock.state.approval_statuses.extend(["pending", "approved"])
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"})) is None
    assert mock.state.approval_polls == 2 and len(mock.state.redeems) == 1
    mock.state.approval_statuses.extend(["denied"])
    result = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c2"))
    assert result["action"] == "block" and "the owner refused it" in result["message"]
    assert len(mock.state.approvals) == 2


def test_auto_with_the_inbox_only_is_blocked_when_hermes_would_not_ask(tmp_path, mock):
    from helpers import FakeHost

    s = set_up_guard(tmp_path, mock, host=FakeHost(bypass="Hermes runs with --yolo"))
    mock.state.approval_delivery = INBOX
    result = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))
    assert result["action"] == "block" and "Hermes would allow it without asking" in result["message"]


# ── Refusals of the create request ──────────────────────────────────────────

def test_every_refusal_has_a_sentence():
    assert sorted(CREATE_REFUSALS) == sorted(code for _status, code in REFUSALS)
    for sentence in CREATE_REFUSALS.values():
        assert sentence.endswith(".") and sentence[0].islower()
    assert "Approvals in Hermes still work." in CREATE_REFUSALS["plan_limit_reached"]


@pytest.mark.parametrize("status,code", REFUSALS, ids=REFUSAL_IDS)
def test_a_refusal_blocks_the_call_with_its_sentence_when_approvals_is_lumoauth(tmp_path, mock, status, code, caplog):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth")
    mock.state.approval_create_status = status
    mock.state.approval_create_error = code
    with caplog.at_level(logging.WARNING, logger="lumoauth_hermes"):
        result = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))
    sentence = CREATE_REFUSALS[code]
    assert result["action"] == "block"
    assert f"and approval through LumoAuth is not possible: {sentence}" in result["message"]
    assert ".." not in result["message"]
    assert mock.state.approval_polls == 0 and mock.state.redeems == []
    # The log, status.json, `hermes lumoauth status`, `/lumoauth` and doctor hold the same sentence.
    assert [r.getMessage() for r in caplog.records if code in r.getMessage()] == [
        f"LumoAuth Guard: no approval through LumoAuth ({code}): {sentence}"]
    problem = (s.home.read_status() or {})["approvalProblem"]
    assert (problem["code"], problem["text"]) == (code, sentence)
    assert f"({code}): {sentence}" in format_text(gather(s.home, live=False))
    assert f"Last approval problem ({code}): {sentence}" in chat_status(s.guard, s.home)
    check = _approvals_check(s)
    assert check.level == "warn" and sentence[1:] in check.finding and "/portal/agents/" in check.fix
    assert s.guard.flush()
    assert [(r["decision"], r["outcome"], r["error_code"]) for r in mock.state.receipts] == [
        ("denied", "not_run", "approval_unavailable")]


@pytest.mark.parametrize("status,code", REFUSALS, ids=REFUSAL_IDS)
def test_a_refusal_goes_to_the_hermes_prompt_when_approvals_is_auto(tmp_path, mock, status, code):
    s = set_up_guard(tmp_path, mock)
    mock.state.approval_create_status = status
    mock.state.approval_create_error = code
    result = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))
    assert result["action"] == "approve" and result["rule_key"] == "lumoauth:shell:exec"
    assert (s.home.read_status() or {})["approvalProblem"]["code"] == code
    # A refusal is for one call: the next call asks LumoAuth again.
    mock.state.approval_create_status = 201
    mock.state.approval_delivery = APP
    mock.state.approval_statuses.extend(["approved"])
    assert s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}, call_id="c2")) is None
    assert len(mock.state.approvals) == 2
    assert (s.home.read_status() or {})["approvalProblem"] is None


@pytest.mark.parametrize("status", [202, 428, 403])
def test_the_answers_of_a_request_that_names_a_user_are_still_read(tmp_path, mock, status):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth")
    mock.state.approval_create_status = status
    result = s.guard.pre_tool_call(**call_kwargs("terminal", {"command": "x"}))
    assert result["action"] == "block" and "approval through LumoAuth is not possible" in result["message"]
    assert mock.state.approval_polls == 0 and mock.state.redeems == []


# ── Doctor, status and set-up ───────────────────────────────────────────────

LUMOAUTH_FINDING = ("Approvals through LumoAuth: in the owner's approvals inbox, in the LumoAuth app when it is "
                    "installed, and in Slack or Discord when an approval channel is set up.")
AUTO_FINDING = LUMOAUTH_FINDING + " Hermes's own prompt when LumoAuth reaches no app and no channel."


@pytest.mark.parametrize("switch", [True, False, None])
def test_doctor_says_where_approvals_go_and_sends_no_request(tmp_path, mock, switch):
    config = {} if switch is None else {"canActOnBehalfOfUsers": switch}
    s = set_up_guard(tmp_path, mock, approvals="lumoauth", **config)
    check = _approvals_check(s)
    assert (check.level, check.finding, check.fix) == ("ok", LUMOAUTH_FINDING, "")
    s.home.write_config(mock.config(s.key.kid, approvals="auto", **config))
    check = _approvals_check(s)
    assert (check.level, check.finding) == ("ok", AUTO_FINDING)
    assert mock.state.approvals == [] and mock.state.redeems == []
    rendered = doctor.format_text(doctor.run(home=s.home, offline=True))
    assert "delegation" not in rendered.lower() and "on behalf" not in rendered.lower()


@pytest.mark.parametrize("switch", [True, False])
def test_status_says_where_approvals_go(tmp_path, mock, switch):
    s = set_up_guard(tmp_path, mock, approvals="lumoauth", canActOnBehalfOfUsers=switch)
    text = format_text(gather(s.home, live=False))
    assert "lumoauth (LumoAuth: the owner's approvals inbox, the LumoAuth app, Slack or Discord)" in text
    s.home.write_config(mock.config(s.key.kid, approvals="auto", canActOnBehalfOfUsers=switch))
    text = format_text(gather(s.home, live=False))
    assert "auto (LumoAuth first, Hermes prompt when LumoAuth reaches no app and no channel)" in text
    assert "delegation" not in text.lower()
    assert "approvals: LumoAuth first, Hermes prompt when" in chat_status(s.guard, s.home)
