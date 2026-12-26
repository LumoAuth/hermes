"""The Guard at run time: Hermes hooks -> classification, hard rules, decision, approval, receipt."""

from __future__ import annotations

import atexit
import json
import logging
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from . import approval_text, binding, hard_rules
from .binding import BoundCall, Redeemed, authorization_details, details_problem, redeem_approved_call
from .canonical import arguments_sha256
from .capabilities import any_covers
from .classify import Classification, classify
from .client import AgentClient, AuthError, LumoAuthError
from .config import ConfigError, GuardConfig, GuardHome, is_allowed_url
from .decide import ALLOW, APPROVE, BLOCK, REASONS, Decision, decide
from .environment import Env, current_env, session_env
from .hermes_host import HermesHost
from .keys import AgentKey
from .keys import load as load_key
from .runtime import (
    FLUSH_SECONDS,
    MAX_BACKOFF,
    USAGE_SECONDS,
    Pending,
    PreDecisions,
    ReceiptQueue,
    RuntimeCounters,
    SnapshotStore,
    TaintTracker,
    UsageMeter,
    adopt_queue_file,
    error_code,
    iso,
    save_queue_file,
    send_receipts,
)

logger = logging.getLogger("lumoauth_hermes")

HOST = "hermes"
ON_DEMAND_TIMEOUT = 5.0
ON_DEMAND_MIN_INTERVAL = 10.0
ON_DEMAND_RETRY_MISSING = 2.0
ASK_TIMEOUT = 5.0
ASK_CACHE_SECONDS = 30.0
POLL_SECONDS = 2.0
MIN_APPROVAL_SECONDS = 60
MAX_APPROVAL_SECONDS = 600
#: The longest wait for the answer to a redeem request (SPEC §11.7).
REDEEM_TIMEOUT = 5.0
#: After LumoAuth answered that it does not know the redeem request, the Guard asks again this much later.
REDEEM_RETRY_SECONDS = 300.0
#: Where a request can go, in the order of the text. The owner's approvals inbox on the web takes every
#: request; it notifies nobody.
_DELIVERY = {"push": "the LumoAuth app", "slack": "Slack", "discord": "Discord",
             "inbox": "the LumoAuth approvals inbox"}
#: With ``approvals: auto``, after a request that reached only the inbox, Hermes asks for this long.
INBOX_ONLY_SECONDS = 3600.0
INBOX_ONLY = "LumoAuth reached no app and no approval channel of the owner"
#: Why LumoAuth did not take an approval request, by LumoAuth's code, for the person who runs the plugin.
CREATE_REFUSALS = {
    "on_behalf_of_required": "this agent has no owner in LumoAuth. Set an owner on the agent's page in LumoAuth.",
    "owner_unavailable": "the account of the agent's owner cannot answer in LumoAuth. It is deactivated, blocked "
                         "or deleted. Set another owner on the agent's page.",
    "plan_limit_reached": "your organization used this month's approval requests of its plan. Approvals in Hermes "
                          "still work. The count starts again next month, and a paid plan has no monthly limit.",
    "too_many_pending_approvals": "too many approval requests of this agent still wait for an answer. Answer or "
                                  "wait for them, then try again.",
    "limit_exceeded": "a limit rule of your organization refuses this action.",
}


def delivery_text(delivery: Any) -> str:
    """Where a LumoAuth approval request went, for people: "the LumoAuth app and Slack"."""
    given = [item for item in delivery if isinstance(item, str)] if isinstance(delivery, list) else []
    names = [text for key, text in _DELIVERY.items() if key in given]
    if not names:
        return "LumoAuth"
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def inbox_only(delivery: Any) -> bool:
    """True when a request went to the owner's approvals inbox and nowhere else: nobody was notified."""
    return isinstance(delivery, list) and bool(delivery) and all(item == "inbox" for item in delivery)
STATUS_WRITE_SECONDS = 10.0
PREFIX = "Blocked by LumoAuth Guard."


def _sig(path: Any) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


class Guard:
    """One Guard per Hermes process (``lumoauth_hermes.register`` creates it)."""

    def __init__(
        self,
        *,
        home: GuardHome | None = None,
        host: HermesHost | None = None,
        env_provider: Callable[[], Env] = current_env,
        transport: httpx.BaseTransport | None = None,
        start_worker: bool = True,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.home = home or GuardHome()
        self.host = host or HermesHost()
        self.env_provider = env_provider
        self.transport = transport
        self.start_worker_enabled = start_worker
        self.sleep = sleep
        self.snapshots = SnapshotStore()
        self.taint = TaintTracker()
        #: SPEC §6.3: sessions that ran a tool without publicResult (same window as taint).
        self.private_data = TaintTracker()
        self.predecisions = PreDecisions()
        self.receipts = ReceiptQueue()
        self.usage = UsageMeter()
        self.counters = RuntimeCounters()
        self._lock = threading.RLock()
        self._config: GuardConfig | None = None
        self._config_sig: Any = None
        self._config_error: str | None = None
        self._key: AgentKey | None = None
        self._key_sig: Any = None
        self._key_error: str | None = None
        self._client: AgentClient | None = None
        self._refresh_lock = threading.Lock()
        self._ask_cache: dict[str, float] = {}
        self._ask_note: str | None = None
        #: LumoAuth approvals that a call is waiting for: task id -> what and where.
        self.waiting: dict[str, dict[str, str]] = {}
        #: Set when LumoAuth answered that it does not know the redeem request (SPEC §11.7):
        #: when the Guard last saw it (monotonic) and since when (text, for status).
        self._cannot_redeem: tuple[float, str] | None = None
        self._cannot_redeem_logged = False
        #: ``approvals: auto``: until when (monotonic) Hermes asks, after a request that reached only the inbox.
        self._inbox_only_until = 0.0
        #: Why LumoAuth last took no approval request, or asked nobody: code, text, time (for status and doctor).
        self._approval_problem: dict[str, str] | None = None
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._adopted = False

    # ── State ────────────────────────────────────────────────────────────────
    def state(self) -> tuple[GuardConfig | None, AgentKey | None, str | None]:
        """Current config and key (reloaded when the files change), and why setup is incomplete."""
        with self._lock:
            config_sig = _sig(self.home.config_path)
            key_sig = _sig(self.home.key_path)
            changed = False
            if config_sig != self._config_sig:
                self._config_sig = config_sig
                changed = True
                try:
                    self._config = self.home.read_config()
                    self._config_error = None
                except ConfigError as exc:
                    self._config, self._config_error = None, str(exc)
            if key_sig != self._key_sig:
                self._key_sig = key_sig
                changed = True
                if key_sig is None:
                    self._key, self._key_error = None, None
                else:
                    try:
                        self._key, self._key_error = load_key(self.home), None
                    except (OSError, ValueError) as exc:
                        self._key, self._key_error = None, f"agent-key.pem cannot be loaded ({type(exc).__name__})"
            if changed:
                self._reset_client()
            cfg, key = self._config, self._key
            if cfg is None:
                return None, key, self._config_error or "config.json is missing"
            if key is None:
                return cfg, None, self._key_error or "agent-key.pem is missing"
            if key.kid != cfg.key_id:
                return cfg, key, "agent-key.pem does not match keyId in config.json"
            if self._client is None:
                self._client = AgentClient(cfg, key, transport=self.transport)
            return cfg, key, None

    def _reset_client(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: S110 (closing an old client)
                pass
        self._client = None
        self.snapshots.clear("the configuration changed")
        self.snapshots.last_attempt = 0.0  # nothing was tried with this configuration yet
        self._ask_cache.clear()
        self._cannot_redeem = None  # the new configuration may name another LumoAuth
        self._inbox_only_until = 0.0
        self._approval_problem = None

    @property
    def client(self) -> AgentClient | None:
        return self._client

    # ── Snapshot ────────────────────────────────────────────────────────────
    def refresh_snapshot(self, timeout: float = 10.0) -> bool:
        cfg, _key, problem = self.state()
        client = self._client
        if problem or client is None or cfg is None:
            return False
        if not self._refresh_lock.acquire(timeout=timeout):
            return False
        try:
            return self.snapshots.refresh(client, timeout)
        finally:
            self._refresh_lock.release()

    def _snapshot_for_decision(self, cfg: GuardConfig):
        age = self.snapshots.age()
        if age is None or age > cfg.get("refreshSeconds"):
            since = time.monotonic() - self.snapshots.last_attempt
            # No snapshot at all: try again soon. A stale one: at most every 10 s on the hot path.
            if since >= (ON_DEMAND_RETRY_MISSING if age is None else ON_DEMAND_MIN_INTERVAL):
                self.refresh_snapshot(ON_DEMAND_TIMEOUT)
            elif age is None or age > cfg.get("refreshSeconds") + cfg.get("offlineGraceSeconds"):
                # This call is blocked without a newer snapshot. The worker may be fetching one right now (it
                # starts with the first call after setup): wait for that answer. A failed one blocks the call.
                self._wait_for_refresh(ON_DEMAND_TIMEOUT)
        return self.snapshots.view()

    def _wait_for_refresh(self, timeout: float) -> None:
        """Wait until no refresh is in flight, at most ``timeout`` seconds."""
        if self._refresh_lock.acquire(timeout=timeout):
            self._refresh_lock.release()

    # ── Worker ──────────────────────────────────────────────────────────────
    def ensure_worker(self) -> None:
        if not self.start_worker_enabled:
            return
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            if not self._adopted:
                self._adopted = True
                for receipt in adopt_queue_file(self.home):
                    self.receipts.add(receipt)
                atexit.register(self.shutdown)
            self._worker = threading.Thread(target=self._run, name="lumoauth-guard", daemon=True)
            self._worker.start()

    def _run(self) -> None:
        next_flush = time.monotonic() + FLUSH_SECONDS
        next_usage = time.monotonic() + USAGE_SECONDS
        next_status = 0.0
        backoff = FLUSH_SECONDS
        while not self._stop.is_set():
            self.receipts.wake.wait(1.0)
            self.receipts.wake.clear()
            if self._stop.is_set():
                break
            try:
                now = time.monotonic()
                cfg, _key, problem = self.state()
                self.receipts.expire_pending(now)
                if cfg is not None and problem is None:
                    # Refresh a little early, so that a call rarely has to wait for it.
                    refresh = cfg.get("refreshSeconds")
                    age = self.snapshots.age()
                    if (age is None or age >= max(refresh - 5, 25)) and \
                            now - self.snapshots.last_attempt >= min(refresh, 30):
                        self.refresh_snapshot()
                    if (len(self.receipts) >= 20 or now >= next_flush) and self._client is not None:
                        if not cfg.get("receipts"):
                            self.receipts.take(10**6)
                        wait = None
                        while len(self.receipts) and wait is None:
                            wait = send_receipts(self._client, self.receipts)
                        if wait is None:
                            backoff = FLUSH_SECONDS
                            next_flush = now + FLUSH_SECONDS
                        else:
                            backoff = min(max(backoff * 2, wait), MAX_BACKOFF)
                            next_flush = now + backoff
                    if now >= next_usage and self._client is not None:
                        next_usage = now + USAGE_SECONDS
                        self._flush_usage(cfg)
                if now >= next_status:
                    next_status = now + STATUS_WRITE_SECONDS
                    self.write_status()
            except Exception:
                logger.debug("LumoAuth Guard worker step failed", exc_info=True)

    def _flush_usage(self, cfg: GuardConfig) -> None:
        tokens = self.usage.take()
        if tokens <= 0 or not cfg.get("reportUsage") or self._client is None:
            return
        try:
            response = self._client.report_usage(tokens, timeout=10.0)
        except LumoAuthError:
            self.usage.put_back(tokens)
            return
        if response.status_code == 200:
            self.usage.reported += tokens
        elif response.status_code in (429,) or response.status_code >= 500:
            self.usage.put_back(tokens)

    def flush(self, timeout: float = 10.0) -> bool:
        """Send queued receipts and usage now (tests, status). True when the queue is empty."""
        cfg, _key, problem = self.state()
        if cfg is None or problem or self._client is None:
            return False
        self.receipts.expire_pending(time.monotonic())
        if not cfg.get("receipts"):
            self.receipts.take(10**6)
        while len(self.receipts):
            if send_receipts(self._client, self.receipts, timeout=timeout) is not None:
                return False
        self._flush_usage(cfg)
        return True

    def shutdown(self, timeout: float = 3.0) -> None:
        """Stop the worker; send what can be sent quickly and keep the rest for the next process."""
        self._stop.set()
        self.receipts.wake.set()
        deadline = time.monotonic() + timeout
        cfg = self._config
        if self._client is not None and cfg is not None and cfg.get("receipts"):
            while len(self.receipts) and time.monotonic() < deadline:
                if send_receipts(self._client, self.receipts, timeout=max(0.5, deadline - time.monotonic())):
                    break
        if cfg is not None and cfg.get("receipts"):
            save_queue_file(self.home, self.receipts.drain_all())
        self.write_status()

    def write_status(self) -> None:
        cfg = self._config
        if cfg is None:
            return
        snap = self.snapshots.snapshot
        data = {
            "pid": os.getpid(),
            "updatedAt": iso(),
            "agentId": cfg.agent_id,
            "snapshot": None if snap is None else {
                "status": snap.status, "capabilityCount": len(snap.capabilities),
                "fetchedAt": datetime.fromtimestamp(snap.fetched_wall, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "lastError": self.snapshots.last_error,
            "askFallback": self._ask_note,
            "cannotBindApprovals": None if self._cannot_redeem is None else self._cannot_redeem[1],
            "approvalProblem": self._approval_problem,
            "senderConstrained": None if self._client is None else self._client.sender_constrained,
            "receipts": {"queued": len(self.receipts), "pending": self.receipts.pending_count,
                         "sent": self.receipts.sent, "dropped": self.receipts.dropped,
                         "rejected": self.receipts.rejected},
            "usageReported": self.usage.reported,
            "taintedSessions": self.taint.count(cfg.taint.window_seconds),
            "waiting": list(self.waiting.values()),
            "decisions": dict(self.counters.counts),
            "recent": [vars(r) for r in self.counters.recent],
        }
        try:
            self.home.write_private(self.home.status_path, (json.dumps(data, indent=2) + "\n").encode("utf-8"))
        except OSError:
            pass

    # ── Hooks ───────────────────────────────────────────────────────────────
    def pre_tool_call(self, tool_name: str = "", args: Any = None, task_id: str = "", session_id: str = "",
                      tool_call_id: str = "", conversation_id: str = "", **_: Any) -> dict[str, Any] | None:
        try:
            return self._pre_tool_call(str(tool_name or ""), args if isinstance(args, dict) else {},
                                       str(task_id or ""), str(session_id or ""), str(tool_call_id or ""),
                                       str(conversation_id or ""), BoundCall.of(tool_name, args))
        except Exception as exc:  # fail closed, never raise into Hermes
            logger.error("LumoAuth Guard could not check a call to %s: %s", str(tool_name)[:100],
                         type(exc).__name__)
            logger.debug("LumoAuth Guard internal error", exc_info=True)
            return {"action": "block", "message": f"{PREFIX} The Guard could not check this call "
                                                  f"({type(exc).__name__}), so it does not run."}

    def _taint_keys(self, session_id: str, task_id: str, conversation_id: str) -> tuple[str, ...]:
        primary = session_id or task_id
        keys = [f"s:{primary}"] if primary else []
        if conversation_id:
            keys.append(f"c:{conversation_id}")
        return tuple(keys)

    def _pre_tool_call(self, tool_name: str, args: dict[str, Any], task_id: str, session_id: str,
                       tool_call_id: str, conversation_id: str, call: BoundCall | None = None,
                       ) -> dict[str, Any] | None:
        call = call if call is not None else BoundCall.of(tool_name, args)
        if call.frozen is not None:
            # SPEC §11.7: one private copy of the arguments, taken before anybody is asked. The decision,
            # the approval text and the digest of the call all come from this copy.
            args = call.frozen
        cfg, key, problem = self.state()
        if cfg is not None and problem is None:
            self.ensure_worker()
        env = session_env(self.env_provider(), task_id)
        cls = classify(tool_name, args, env)
        # SPEC §4.1a: a dispatcher call is decided as the call it runs, on that call's arguments.
        call_args = cls.call_args
        hook_sha = arguments_sha256(args)
        sha = hook_sha if cls.dispatchedBy is None else arguments_sha256(call_args)
        primary = session_id or task_id
        locked = self.home.is_locked()
        set_up = cfg is not None and problem is None
        if cls.dispatchedBy is None and set_up and not locked and \
                self.predecisions.take((primary, cls.tool, hook_sha)):
            # The inner call of a dispatcher call that was just allowed: one decision, one receipt.
            self._record(tool_name, "allowed", "pre_decided")
            return None
        link = _Link(tool_name, hook_sha, (primary, cls.tool, sha) if cls.dispatchedBy else None)
        taint_keys = self._taint_keys(session_id, task_id, conversation_id)
        policy = cfg.taint if cfg is not None else None
        tainted = bool(policy and policy.enabled and self.taint.is_tainted(taint_keys, policy.window_seconds))
        holds_private = bool(policy and policy.enabled
                             and self.private_data.is_tainted(taint_keys, policy.window_seconds))
        hard = hard_rules.evaluate(cls, call_args, env, tainted=tainted,
                                   extra_protected=tuple(cfg.get("extraProtectedPaths")) if cfg else (),
                                   allow_paths=tuple(cfg.get("allowPaths")) if cfg else ())
        snapshot = None
        if not locked and set_up and hard.rule != "deny":
            snapshot = self._snapshot_for_decision(cfg)  # type: ignore[arg-type]
        context: dict[str, Any] = {}
        ask = self._ask_function(cfg, cls, context) if set_up and cfg.decision_mode == "server" else None  # type: ignore[union-attr]
        decision = decide(
            capability=cls.capability, risk=cls.risk, egress=cls.egress,
            persists_instructions=cls.persistsInstructions, hard_rule=hard.rule, locked=locked, set_up=set_up,
            snapshot=snapshot, tainted=tainted, holds_private_data=holds_private,
            config=cfg.decision_config() if cfg else _default_decision_config(),
            ask=ask,
        )
        audit_id = context.get("audit_id")
        name = cls.raw_name or cls.tool
        if decision.outcome == ALLOW:
            self._record(name, "allowed", decision.reason)
            self._pending(cls, sha, "allowed", tool_call_id, session_id, taint_keys, audit_id=audit_id, link=link)
            if link.predecision:
                self.predecisions.add(link.predecision)
            self._mark_ran(cls.ingestsUntrusted, not cls.publicResult, taint_keys)
            return None
        if decision.outcome == BLOCK:
            self._record(name, decision.receipt_decision, decision.reason)
            self._final_receipt(cls, sha, decision.receipt_decision, decision.reason, audit_id=audit_id)
            return {"action": "block", "message": self._block_message(decision, cfg, cls, hard, problem)}
        if decision.outcome != APPROVE or cfg is None:
            raise RuntimeError("unexpected decision")
        return self._approve(cfg, cls, call_args, sha, decision, hard, tool_call_id, session_id, taint_keys,
                             audit_id, link, call,
                             lambda: self._recheck(tool_name, args, task_id, taint_keys, hard))

    def _recheck(self, tool_name: str, args: dict[str, Any], task_id: str, taint_keys: tuple[str, ...],
                 shown: hard_rules.HardRule) -> _Asked | None:
        """SPEC §11.7: the machine and the agent can change while a person decides, so the call is decided again.

        None: the approval may be used. Otherwise why the call does not run.
        """
        cfg, _key, problem = self.state()
        locked = self.home.is_locked()
        set_up = cfg is not None and problem is None
        env = session_env(self.env_provider(), task_id)
        cls = classify(tool_name, args, env)
        policy = cfg.taint if cfg is not None else None
        on = bool(policy and policy.enabled)
        tainted = on and self.taint.is_tainted(taint_keys, policy.window_seconds)  # type: ignore[union-attr]
        hard = hard_rules.evaluate(cls, cls.call_args, env, tainted=tainted,
                                   extra_protected=tuple(cfg.get("extraProtectedPaths")) if cfg else (),
                                   allow_paths=tuple(cfg.get("allowPaths")) if cfg else ())
        snapshot = None
        if not locked and set_up and hard.rule != "deny":
            snapshot = self._snapshot_for_decision(cfg)  # type: ignore[arg-type]
        again = decide(
            capability=cls.capability, risk=cls.risk, egress=cls.egress,
            persists_instructions=cls.persistsInstructions, hard_rule=hard.rule, locked=locked, set_up=set_up,
            snapshot=snapshot, tainted=tainted,
            holds_private_data=on and self.private_data.is_tainted(
                taint_keys, policy.window_seconds),  # type: ignore[union-attr]
            config=cfg.decision_config() if cfg else _default_decision_config(), ask=None,
        )
        if again.outcome == BLOCK:
            return _Asked("stopped", self._block_message(again, cfg, cls, hard, problem), code=again.reason,
                          decision=again)
        if hard.rule == "approve" and (shown.rule != "approve" or shown.cls != hard.cls):
            return _Asked("blocked", code="call_changed", new_rule=True)
        return None

    def _approve(self, cfg: GuardConfig, cls: Classification, args: dict[str, Any], sha: str, decision: Decision,
                 hard: hard_rules.HardRule, tool_call_id: str, session_id: str, taint_keys: tuple[str, ...],
                 audit_id: str | None, link: _Link, call: BoundCall,
                 recheck: Callable[[], _Asked | None]) -> dict[str, Any] | None:
        why = REASONS.get(decision.reason, decision.reason)
        text = approval_text.build(
            tool=cls.tool, capability=cls.capability, risk=cls.risk, why=why, args=args, server=cls.server,
            mcp_tool=cls.mcpTool, command_args=cls.command_args, command=cls.command,
            hard_rule=decision.reason == "hard_rule_approve",
        )
        name = cls.raw_name or cls.tool
        # SPEC §7.5: a request without on_behalf_of asks the agent's own owner, on every plan. So `auto`
        # asks through LumoAuth first, and Hermes's own prompt takes the call when LumoAuth is not available.
        if cfg.approvals in ("lumoauth", "auto"):
            asked = self._push_approval(cfg, cls, sha, text, tool_call_id, why, call, recheck)
            result, detail = asked.result, asked.detail
            if result == "stopped" and asked.decision is not None:
                # Something changed while the person decided: the Guard blocks this call now.
                self._record(name, asked.decision.receipt_decision, asked.code)
                self._final_receipt(cls, sha, asked.decision.receipt_decision, asked.code, audit_id=audit_id)
                return {"action": "block", "message": detail}
            if result == "blocked":
                # SPEC §11.7: the approval is for one exact call. Without a digest nobody is asked; after an
                # approval, a changed call and an approval that LumoAuth did not release both stop the call.
                note = asked.code if asked.redeemed is None else f"{asked.code} ({asked.redeemed.code})"
                self._record(name, "blocked", note)
                self._final_receipt(cls, sha, "blocked", asked.code, audit_id=audit_id)
                return {"action": "block", "message": self._block_message(
                    decision, cfg, cls, hard, None, outcome="new_rule" if asked.new_rule else asked.code, detail=detail,
                    redeemed=asked.redeemed)}
            if result == "approved":
                self._record(name, "approved", decision.reason)
                self._pending(cls, sha, "approved", tool_call_id, session_id, taint_keys, audit_id=audit_id,
                              link=link)
                if link.predecision:
                    self.predecisions.add(link.predecision)
                self._mark_ran(cls.ingestsUntrusted, not cls.publicResult, taint_keys)
                return None
            if result in ("refused", "expired"):
                self._record(name, result, decision.reason)
                self._final_receipt(cls, sha, result, decision.reason, audit_id=audit_id)
                return {"action": "block", "message": self._block_message(decision, cfg, cls, hard, None,
                                                                          outcome=result, detail=detail)}
            if cfg.approvals != "auto":
                self._record(name, "denied", decision.reason)
                self._final_receipt(cls, sha, "denied", "approval_unavailable", audit_id=audit_id)
                return {"action": "block", "message": self._block_message(
                    decision, cfg, cls, hard, None, outcome="push_unavailable", detail=detail)}
            # auto: fall back to the host's approval prompt for this call.
        bypass = self.host.auto_grant_reason()
        if bypass:
            self._record(name, "denied", decision.reason)
            self._final_receipt(cls, sha, "denied", "host_approvals_off", audit_id=audit_id)
            return {"action": "block", "message": self._block_message(decision, cfg, cls, hard, None,
                                                                      outcome="host_off", detail=bypass)}
        # SPEC §6.4: "session"/"always" answers count only for a capability that is not granted;
        # hard-rule and taint approvals ask every time.
        remember = cfg.get("rememberApprovals") and decision.reason == "not_granted"
        rule_key = f"lumoauth:{cls.capability}" if remember else \
            f"lumoauth:{cls.capability}:{secrets.token_hex(6)}"
        self._record(name, "approval_requested", decision.reason)
        self._pending(cls, sha, "approved", tool_call_id, session_id, taint_keys, audit_id=audit_id,
                      host_approval=True, rule_key=rule_key, link=link)
        return {"action": "approve", "message": text.description, "rule_key": rule_key}

    def _push_approval(self, cfg: GuardConfig, cls: Classification, sha: str, text: approval_text.ApprovalText,
                       tool_call_id: str, why: str, call: BoundCall,
                       recheck: Callable[[], _Asked | None]) -> _Asked:
        """LumoAuth approval by the agent's owner: in the approvals inbox, the app, Slack or Discord
        (SPEC §7.5, §11.7).

        ``approved`` means: a person approved the call, LumoAuth released the approval for exactly this
        call (the redeem request), and the host still holds that call. ``refused`` and ``expired`` carry
        where the person was asked. ``unavailable`` means that nobody could be asked on this channel.
        ``blocked`` means that the call does not run whatever the channel: it has no digest, it changed
        after the person was asked, or LumoAuth did not release the approval. ``stopped`` means that the
        Guard blocks the call now, for a reason that came up while the person decided.
        """
        client = self._client
        if client is None:
            return _Asked("unavailable", "LumoAuth is not set up on this machine")
        started = time.monotonic()
        if cfg.approvals == "auto" and started < self._inbox_only_until:
            # Each request counts against the plan's monthly number, and the last one notified nobody.
            return _Asked("unavailable", INBOX_ONLY, code="inbox_only")
        hook_timeout = self.host.hook_timeout()
        budget = (hook_timeout - 5.0) if hook_timeout > 0 else 600.0
        if budget < 5.0:
            return _Asked("unavailable", "Hermes's hook timeout is too short to wait for an answer")
        if not self._can_redeem(client):
            # No approval is asked for that could not be used: an approval that is not redeemed never
            # lets a call run.
            return _Asked("unavailable", "this LumoAuth deployment cannot bind an approval to one call. Hermes's "
                                         "own approval prompt still works when `approvals` is `host` or `auto`")
        digest = call.digest()
        if digest is None:
            return _Asked("blocked", call.problem or "the call has no digest", code="unbindable")
        details = authorization_details(cls.capability, digest)
        problem = details_problem(details)
        if problem:
            return _Asked("blocked", problem, code="capability_too_long")
        deadline = started + budget
        task = f"{HOST}-{tool_call_id or secrets.token_hex(8)}"[:128]
        meta: dict[str, Any] = {"kind": "tool_call", "host": HOST, "tool": (cls.raw_name or cls.tool)[:200]}
        if cls.server:
            meta["server"] = cls.server
        # SPEC §3.1 approvalDetails: "none" keeps argument values out of the LumoAuth request.
        with_args = cfg.get("approvalDetails") != "none"
        description = text.description if with_args else "\n".join(text.description.split("\n")[:3])
        meta.update({"capability": cls.capability, "risk": cls.risk, "why": why, "title": text.title,
                     "args": list(text.arg_lines) if with_args else [], "arguments_sha256": sha})
        # How long a person may answer: as long as this call keeps polling (SPEC §7.5).
        expires_in = int(min(max(budget, MIN_APPROVAL_SECONDS), MAX_APPROVAL_SECONDS))
        # No on_behalf_of: the request names nobody, and LumoAuth asks the agent's own owner (SPEC §7.5).
        body = {"task_id": task, "reason": approval_text.cut(description, 480), "impact": text.impact,
                "expires_in": expires_in, "meta": meta, "authorization_details": details}
        try:
            response = client.request_approval(body, timeout=min(10.0, budget))
        except LumoAuthError as exc:
            return _Asked("unavailable", f"LumoAuth could not send the request ({exc})")
        try:
            answer = response.json()
        except ValueError:
            answer = {}
        answer = answer if isinstance(answer, dict) else {}
        # 202, 428 and 403 delegation_not_permitted belong to a request that names a user. They do not come
        # for this form; reading them costs nothing.
        if response.status_code == 202:
            return _Asked("unavailable", "the owner has no LumoAuth app enrolled (LumoAuth sent an e-mail instead)")
        if response.status_code == 428:
            return _Asked("unavailable", "the owner has no LumoAuth app enrolled")
        code = error_code(answer.get("error"))
        if response.status_code != 201 or not isinstance(answer.get("approval_token"), str):
            # No person was asked on this channel: the agent has no owner, the owner cannot answer, or a limit
            # of the plan, of the organization or of the agent refuses the request.
            sentence = CREATE_REFUSALS.get(code or "")
            if sentence:
                return self._approval_refused(code or "", sentence)
            if response.status_code == 403:
                return _Asked("unavailable", f"LumoAuth does not allow it ({code or 'forbidden'})")
            return _Asked("unavailable", f"LumoAuth answered HTTP {response.status_code}"
                                         + (f" ({code})" if code else ""))
        token = answer["approval_token"]
        delivery = answer.get("delivery")
        where = delivery_text(delivery)
        url = answer.get("approval_url")
        url = url[:500] if isinstance(url, str) and is_allowed_url(url) and url.isprintable() else ""
        if inbox_only(delivery) and cfg.approvals == "auto":
            # Nobody was notified, so Hermes asks for this call, and for the calls of the next hour. The
            # request is left to expire. Nothing redeems it, so an answer to it lets nothing run.
            self._inbox_only_until = time.monotonic() + INBOX_ONLY_SECONDS
            self._note_approval_problem("inbox_only", f"{INBOX_ONLY}. Hermes's own prompt asks instead, and "
                                                      "LumoAuth is not asked again for one hour.", logging.INFO)
            return _Asked("unavailable", INBOX_ONLY, code="inbox_only")
        self._approval_problem = None
        expires_at = _parse_time(answer.get("expires_at"))
        if expires_at is not None:
            deadline = min(deadline, time.monotonic() + max(0.0, expires_at - time.time()))
        answers_at = f" The owner answers at {url}" if url else ""
        if inbox_only(delivery):
            logger.warning("LumoAuth Guard: waiting for approval in %s (%s). %s.%s", where, cls.capability,
                           INBOX_ONLY, answers_at)
        else:
            logger.info("LumoAuth Guard: waiting for approval in %s (%s).%s", where, cls.capability, answers_at)
        self.waiting[task] = {"tool": (cls.raw_name or cls.tool)[:200], "capability": cls.capability,
                              "where": where, "since": iso(), "url": url}
        self.write_status()
        try:
            result, where = self._poll_approval(client, token, deadline, where)
        finally:
            self.waiting.pop(task, None)
            self.write_status()
        if result != "approved":
            return _Asked(result, where)
        # Hermes stops waiting for the hook at its timeout, and then blocks the call itself.
        latest = started + hook_timeout - 1.0 if hook_timeout > 0 else None
        # An approval is not used for a call that the Guard stops now.
        stopped = recheck()
        if stopped is not None:
            logger.warning("LumoAuth Guard: the approved call to %s does not run (%s).", call.name[:100], stopped.code)
            return stopped
        return self._release(client, cls, call, token, digest, where, latest)

    def _release(self, client: AgentClient, cls: Classification, call: BoundCall, token: str, digest: str,
                 where: str, latest: float | None) -> _Asked:
        """After a person approved: let the call run only when it is still the approved call and LumoAuth
        released the approval for it (SPEC §11.7). There is no setting that skips this step."""
        if not call.unchanged(digest):
            logger.warning("LumoAuth Guard: the call to %s changed after the owner was asked. It does not run.",
                           call.name[:100])
            return _Asked("blocked", where, code="call_changed")
        timeout = REDEEM_TIMEOUT if latest is None else min(REDEEM_TIMEOUT, max(1.0, latest - time.monotonic()))
        redeemed = redeem_approved_call(client, token, digest, timeout=timeout)
        if not redeemed.ok:
            logger.warning("LumoAuth Guard: LumoAuth did not release the approval for %s (%s). The call does not run.",
                           cls.capability, redeemed.code)
            if redeemed.unsupported:
                self._note_cannot_redeem()
            return _Asked("blocked", where, code="call_changed", redeemed=redeemed)
        # The arguments are the host's own object: compare once more, as late as the hook can.
        if not call.unchanged(digest):
            logger.warning("LumoAuth Guard: the call to %s changed after the owner was asked. It does not run.",
                           call.name[:100])
            return _Asked("blocked", where, code="call_changed")
        return _Asked("approved", where)

    def _approval_refused(self, code: str, sentence: str) -> _Asked:
        """LumoAuth did not take the approval request, for a reason that the person who runs the plugin can act on."""
        self._note_approval_problem(code, sentence, logging.WARNING)
        return _Asked("unavailable", sentence, code=code)

    def _note_approval_problem(self, code: str, text: str, level: int) -> None:
        """Keep the last approval problem for ``status`` and ``doctor``, and write it to the log."""
        self._approval_problem = {"code": code, "text": text, "at": iso()}
        logger.log(level, "LumoAuth Guard: no approval through LumoAuth (%s): %s", code, text)
        self.write_status()

    def _note_cannot_redeem(self) -> None:
        """LumoAuth answered that it does not know the redeem request: say so once, and keep it for status."""
        since = self._cannot_redeem[1] if self._cannot_redeem is not None else iso()
        self._cannot_redeem = (time.monotonic(), since)
        if not self._cannot_redeem_logged:
            self._cannot_redeem_logged = True
            logger.warning("LumoAuth Guard: %s", binding.CANNOT_BIND)
        self.write_status()

    def _can_redeem(self, client: AgentClient) -> bool:
        """False while LumoAuth is known not to have the redeem request.

        After ``REDEEM_RETRY_SECONDS`` the Guard asks LumoAuth again, with a redeem request for an approval
        token that does not exist. It redeems nothing; the form of the answer shows whether LumoAuth knows
        the request now.
        """
        state = self._cannot_redeem
        if state is None:
            return True
        if time.monotonic() - state[0] < REDEEM_RETRY_SECONDS:
            return False
        probe = redeem_approved_call(client, secrets.token_urlsafe(32), secrets.token_hex(32), timeout=REDEEM_TIMEOUT)
        if probe.route_known:
            self._cannot_redeem = None
            logger.info("LumoAuth Guard: LumoAuth can bind an approval to one call again.")
            self.write_status()
            return True
        self._cannot_redeem = (time.monotonic(), state[1])
        return False

    def _poll_approval(self, client: AgentClient, token: str, deadline: float, where: str) -> tuple[str, str]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "expired", where
            self.sleep(min(POLL_SECONDS, remaining))
            try:
                status_response = client.approval_status(token, timeout=min(5.0, max(0.5, remaining)))
            except LumoAuthError:
                continue
            if status_response.status_code != 200:
                if status_response.status_code in (403, 404):
                    return "expired", where
                continue
            try:
                status = status_response.json().get("status")
            except (ValueError, AttributeError):
                continue
            if status == "approved":
                return "approved", where
            if status == "denied":
                return "refused", where
            if status == "expired":
                return "expired", where

    def _ask_function(self, cfg: GuardConfig, cls: Classification,
                      context: dict[str, Any]) -> Callable[[str], bool | None]:
        def ask(capability: str) -> bool | None:
            client = self._client
            if client is None:
                return None
            cached = self._ask_cache.get(capability)
            if cached is not None and cached > time.monotonic():
                return True
            try:
                answer = client.ask(capability, {"tool": cls.tool, "server": cls.server, "host": HOST},
                                    timeout=ASK_TIMEOUT)
            except AuthError:
                return None
            except LumoAuthError as exc:
                if exc.status == 429 and exc.error == "budget_exceeded":
                    self._ask_note = "the agent's budget is spent"
                    return False
                self._ask_note = "Ask API unavailable; the snapshot decided" + (
                    f" ({exc.error})" if exc.error else "")
                return None
            audit = answer.get("audit_id")
            if isinstance(audit, str) and len(audit) == 16:
                context["audit_id"] = audit
            allowed = answer.get("allowed") is True
            if allowed:
                self._ask_cache[capability] = time.monotonic() + ASK_CACHE_SECONDS
            self._ask_note = None
            return allowed

        return ask

    def post_tool_call(self, tool_name: str = "", args: Any = None, status: str = "", duration_ms: Any = None,
                       error_type: Any = None, tool_call_id: str = "", session_id: str = "", task_id: str = "",
                       conversation_id: str = "", **_: Any) -> None:
        try:
            self._post_tool_call(str(tool_name or ""), args if isinstance(args, dict) else {}, str(status or ""),
                                 duration_ms, error_type, str(tool_call_id or ""), str(session_id or ""))
        except Exception:
            logger.debug("LumoAuth Guard post_tool_call failed", exc_info=True)

    def _post_tool_call(self, tool_name: str, args: dict[str, Any], status: str, duration_ms: Any,
                        error_type: Any, tool_call_id: str, session_id: str) -> None:
        key = (session_id, tool_name, arguments_sha256(args))
        pending = self.receipts.find_pending(tool_call_id, key, pop=True)
        if pending is None:
            return
        receipt = pending.receipt
        ran = status not in ("blocked", "cancelled")
        receipt["outcome"] = {"ok": "succeeded", "error": "failed", "timeout": "failed"}.get(status, "not_run")
        if pending.host_approval:
            if pending.choice is not None:
                receipt["decision"] = {"once": "approved", "session": "approved", "always": "approved",
                                       "smart_approve": "approved", "deny": "refused",
                                       "smart_deny": "refused"}.get(pending.choice, "expired")
            else:
                receipt["decision"] = "approved" if ran else ("expired" if status == "cancelled" else "denied")
            if receipt["decision"] != "approved":
                receipt["outcome"] = "not_run"
        if isinstance(duration_ms, (int, float)) and not isinstance(duration_ms, bool) and duration_ms >= 0:
            receipt["duration_ms"] = min(int(duration_ms), 86_400_000)
        if receipt["outcome"] == "failed":
            code = error_code(error_type)
            if code:
                receipt["error_code"] = code
        if pending.send:
            self.receipts.add(receipt)
        if ran:
            self._mark_ran(pending.ingests_untrusted, pending.reads_private, pending.taint_keys)

    def post_approval_response(self, choice: str = "", pattern_key: str = "", tool_call_id: str = "",
                               **_: Any) -> None:
        try:
            key = str(pattern_key or "")
            if not key.startswith("plugin_rule:lumoauth:"):
                return
            pending = self.receipts.find_approval(str(tool_call_id or ""), key[len("plugin_rule:"):])
            if pending is not None:
                pending.choice = str(choice or "")
                if pending.predecision and pending.choice in ("once", "session", "always"):
                    self.predecisions.add(pending.predecision)
                self._record(pending.receipt.get("tool", ""), f"answer_{pending.choice}", "host_approval")
        except Exception:
            logger.debug("LumoAuth Guard post_approval_response failed", exc_info=True)

    def post_api_request(self, usage: Any = None, **_: Any) -> None:
        try:
            if isinstance(usage, dict):
                self.usage.add(usage.get("total_tokens"))
        except Exception:
            logger.debug("LumoAuth Guard post_api_request failed", exc_info=True)

    def on_session_start(self, **_: Any) -> None:
        try:
            cfg, _key, problem = self.state()
            if cfg is not None and problem is None:
                self.ensure_worker()
                self.receipts.wake.set()
        except Exception:
            logger.debug("LumoAuth Guard on_session_start failed", exc_info=True)

    # ── Receipts and messages ─────────────────────────────────────────────────
    def _record(self, tool: str, decision: str, reason: str) -> None:
        self.counters.record(tool, decision, reason)

    def _granted(self, capability: str) -> bool:
        snap = self.snapshots.snapshot
        return snap is not None and any_covers(snap.capabilities, capability)

    def _base_receipt(self, cls: Classification, sha: str, decision: str,
                      audit_id: str | None) -> dict[str, Any]:
        receipt: dict[str, Any] = {"tool": (cls.raw_name or cls.tool)[:200] or "unknown", "decision": decision,
                                   "arguments_sha256": sha, "occurred_at": iso()}
        if cls.server:
            receipt["server_id"] = cls.server[:100]
        if audit_id:
            receipt["audit_id"] = audit_id
        return receipt

    def _receipts_on(self) -> bool:
        cfg = self._config
        return cfg is not None and bool(cfg.get("receipts"))

    def _final_receipt(self, cls: Classification, sha: str, decision: str, reason: str,
                       audit_id: str | None = None) -> None:
        if not self._receipts_on():
            return
        receipt = self._base_receipt(cls, sha, decision, audit_id)
        receipt["outcome"] = "not_run"
        code = error_code(reason)
        if code:
            receipt["error_code"] = code
        self.receipts.add(receipt)

    def _mark_ran(self, ingests_untrusted: bool, reads_private: bool, taint_keys: tuple[str, ...]) -> None:
        """SPEC §6.3: after a call ran, taint the session and note that it holds private data."""
        if ingests_untrusted:
            self.taint.mark(taint_keys)
        if reads_private:
            self.private_data.mark(taint_keys)

    def _pending(self, cls: Classification, sha: str, decision: str, tool_call_id: str, session_id: str,
                 taint_keys: tuple[str, ...], *, audit_id: str | None = None, host_approval: bool = False,
                 rule_key: str = "", link: _Link | None = None) -> None:
        send = self._receipts_on()
        # A host approval of a tool that reads untrusted content taints the session once it ran
        # (and one that reads private data marks it, §6.3), so it is tracked even when receipts are off.
        if not send and not ((cls.ingestsUntrusted or not cls.publicResult) and host_approval):
            return
        receipt = self._base_receipt(cls, sha, decision, audit_id)
        self.receipts.add_pending(Pending(
            receipt=receipt, created=time.monotonic(), tool_call_id=tool_call_id,
            match_key=(session_id, link.hook_name, link.hook_sha) if link else (session_id, cls.raw_name or cls.tool,
                                                                                    sha),
            host_approval=host_approval, rule_key=rule_key, ingests_untrusted=cls.ingestsUntrusted,
            reads_private=not cls.publicResult,
            taint_keys=taint_keys, send=send, predecision=link.predecision if link else None,
        ))

    def _block_message(self, decision: Decision, cfg: GuardConfig | None, cls: Classification,
                       hard: hard_rules.HardRule, problem: str | None, *, outcome: str = "",
                       detail: str = "", redeemed: Redeemed | None = None) -> str:
        reason = decision.reason
        if reason == "locked":
            return f"{PREFIX} Locked by the owner: run `hermes lumoauth unlock`."
        if reason == "not_set_up":
            extra = f" ({problem})" if problem and "missing" not in problem else ""
            return f"{PREFIX} LumoAuth Guard is not set up{extra}: run `hermes lumoauth setup`."
        if reason == "hard_rule":
            return f"{PREFIX} {REASONS['hard_rule']}: {hard.describe or 'protected'}."
        if reason == "snapshot_unavailable":
            return f"{PREFIX} {REASONS['snapshot_unavailable']}. Check the connection with `hermes lumoauth status`."
        if reason == "agent_inactive":
            snap = self.snapshots.snapshot
            status = snap.status if snap else "inactive"
            return f"{PREFIX} {REASONS['agent_inactive']} (status: {status})."
        hint = ""
        if reason == "not_granted" and cfg is not None:
            hint = (f" Ask the owner to add the capability `{cls.capability}` to the agent in LumoAuth: "
                    f"{cfg.agent_url}")
        why = REASONS.get(reason, reason)
        if reason == "hard_rule_approve" and hard.describe:
            why = f"{why}: {hard.describe}"
        if outcome in ("unbindable", "capability_too_long"):
            # SPEC §11.7: a LumoAuth approval is for one exact call, so a call without a digest is not asked.
            return (f"{PREFIX} {why}. It needs a LumoAuth approval, and LumoAuth cannot approve this call: "
                    f"{detail}. Nobody was asked, and the call does not run.{hint}")
        asked = f" (asked in {detail})" if detail else ""
        if outcome == "new_rule":
            return (f"{PREFIX} {binding.CALL_CHANGED}: a rule that the owner was not shown protects this call now. "
                    "The call does not run.")
        if outcome == "call_changed" and redeemed is None:
            return (f"{PREFIX} {binding.CALL_CHANGED}: the arguments changed after the owner was "
                    f"asked{asked}. The call does not run.")
        if outcome == "call_changed" and redeemed is not None and redeemed.unsupported:
            after = ("The Guard now asks in Hermes's own approval prompt." if cfg is not None
                     and cfg.approvals == "auto" else
                     "Calls that need a LumoAuth approval are blocked. Hermes's own approval prompt still works "
                     "when `approvals` is `host` or `auto`.")
            return (f"{PREFIX} {why}. The owner approved it{asked}, but this LumoAuth deployment cannot bind an "
                    f"approval to one call, so the call does not run. {after}")
        if outcome == "call_changed" and redeemed is not None:
            return (f"{PREFIX} {why}. The owner approved it{asked}, but LumoAuth did not release the approval "
                    f"for this call ({redeemed.explain()}). The call does not run.{hint}")
        if outcome == "refused":
            return f"{PREFIX} {why}, and the owner refused it{asked}.{hint}"
        if outcome == "expired":
            return f"{PREFIX} {why}, and the owner did not answer in time{asked}.{hint}"
        if outcome == "push_unavailable":
            end = "" if detail.endswith(".") else "."
            return f"{PREFIX} {why}, and approval through LumoAuth is not possible: {detail}{end}{hint}"
        if outcome == "host_off":
            return (f"{PREFIX} {why}. It needs a person's approval, but Hermes would allow it without asking "
                    f"({detail}), so the Guard blocks it.{hint}")
        if reason == "approvals_off":
            if cfg is not None and hard.rule != "approve" and not self._granted(cls.capability):
                hint = (f" Ask the owner to add the capability `{cls.capability}` to the agent in LumoAuth: "
                        f"{cfg.agent_url}")
            return f"{PREFIX} {REASONS['approvals_off']}.{hint}"
        return f"{PREFIX} {why}.{hint}"


@dataclass(frozen=True)
class _Link:
    """How a decision ties back to the hook call: its name and argument digest (for the post hook), and
    the pre-decision key of a dispatcher call (SPEC §4.1a)."""

    hook_name: str
    hook_sha: str
    predecision: tuple[str, str, str] | None


@dataclass(frozen=True)
class _Asked:
    """How a LumoAuth approval request ended (``Guard._push_approval``)."""

    #: approved / refused / expired / unavailable / blocked / stopped
    result: str
    #: Where the person was asked, or why nobody was.
    detail: str = ""
    #: For ``blocked``: the reason code (``unbindable``, ``capability_too_long``, ``call_changed``).
    code: str = ""
    #: For ``blocked`` after an approval that LumoAuth did not release: LumoAuth's answer.
    redeemed: Redeemed | None = None
    #: For ``stopped``: the decision that blocks the call now.
    decision: Decision | None = None
    #: For ``call_changed``: a hard rule applies now that the person was not shown.
    new_rule: bool = False


def _default_decision_config():
    from .decide import DecisionConfig

    return DecisionConfig()


def _parse_time(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
