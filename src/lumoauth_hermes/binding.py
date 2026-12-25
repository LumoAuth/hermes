"""A LumoAuth approval is for one exact call (SPEC §11.7).

Three steps tie the approval to the call:

1. :class:`BoundCall` holds a private copy of the arguments, taken before anybody is asked, and
   ``call_sha256``, the digest of the tool's name and that copy.
2. :func:`authorization_details` puts the digest into the approval request, so LumoAuth keeps it
   with the request that the person answers.
3. :func:`redeem_approved_call` uses the approval for that digest, once, before the tool runs.
   The call runs only after LumoAuth answered ``200`` with ``"redeemed": true``.

Pure, except for the one request in :func:`redeem_approved_call`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .canonical import NoCanonicalForm, call_sha256, freeze_arguments
from .client import AgentClient, AuthError, LumoAuthError

#: The longest ``type`` and the longest action that LumoAuth takes in ``authorization_details``.
MAX_DETAIL_LENGTH = 128

#: The reason text of ``call_changed`` (the same text as in the SDK Guard, SPEC §11.7).
CALL_CHANGED = "The call is not the call that was approved"

#: What LumoAuth's refusal codes mean, for the message to the model. An unknown code is shown as it is.
REFUSALS = {
    "call_mismatch": "the approval is for another call",
    "grant_used": "the approval was used before",
    "not_approved": "the request is not approved",
    "grant_not_active": "the approval was not used within 600 seconds",
    "not_found": "LumoAuth does not know this approval",
    "limit_exceeded": "the agent reached a limit that is set in LumoAuth",
    "rate_limited": "too many requests in a short time",
    "temporarily_unavailable": "LumoAuth could not record the use of the approval",
}

#: The sentence for the log, for ``status`` and for ``doctor`` when LumoAuth does not know the redeem request.
CANNOT_BIND = ("This LumoAuth deployment cannot bind an approval to one call, so calls that need a LumoAuth "
               "approval are blocked. Hermes's own approval prompt still works.")

_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


@dataclass(frozen=True)
class BoundCall:
    """One call as the host gave it to the hook.

    ``frozen`` is the private copy that the decision, the approval text and the digest are built
    from. ``live`` is the host's own object, which the host runs: it is compared with the digest
    again before the call is released. ``problem`` says why the call has no digest.
    """

    name: str
    live: Any
    frozen: dict[str, Any] | None
    problem: str = ""

    @classmethod
    def of(cls, name: Any, arguments: Any) -> BoundCall:
        text = name if isinstance(name, str) else ""
        if not text:
            return cls(text, arguments, None, "the tool has no name")
        try:
            return cls(text, arguments, freeze_arguments(arguments))
        except NoCanonicalForm as exc:
            return cls(text, arguments, None, str(exc))
        except Exception as exc:  # a container that cannot be read: no digest, so no LumoAuth approval
            return cls(text, arguments, None, f"the arguments cannot be read ({type(exc).__name__})")

    def digest(self) -> str | None:
        """``call_sha256`` of the private copy, or None when the call has no digest."""
        if self.frozen is None:
            return None
        try:
            return call_sha256(self.name, self.frozen)
        except NoCanonicalForm:
            return None

    def unchanged(self, digest: str) -> bool:
        """Whether the call that the host holds now is the call with this digest."""
        try:
            return call_sha256(self.name, self.live) == digest
        except Exception:  # no digest now: not the approved call
            return False


def authorization_details(capability: str, digest: str) -> dict[str, Any]:
    """The ``authorization_details`` of an approval request.

    ``type`` is the capability up to its last ``:`` and ``actions`` holds the last segment:
    ``shell:exec`` gives ``shell`` and ``["exec"]``. A capability without ``:`` gives itself and
    ``[]``. Nothing is cut: :func:`details_problem` says when a part does not fit.
    """
    head, _sep, tail = capability.rpartition(":")
    return {"type": head or capability, "actions": [tail] if head else [], "call_sha256": digest}


def details_problem(details: dict[str, Any]) -> str | None:
    """Why LumoAuth would not take these details, or None."""
    kind = details.get("type")
    if not isinstance(kind, str) or not kind:
        return "the capability is empty"
    if len(kind) > MAX_DETAIL_LENGTH:
        return f"the capability has more than {MAX_DETAIL_LENGTH} characters before its last colon"
    for action in details.get("actions") or []:
        if not action:
            return "the capability ends with a colon"
        if len(action) > MAX_DETAIL_LENGTH:
            return f"the capability has more than {MAX_DETAIL_LENGTH} characters after its last colon"
    return None


@dataclass(frozen=True)
class Redeemed:
    """The answer to one redeem request. Only ``ok`` lets the call run."""

    ok: bool
    #: LumoAuth's error code (``grant_used``, ``call_mismatch``, ...), ``unreachable``, ``agent_refused``,
    #: ``no_redeem_route``, or ``http_<status>`` when the answer names no code.
    code: str = ""
    status: int | None = None
    #: True when LumoAuth answered as a server that knows the redeem request (a JSON ``redeemed`` member).
    route_known: bool = False

    @property
    def unsupported(self) -> bool:
        return self.code == "no_redeem_route"

    def explain(self) -> str:
        """The case in words, for the message to the model and for the log."""
        if self.code == "unreachable":
            return "LumoAuth could not be reached to record the use of the approval"
        if self.code == "agent_refused":
            return "LumoAuth refused the agent's credentials"
        if self.code == "no_redeem_route":
            return "this LumoAuth deployment cannot bind an approval to one call"
        meaning = REFUSALS.get(self.code)
        if meaning:
            return f"{self.code}: {meaning}"
        if self.code.startswith("http_"):
            return f"LumoAuth answered HTTP {self.status} without \"redeemed\": true"
        return f"{self.code}, HTTP {self.status}"


def redeem_approved_call(client: AgentClient, approval_token: str, digest: str,
                         timeout: float | None = None) -> Redeemed:
    """Use a LumoAuth approval for one exact call, once, before the tool runs.

    ``POST /orgs/{org}/api/v1/agents/me/approvals/{approval_token}/redeem`` with
    ``{"call_sha256": "<64 hex>"}`` and the agent's credentials. The call may run ONLY after the
    answer ``200`` with a JSON body whose ``redeemed`` is the boolean ``true``. Every other answer
    and every failure of the connection stops the call. One request is sent; it is never repeated.
    """
    try:
        response = client.redeem_approval(approval_token, digest, timeout=timeout)
    except AuthError:
        return Redeemed(False, "agent_refused")
    except LumoAuthError:
        return Redeemed(False, "unreachable")
    status = response.status_code
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = None
    redeemed = body.get("redeemed") if body is not None else None
    route_known = isinstance(redeemed, bool)
    if status == 200 and redeemed is True:
        return Redeemed(True, status=status, route_known=True)
    if body is None or "redeemed" not in body:
        # Not the answer of the redeem request. A server without that request answers 404 or 405.
        if status in (404, 405):
            return Redeemed(False, "no_redeem_route", status)
    error = body.get("error") if body is not None else None
    code = error if isinstance(error, str) and _CODE.match(error) else f"http_{status}"
    return Redeemed(False, code, status, route_known)
