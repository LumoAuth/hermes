"""Approval text (SPEC §6.4): built only from the classification and the arguments.

Never from the model's own explanation. ``vectors/approval-text.json`` is the
reference.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .canonical import compact_json

TITLE_LIMIT = 80
DESCRIPTION_LIMIT = 480
VALUE_LIMIT = 80
COMMAND_LIMIT = 240
MAX_ARGUMENT_LINES = 5

# Control characters and bidi/zero-width characters (the set that LumoAuth strips from untrusted
# text) become U+FFFD, so that model-chosen text cannot disguise itself (SPEC §6.4).
_DISGUISE = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064"
                       "\u2066-\u2069\ufeff]")
_HIDDEN_WORDS = ("password", "passwd", "secret", "token", "key", "auth", "cookie", "credential")
HIDDEN = "[hidden]"

# SPEC §6.4 step 3: secrets inside a value's text, in this order (case-insensitive, ASCII classes).
# The same patterns are in the OpenClaw plugin; vectors/approval-text.json checks both.
_NAME_WORDS = "(?:password|passwd|secret|token|key|auth|cookie|credential)"
_WS = "[ \t\r\n]"
_NOT_WS = "[^ \t\r\n]"
_FLAGS = re.IGNORECASE | re.ASCII
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|(?![\s\S]))", _FLAGS),
     HIDDEN),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}"
                r"|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}"
                r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}"
                r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)", _FLAGS), HIDDEN),
    (re.compile(rf"\b(Bearer|Basic){_WS}+[A-Za-z0-9._~+/=-]+", _FLAGS), r"\1 [hidden]"),
    (re.compile(r"(://[^/ \t\r\n:@]+):[^/ \t\r\n@]+@", _FLAGS), r"\1:[hidden]@"),
    (re.compile(rf"({_WS}(?:-u|--user)(?:{_WS}+|=)[^ \t\r\n:]+):{_NOT_WS}+", _FLAGS), r"\1:[hidden]"),
    (re.compile(rf"(--?[A-Za-z0-9_-]*{_NAME_WORDS}[A-Za-z0-9_-]*){_WS}+(?:\"[^\"]*\"|'[^']*'|[^ \t\r\n\"'-]{_NOT_WS}*)",
                _FLAGS), r"\1 [hidden]"),
    (re.compile(rf"([A-Za-z0-9_.-]*{_NAME_WORDS}[A-Za-z0-9_.-]*)([\"']?{_WS}*[:=]{_WS}*[\"']?)"
                rf"(?!(?:Bearer|Basic){_WS})[^ \t\r\n\"'&,;}}]+", _FLAGS), r"\1\2[hidden]"),
)
IMPACT = {"read": "low", "write": "medium", "execute": "high", "external": "high", "destructive": "critical",
          "admin": "critical"}
SEVERITY = {"read": "info", "write": "info", "execute": "warning", "external": "warning", "destructive": "critical",
            "admin": "critical"}


@dataclass(frozen=True)
class ApprovalText:
    title: str
    description: str
    impact: str
    severity: str
    #: The argument lines alone (at most 5, cut, secrets hidden): ``meta.args`` of SPEC §7.5.
    arg_lines: tuple[str, ...] = ()


def cut(text: str, limit: int) -> str:
    """The first ``limit - 1`` characters and ``…`` when the text is longer than ``limit``."""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _one_line(text: str) -> str:
    return text.replace("\r\n", "⏎").replace("\n", "⏎").replace("\r", "⏎")


def visible(text: str) -> str:
    """Replace control, bidi-override and zero-width characters with U+FFFD."""
    return _DISGUISE.sub("\ufffd", text)


def is_hidden_name(name: str) -> bool:
    lowered = name.lower()
    return any(word in lowered for word in _HIDDEN_WORDS)


def hide_secrets(text: str) -> str:
    """SPEC §6.4 step 3: hide secrets inside a value's text."""
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _hide_secret_members(value: Any, depth: int = 0) -> Any:
    """SPEC §6.4 step 2: members with a secret name, at any depth, become ``[hidden]``."""
    if not isinstance(value, (dict, list, tuple)):
        return value
    if depth > 64:
        return HIDDEN
    if isinstance(value, dict):
        return {k: HIDDEN if isinstance(k, str) and is_hidden_name(k) else _hide_secret_members(v, depth + 1)
                for k, v in value.items()}
    return [_hide_secret_members(v, depth + 1) for v in value]


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return compact_json(_hide_secret_members(value))
    except ValueError:
        return "…"


def argument_lines(args: dict[str, Any], command_args: Iterable[str] = (), command: str | None = None) -> list[str]:
    """Up to five ``name: value`` lines: command arguments first, then the others by name."""
    command_names = [n for n in command_args if n in args]
    if command is not None:
        command_names.extend(n for n, v in args.items() if v == command and n not in command_names)
    others = sorted((n for n in args if n not in command_names), key=lambda n: [ord(c) for c in n])
    lines: list[str] = []
    for name in command_names + others:
        if len(lines) >= MAX_ARGUMENT_LINES:
            break
        if is_hidden_name(name):
            lines.append(f"{name}: [hidden]")
            continue
        limit = COMMAND_LIMIT if name in command_names else VALUE_LIMIT
        lines.append(f"{name}: {cut(_one_line(hide_secrets(_value_text(args[name]))), limit)}")
    return lines


def build(
    *,
    tool: str,
    capability: str,
    risk: str,
    why: str,
    args: Any,
    server: str | None = None,
    mcp_tool: str | None = None,
    command_args: Iterable[str] = (),
    command: str | None = None,
    hard_rule: bool = False,
) -> ApprovalText:
    args = args if isinstance(args, dict) else {}
    title = f"Allow {mcp_tool} on {server}?" if server and mcp_tool else f"Allow {tool}?"
    arg_lines = [visible(line) for line in argument_lines(args, command_args, command)]
    lines = [f"Why: {why}", f"Capability: {capability}", f"Risk: {risk}"]
    lines.extend(arg_lines)
    return ApprovalText(
        title=cut(visible(title), TITLE_LIMIT),
        description=cut("\n".join(visible(line) for line in lines), DESCRIPTION_LIMIT),
        impact=IMPACT.get(risk, "high"),
        severity="critical" if hard_rule else SEVERITY.get(risk, "warning"),
        arg_lines=tuple(arg_lines),
    )
