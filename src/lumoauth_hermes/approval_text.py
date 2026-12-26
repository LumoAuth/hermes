"""Approval text (SPEC §6.4): built only from the classification and the arguments.

Never from the model's own explanation. ``vectors/approval-text.json`` is the
reference.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from .canonical import compact_json
from .mcp_risk import split_words

TITLE_LIMIT = 80
DESCRIPTION_LIMIT = 480
VALUE_LIMIT = 80
_NAME_LIMIT = 80
_WHY_LIMIT = 160
#: How much of the value of an argument named ``key`` is shown.
_KEY_LIMIT = 16
COMMAND_LIMIT = 240
MAX_ARGUMENT_LINES = 5

# Control characters and bidi/zero-width characters (the set that LumoAuth strips from untrusted
# text) become U+FFFD, so that model-chosen text cannot disguise itself (SPEC §6.4).
_DISGUISE = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064"
                       "\u2066-\u2069\ufeff]")
#: A word of a name that holds one of these makes the name a secret one.
_SECRET_PARTS = ("password", "passwd", "passphrase", "secret", "cookie", "credential")
#: Words that start with ``auth`` and state who wrote something.
_AUTHOR = re.compile(r"(?:co)?author(?:s|ed|ing|ship|ity|ities)?")
#: ``token_account``, ``token_count``: the word after ``token`` states something about it, and is not the token.
_TOKEN_FACTS = frozenset({"account", "address", "budget", "count", "limit", "mint", "name", "symbol", "type"})
#: Arguments that say who gets something, how much or where. They are shown before the others (SPEC §6.4).
_FIRST_NAMES = frozenset({"to", "recipient", "recipients", "cc", "bcc", "amount", "currency", "account",
                          "destination", "url", "host", "path", "file_path"})
HIDDEN = "[hidden]"

# SPEC §6.4 step 3: secrets inside a value's text, in this order (case-insensitive, ASCII classes).
# The same patterns are in the OpenClaw plugin; vectors/approval-text.json checks both.
_NAME_WORDS = "(?:password|passwd|secret|token|key|auth|cookie|credential)"
_WS = "[ \t\r\n]"
#: Text that a shell runs or expands. A value that holds it is never hidden: a person must see what runs.
_SUBSTITUTION = re.compile(r"\$\(|\$\{|`|[<>]\(")
#: What ends the value of a secret in a command: a blank, or a character with which a shell starts something else.
_END = " \t\r\n;|&<>()"
_PEM_BREAK = r"(?:[ \t\r\n]|\\[nr])"
_PEM_LINE = (r"(?:[A-Za-z0-9+/]{40,}={0,2}"
             r"|(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z0-9])[A-Za-z0-9+][A-Za-z0-9+/]*={0,2}"
             rf"(?={_PEM_BREAK}|[\"']|-----|\Z)|(?:Proc-Type|DEK-Info): [A-Za-z0-9,-]+)")
_FLAGS = re.IGNORECASE | re.ASCII


def _unless_command(match: re.Match[str]) -> str:
    return match.group(0) if _SUBSTITUTION.search(match.group(0)) else f"{match.group(1)}:[hidden]"


def _url_password(match: re.Match[str]) -> str:
    return match.group(0) if _SUBSTITUTION.search(match.group(0)) else f"{match.group(1)}:[hidden]@"


_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    # A key without its end line: only what has the form of key text is hidden, never the command after it.
    (re.compile(rf"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:{_PEM_BREAK}+{_PEM_LINE})*"
                rf"(?:{_PEM_BREAK}*-----END [A-Z ]*PRIVATE KEY-----)?", re.ASCII), HIDDEN),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}"
                r"|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}"
                r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}"
                r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)", _FLAGS), HIDDEN),
    (re.compile(rf"\b(Bearer|Basic){_WS}+[A-Za-z0-9._~+/=-]+", _FLAGS), r"\1 [hidden]"),
    (re.compile(r"(://[^/ \t\r\n:@]+):[^/ \t\r\n@;|<>]+@", _FLAGS), _url_password),
    (re.compile(rf"({_WS}(?:-u|--user)(?:{_WS}+|=)[^{_END}:]+):[^{_END}]+\(?", _FLAGS), _unless_command),
)
# A flag or an assignment whose name says that the value is a secret. The patterns take every name, and
# `_hide_named` reads it: with the secret words in the pattern, a long word that repeats them takes minutes.
_NAME_WORD = re.compile(_NAME_WORDS, _FLAGS)
_FLAG_VALUE = re.compile(rf"(?<![A-Za-z0-9_-])(--?(?P<name>[A-Za-z0-9_-]+)){_WS}+"
                         rf"(?P<value>\"[^\"]*\"|'[^']*'|[^{_END}\"'-][^{_END}]*\(?)", _FLAGS)
_ASSIGNMENT = re.compile(rf"(?<![A-Za-z0-9_.-])((?P<name>[A-Za-z0-9_.-]+)[\"']?{_WS}*[:=]{_WS}*[\"']?)"
                         rf"(?!(?:Bearer|Basic){_WS})(?P<value>[^\"',}}{_END}]+\(?)", _FLAGS)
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
    #: The argument lines alone (at most 5, cut, secrets hidden, with the number that is not shown):
    #: ``meta.args`` of SPEC §7.5.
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
    """Whether a name says that its value is a secret (SPEC §6.4).

    The name is read word by word, so ``author`` and ``keywords`` are not secret names.
    """
    words = split_words(name)
    for index, word in enumerate(words):
        if any(part in word for part in _SECRET_PARTS):
            return True
        if word.endswith(("token", "tokens")):
            if index + 1 >= len(words) or words[index + 1] not in _TOKEN_FACTS:
                return True
        elif word.endswith(("key", "keys")) or ("auth" in word and not _AUTHOR.fullmatch(word)):
            return True
    return False


def _hide_named(text: str, pattern: re.Pattern[str], replacement: str) -> str:
    """Hide the value of each match of ``pattern`` whose name is a secret one."""
    out: list[str] = []
    done = at = 0
    while (match := pattern.search(text, at)) is not None:
        name, value = match.group("name", "value")
        if not _NAME_WORD.search(name) or not is_hidden_name(name):
            at = match.end("name")  # the value can hold a secret name of its own
            continue
        at = match.end()
        if _SUBSTITUTION.search(value):
            continue
        # A `(` at the end belongs to a command that starts there.
        kept = "(" if pattern is _ASSIGNMENT and value.endswith("(") else ""
        out.append(text[done:match.start()] + match.group(1) + replacement + kept)
        done = at
    return "".join(out) + text[done:]


def hide_secrets(text: str) -> str:
    """SPEC §6.4 step 3: hide secrets inside a value's text."""
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return _hide_named(_hide_named(text, _FLAG_VALUE, " [hidden]"), _ASSIGNMENT, HIDDEN)


def _hidden_value(name: str, value: Any) -> str | None:
    """The value of a secret name as it is shown, or None when nothing of it needs hiding."""
    if value is None or isinstance(value, (bool, int, float)) or not is_hidden_name(name):
        return None
    if not isinstance(value, str):
        return HIDDEN
    if _SUBSTITUTION.search(value):
        return None  # a person must see what a shell would run
    if name.lower() not in ("key", "keys"):
        return HIDDEN
    # `key` alone is often the name of an object or a row: its start is shown.
    shown = hide_secrets(value)
    return shown if len(shown) <= _KEY_LIMIT else f"{shown[:_KEY_LIMIT]}… ({len(shown)} characters)"


def _hide_secret_members(value: Any, depth: int = 0) -> Any:
    """SPEC §6.4 step 2: members with a secret name, at any depth, are hidden."""
    if not isinstance(value, (dict, list, tuple)):
        return value
    if depth > 64:
        return HIDDEN
    if not isinstance(value, dict):
        return [_hide_secret_members(v, depth + 1) for v in value]
    out = {}
    for name, member in value.items():
        hidden = _hidden_value(name, member) if isinstance(name, str) else None
        out[name] = _hide_secret_members(member, depth + 1) if hidden is None else hidden
    return out


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return compact_json(_hide_secret_members(value))
    except ValueError:
        return "…"


@dataclass(frozen=True)
class _Line:
    name: str
    text: str
    command: bool


def _ranked_lines(args: dict[str, Any], command_args: Iterable[str], command: str | None,
                  declared: Iterable[str]) -> list[_Line]:
    """The arguments as lines, the most important first: command arguments, then who, how much and where,
    then the rest. What the schema of the tool does not declare comes last."""
    commands = [n for n in command_args if n in args]
    if command is not None:
        commands.extend(n for n, v in args.items() if isinstance(v, str) and v == command and n not in commands)
    known = frozenset(declared)

    def rank(name: str) -> tuple[bool, bool, str]:
        return bool(known) and name not in known, str(name).lower() not in _FIRST_NAMES, str(name)

    lines = []
    for name in (commands + sorted((n for n in args if n not in commands), key=rank))[:MAX_ARGUMENT_LINES]:
        is_command = name in commands
        # A command is always shown: only the secrets inside it are hidden.
        hidden = None if is_command else _hidden_value(str(name), args[name])
        value = hide_secrets(_value_text(args[name])) if hidden is None else hidden
        text = f"{cut(_one_line(str(name)), _NAME_LIMIT)}: " \
               f"{cut(_one_line(value), COMMAND_LIMIT if is_command else VALUE_LIMIT)}"
        lines.append(_Line(str(name), text, is_command))
    return lines


def _shown_lines(lines: list[_Line], count: int, total: int) -> list[str]:
    """The first ``count`` lines by rank, in the order that a person reads them, and the number that is left out."""
    chosen = lines[:count]
    out = [line.text for line in chosen if line.command]
    out.extend(line.text for line in sorted((c for c in chosen if not c.command), key=lambda c: c.name))
    missing = total - len(chosen)
    if missing > 0:
        out.append(f"Not shown: {missing} more {'argument' if missing == 1 else 'arguments'}")
    return out


def argument_lines(args: dict[str, Any], command_args: Iterable[str] = (), command: str | None = None,
                   declared: Iterable[str] = ()) -> list[str]:
    """Up to five lines: ``name: value``, and as the last one the number of arguments that are not shown."""
    total = len(args)
    return _shown_lines(_ranked_lines(args, command_args, command, declared),
                        total if total <= MAX_ARGUMENT_LINES else MAX_ARGUMENT_LINES - 1, total)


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
    declared: Iterable[str] = (),
    hard_rule: bool = False,
) -> ApprovalText:
    """The text of an approval request. ``declared`` names the arguments that the schema of the tool declares."""
    args = args if isinstance(args, dict) else {}
    title = f"Allow {mcp_tool} on {server}?" if server and mcp_tool else f"Allow {tool}?"
    total = len(args)
    ranked = _ranked_lines(args, command_args, command, declared)
    count = total if total <= MAX_ARGUMENT_LINES else MAX_ARGUMENT_LINES - 1
    arg_lines = [visible(line) for line in _shown_lines(ranked, count, total)]
    header = [visible(line) for line in (f"Why: {cut(why, _WHY_LIMIT)}", f"Capability: {capability}", f"Risk: {risk}")]
    # The text counts every argument that it leaves out, so a line that does not fit is counted, not cut away.
    body = arg_lines
    while count > 1 and len("\n".join(header + body)) > DESCRIPTION_LIMIT:
        count -= 1
        body = [visible(line) for line in _shown_lines(ranked, count, total)]
    excess = len("\n".join(header + body)) - DESCRIPTION_LIMIT
    if excess > 0 and body:
        body = [cut(body[0], max(1, len(body[0]) - excess)), *body[1:]]
    return ApprovalText(
        title=cut(visible(title), TITLE_LIMIT),
        description=cut("\n".join(header + body), DESCRIPTION_LIMIT),
        impact=IMPACT.get(risk, "high"),
        severity="critical" if hard_rule else SEVERITY.get(risk, "warning"),
        arg_lines=tuple(arg_lines),
    )
