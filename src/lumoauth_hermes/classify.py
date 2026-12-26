"""Turn ``(tool name, arguments)`` into a classification (SPEC §4)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from . import contract
from .environment import Env
from .mcp_risk import mcp_risk, split_words
from .paths import clean_path, expand_variables, resolve_path

_UNSAFE = re.compile(r"[^a-z0-9_-]")
# Hermes builds MCP names with this component rule (tools/mcp_tool_schema.py).
_HERMES_MCP_COMPONENT = re.compile(r"[^A-Za-z0-9_]")


#: An address with a scheme other than file: is not listed as a path. On Windows ``c://`` is a drive.
_OTHER_SCHEME = re.compile(r"(?!file:)[a-z][a-z0-9+.-]+://|[a-z]://(?!/)", re.IGNORECASE)
_DRIVE = re.compile(r"[A-Za-z]:")
_CLIMBS = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
#: ``/`` and ``//`` are often a search text. A pattern such as ``/**`` is not.
_SEARCH_TEXT = re.compile(r"[\\/]*(?:\*(?!\*).*)?", re.DOTALL)
#: Path arguments that a call writes one entry into (SPEC §5.4).
_DESTINATIONS = frozenset({"destination", "dest", "dst"})
_WINDOWS_START = re.compile(r"(?:[a-z]:|\\|~[^\\/]*\\|\.{1,2}\\|%[a-z]+%)", re.IGNORECASE)
#: At most this many names and string values are looked at for paths and addresses (SPEC §4.4). More need a person.
MAX_ARGUMENT_STRINGS = 20000
#: Values below this depth are not looked at. A call that has them needs a person.
MAX_ARGUMENT_DEPTH = 64
#: A longer text that does not start like a path is not read as one.
MAX_RELATIVE_PATH = 4096


def sanitize(name: str) -> str:
    """Lower-case; every character outside ``[a-z0-9_-]`` becomes ``_`` (SPEC §4.1)."""
    return _UNSAFE.sub("_", (name or "").lower())


def hermes_mcp_server_name(configured: str) -> str:
    """The server part that Hermes puts in ``mcp__<server>__<tool>`` for a configured server name."""
    return sanitize(_HERMES_MCP_COMPONENT.sub("_", configured or ""))


@dataclass
class Classification:
    tool: str
    capability: str
    risk: str
    ingestsUntrusted: bool = False
    persistsInstructions: bool = False
    egress: bool = False
    #: SPEC §4.2: the result carries only public content; false for MCP and unknown tools,
    #: so they count as reading private data (§6.3).
    publicResult: bool = False
    paths: list[str] = field(default_factory=list)
    command: str | None = None
    server: str | None = None
    mcpTool: str | None = None
    hardRule: str | None = None
    # Not part of the vectors: what the rules need from the catalog entry.
    raw_name: str = ""
    path_args: tuple[str, ...] = ()
    command_args: tuple[str, ...] = ()
    patch_args: tuple[str, ...] = ()
    catalogued: bool = False
    #: Every absolute form of every path (SPEC §4.4), such as the lexical one and the real path.
    path_forms: list[str] = field(default_factory=list)
    #: Texts that are no path by their form. They count when they name a protected path (SPEC §4.4).
    other_texts: list[str] = field(default_factory=list)
    #: The paths of a call that works on everything below them (SPEC §5.4); empty for another call.
    tree_paths: list[str] = field(default_factory=list)
    #: Every command or code text that the rules scan (SPEC §5.3).
    command_texts: list[str] = field(default_factory=list)
    #: The arguments hold more than the Guard reads.
    incomplete: bool = False
    #: SPEC §4.1a: the wrapper tool when this call came through a dispatcher, and the
    #: arguments of the dispatched call (what the rules, the approval text and the receipt use).
    dispatchedBy: str | None = None
    call_args: dict[str, Any] = field(default_factory=dict)

    @property
    def is_mcp(self) -> bool:
        return self.server is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool, "capability": self.capability, "risk": self.risk,
            "ingestsUntrusted": self.ingestsUntrusted, "persistsInstructions": self.persistsInstructions,
            "egress": self.egress, "publicResult": self.publicResult, "paths": list(self.paths),
            "command": self.command, "server": self.server,
            "mcpTool": self.mcpTool, "hardRule": self.hardRule, "dispatchedBy": self.dispatchedBy,
        }


@lru_cache(maxsize=1)
def _catalog() -> tuple[dict[str, str], str, dict[str, dict[str, Any]], tuple[tuple[str, dict[str, Any]], ...]]:
    cat = contract.host_catalog()
    exact: dict[str, dict[str, Any]] = {}
    prefixes: list[tuple[str, dict[str, Any]]] = []
    for entry in cat["tools"]:
        name = entry["name"]
        if name.endswith("*"):
            prefixes.append((name[:-1], entry))
        else:
            exact[name] = entry
    prefixes.sort(key=lambda item: len(item[0]), reverse=True)
    mcp_prefix = cat.get("mcp", {}).get("prefix", "mcp__")
    return dict(cat.get("aliases", {})), mcp_prefix, exact, tuple(prefixes)


def catalog_entry(tool: str) -> dict[str, Any] | None:
    _aliases, _prefix, exact, prefixes = _catalog()
    entry = exact.get(tool)
    if entry is not None:
        return entry
    for prefix, candidate in prefixes:
        if tool.startswith(prefix):
            return candidate
    return None


def split_mcp_name(name: str) -> tuple[str, str] | None:
    """``mcp__<server>__<tool>`` -> ``(server, tool)``; the first ``__`` after the prefix splits."""
    _aliases, prefix, _exact, _prefixes = _catalog()
    if not prefix or not name.startswith(prefix):
        return None
    rest = name[len(prefix):]
    index = rest.find("__")
    if index <= 0 or index + 2 >= len(rest):
        return None
    return rest[:index], rest[index + 2:]


def argument_strings(args: dict[str, Any]) -> tuple[list[str], set[str], bool]:
    """Every string of the arguments and every member name, in order; the member names; and whether
    that is all of them (SPEC §4.4)."""
    texts: list[str] = []
    names: set[str] = set()

    def walk(value: Any, depth: int) -> bool:
        if isinstance(value, str):
            if len(texts) >= MAX_ARGUMENT_STRINGS:
                return False
            texts.append(value)
            return True
        if isinstance(value, dict):
            if depth > MAX_ARGUMENT_DEPTH:
                return False
            for key, member in value.items():
                if isinstance(key, str):
                    names.add(key)
                    if not walk(key, depth):
                        return False
                if not walk(member, depth + 1):
                    return False
        elif isinstance(value, (list, tuple, set, frozenset)):
            return depth <= MAX_ARGUMENT_DEPTH and all(walk(item, depth + 1) for item in value)
        return True

    return texts, names, walk(args, 0)


def _strings(value: Any, depth: int = 0) -> list[str]:
    """Every string in a value, at any depth."""
    if isinstance(value, str):
        return [value]
    if depth > MAX_ARGUMENT_DEPTH:
        return []
    if isinstance(value, dict):
        value = value.values()
    elif not isinstance(value, (list, tuple, set, frozenset)):
        return []
    return [text for item in value for text in _strings(item, depth + 1)]


def _command_text(value: Any) -> str:
    """One text for a command that is a string, or a list of words."""
    return " ".join(_strings(value))


def _commands_inside(words: list[str]) -> list[str]:
    """The words of a command that are a command themselves (``["bash", "-c", "..."]``)."""
    return [word for word in words if re.search(r"\s", word.strip())]


# Hermes reads these headers with any number of blanks, at any place of a line (tools/patch_parser.py).
_PATCH_HEADER = re.compile(r"\*\*\*\s*(?:(?:Add|Update|Delete)\s+File|Move\s+to):\s*(.+)")
_PATCH_MOVE = re.compile(r"\*\*\*\s*Move\s+File:\s*(.+?)\s*->\s*(.+)")


def _several_paths(value: str) -> list[str]:
    """The parts of a ``search_files`` path that Hermes can read as several paths in one text: at commas, else at
    blanks."""
    parts = [part.strip() for part in value.split(",") if part.strip()] if "," in value else value.split()
    return parts if len(parts) > 1 else []


def patch_paths(patch: str) -> list[str]:
    """Paths named by an ``apply_patch`` patch or a unified diff, in order of first appearance."""
    found: list[str] = []
    for line in patch.splitlines():
        named: list[str] = []
        move = _PATCH_MOVE.search(line)
        header = _PATCH_HEADER.search(line)
        if move is not None:
            named = [move.group(1), move.group(2)]
        elif header is not None:
            named = [header.group(1)]
        elif line.startswith(("--- ", "+++ ")):
            target = line[4:].split("\t")[0].strip()
            if target != "/dev/null":
                named = [target[2:] if target.startswith(("a/", "b/")) else target]
        elif line.startswith("diff --git "):
            named = [part[2:] for part in line[len("diff --git "):].split() if part.startswith(("a/", "b/"))]
        for path in (name.strip() for name in named):
            if path and path not in found:
                found.append(path)
    return found


def hard_rule_for(entry: dict[str, Any], args: dict[str, Any]) -> str | None:
    """The catalog's tool rule (SPEC §5.2): ``deny``, ``approve`` or None."""
    rule = entry.get("hardRule")
    if rule in ("deny", "approve"):
        return rule
    actions = entry.get("hardRuleActions")
    if not isinstance(actions, dict):
        return None
    value = args.get(actions.get("argument", "action"))
    value = value if isinstance(value, str) else None
    if "approve" in actions and value in actions["approve"]:
        return "approve"
    if "deny" in actions and value in actions["deny"]:
        return "deny"
    if actions.get("approveOtherwise") and value not in actions.get("allowWithoutHardRule", []):
        return "approve"
    return None


def workdir_for(classification: "Classification", args: dict[str, Any], env: Env) -> str:
    """The working directory of a shell or code tool: its ``workdir``/``cwd`` argument, else the host's."""
    for name in ("workdir", "cwd"):
        value = args.get(name)
        if isinstance(value, str) and value.strip():
            forms = resolve_path(value, env)
            if forms:
                return forms[0]
    return env.cwd


def canonical_tool_name(name: str) -> str:
    """A tool name after the catalog's aliases."""
    aliases, _prefix, _exact, _prefixes = _catalog()
    return aliases.get(name, name)


def dispatched_call(entry: dict[str, Any], args: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """``(tool name, arguments)`` of the call that a dispatcher tool runs, or None (SPEC §4.1a)."""
    spec = entry.get("dispatcher")
    if not isinstance(spec, dict):
        return None
    name = next((args[n] for n in spec.get("nameArgs", ()) if isinstance(args.get(n), str) and args[n].strip()),
                None)
    if name is None:
        return None
    inner = args.get(spec.get("argsArg", "args"))
    # SPEC §4.1a.4: a tool-search id such as ``openclaw:core:web_fetch`` names
    # the tool that the host runs (and hooks) as ``web_fetch``.
    name = name.strip().rsplit(":", 1)[-1].strip()
    if not name:
        return None
    return name, inner if isinstance(inner, dict) else {}


def _uncatalogued(result: Classification, args: dict[str, Any], env: Env) -> Classification:
    """SPEC §4.4: an MCP or plugin tool has no pathArgs, so every text of its arguments is looked at."""
    shapes = contract.load("catalog/sdk.json")
    texts, member_names, complete = argument_strings(args)
    into_folder = {text for name in _DESTINATIONS for text in _strings(args.get(name))}
    prefixes = tuple(shapes["pathPrefixes"])
    paths: dict[str, None] = {}
    forms: dict[str, None] = {}
    tree_paths: dict[str, None] = {}
    for value in dict.fromkeys(texts):
        plain_name = value.startswith("$") and value in member_names and expand_variables(value, env) == value
        if ((value == "~" or value.lower().startswith(prefixes)) and not plain_name) or (
                env.windows and _WINDOWS_START.match(value)):
            text = value.strip()
            resolved = resolve_path(text, env)
            if _OTHER_SCHEME.match(text) and not (env.windows and _DRIVE.match(text)):
                itself = "/" + clean_path(text)
                forms.update(dict.fromkeys(f for f in resolved if _CLIMBS.search(text) or not f.endswith(itself)))
                continue
            paths.update(dict.fromkeys(resolved[:1]))
            forms.update(dict.fromkeys(resolved))
            if value not in into_folder and not _SEARCH_TEXT.fullmatch(value):
                tree_paths.update(dict.fromkeys(resolved))
        elif len(value) <= MAX_RELATIVE_PATH and (value.startswith(".") or "/" in value or "\\" in value):
            result.other_texts.append(value)
    result.paths, result.path_forms, result.incomplete = list(paths), list(forms), not complete
    if _is_tree(result.mcpTool or result.tool, result.risk):
        result.tree_paths = list(tree_paths)
    return result


def _is_tree(name: str, risk: str) -> bool:
    """SPEC §5.4: whether a call works on everything below its paths."""
    words = contract.load("catalog/sdk.json")["treeWords"]
    return risk == "destructive" or any(word in words for word in split_words(name))


def classify(tool_name: str, args: Any, env: Env, *, _depth: int = 0) -> Classification:
    """The classification of one call (SPEC §4); a dispatcher is classified as the call it runs (§4.1a)."""
    args = args if isinstance(args, dict) else {}
    raw = tool_name if isinstance(tool_name, str) else ""
    tool = canonical_tool_name(raw)

    entry = catalog_entry(tool)
    if entry is not None and isinstance(entry.get("dispatcher"), dict):
        inner = dispatched_call(entry, args) if _depth == 0 else None
        if inner is None:
            # No resolvable tool name (or a dispatcher inside a dispatcher): an unknown tool, which asks.
            return Classification(tool=tool, capability=f"tool:{sanitize(tool)}", risk="execute", raw_name=raw,
                                  call_args=args)
        result = classify(inner[0], inner[1], env, _depth=_depth + 1)
        result.dispatchedBy = tool
        return result

    if entry is None:
        mcp = split_mcp_name(tool)
        if mcp is not None:
            server_raw, mcp_tool = mcp
            server = sanitize(server_raw)
            risk, ingests = mcp_risk(server_raw, mcp_tool)
            return _uncatalogued(Classification(
                tool=tool, capability=f"mcp:{server}:{risk}:{sanitize(mcp_tool)}", risk=risk,
                ingestsUntrusted=ingests, server=server, mcpTool=mcp_tool, raw_name=raw, call_args=args,
            ), args, env)
        return _uncatalogued(Classification(tool=tool, capability=f"tool:{sanitize(tool)}", risk="execute",
                                            raw_name=raw, call_args=args), args, env)

    path_args = tuple(entry.get("pathArgs", ()))
    command_args = tuple(entry.get("commandArgs", ()))
    patch_args = tuple(entry.get("patchArgs", ()))
    paths: dict[str, None] = {}
    forms: dict[str, None] = {}
    tree_paths: dict[str, None] = {}

    def add(raw_path: str) -> list[str]:
        resolved = resolve_path(raw_path, env)
        paths.update(dict.fromkeys(resolved[:1]))
        forms.update(dict.fromkeys(resolved))
        return resolved

    named = False
    for name in path_args:
        for value in _strings(args.get(name)):
            named = named or bool(value.strip())
            resolved = add(value)
            if tool == "search_files":
                for part in _several_paths(value):
                    resolved = [*resolved, *resolve_path(part, env)]
                forms.update(dict.fromkeys(resolved))
            tree_paths.update(dict.fromkeys(resolved))
    if path_args and not named:
        # A tool with path arguments works on the working directory without one of them.
        tree_paths.update(dict.fromkeys(resolve_path(".", env)))
    for name in patch_args:
        for value in _strings(args.get(name)):
            for path in patch_paths(value):
                add(path)

    # §5.3: a list is scanned as one command, and each of its words that is a command itself.
    command_texts: dict[str, None] = {}
    command = None
    for name in command_args:
        text = _command_text(args.get(name))
        if text.strip():
            command = command or text
            command_texts.update(dict.fromkeys([text, *_commands_inside(_strings(args[name]))]))
    if command is not None:
        for name in contract.load("catalog/sdk.json")["commandTailArgs"]:
            tail = _strings(args.get(name)) if name not in command_args else []
            if " ".join(tail).strip():
                command_texts.update(dict.fromkeys([f"{command} {' '.join(tail)}", *_commands_inside(tail)]))

    return Classification(
        tool=tool, capability=entry["capability"], risk=entry["risk"],
        ingestsUntrusted=bool(entry.get("ingestsUntrusted")),
        persistsInstructions=bool(entry.get("persistsInstructions")),
        egress=bool(entry.get("egress")), publicResult=bool(entry.get("publicResult")), paths=list(paths),
        command=command,
        hardRule=hard_rule_for(entry, args), raw_name=raw, path_args=path_args,
        command_args=command_args, patch_args=patch_args, catalogued=True, path_forms=list(forms),
        call_args=args, command_texts=list(command_texts),
        tree_paths=list(tree_paths) if _is_tree(tool, entry["risk"]) else [],
    )
