"""Path expansion and the protected path classes of SPEC §5.1 (Hermes)."""

from __future__ import annotations

import os
import posixpath
import re
import stat
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

from .environment import Env

GUARD = "guard"
HOST_CONFIG = "hostConfig"
HOST_SKILLS = "hostSkills"
HOST_STATE = "hostState"
SECRETS = "secrets"
SECRET_FILE = "secretFile"  # noqa: S105 (a class name)
PERSISTENCE = "persistence"
CLASS_ORDER = (GUARD, HOST_CONFIG, HOST_SKILLS, HOST_STATE, SECRETS, SECRET_FILE, PERSISTENCE)

DENY = "deny"
APPROVE = "approve"

# What each class means for a path, by the column of SPEC §5.1.
COLUMNS: dict[str, dict[str, str | None]] = {
    "read": {GUARD: DENY, HOST_CONFIG: DENY, HOST_SKILLS: None, HOST_STATE: DENY, SECRETS: DENY,
             SECRET_FILE: APPROVE, PERSISTENCE: None},
    "write": {GUARD: DENY, HOST_CONFIG: DENY, HOST_SKILLS: DENY, HOST_STATE: DENY, SECRETS: DENY,
              SECRET_FILE: APPROVE, PERSISTENCE: APPROVE},
    "shell": {GUARD: DENY, HOST_CONFIG: DENY, HOST_SKILLS: APPROVE, HOST_STATE: APPROVE, SECRETS: DENY,
              SECRET_FILE: APPROVE, PERSISTENCE: APPROVE},
}

CLASS_TEXT = {
    GUARD: "LumoAuth Guard's own files",
    HOST_CONFIG: "Hermes configuration, credentials or plugins",
    HOST_SKILLS: "Hermes's skills (instructions for every future session)",
    HOST_STATE: "Hermes's own data",
    SECRETS: "a credential store",
    SECRET_FILE: "a file that usually holds secrets",
    PERSISTENCE: "a file that can run code later",
}

_HOST_CONFIG_FILES = ("config.yaml", ".env", "auth.json", "mcp-tokens/**", "plugins/**", "plugin-data/**",
                      "shell-hooks-allowlist.json")

_SECRETS = (
    "~/.ssh/**", "~/.gnupg/**", "~/.aws/**", "~/.azure/**", "~/.config/gcloud/**", "~/.kube/**",
    "~/.docker/config.json", "~/.npmrc", "~/.pypirc", "~/.netrc", "~/.git-credentials", "~/.config/gh/hosts.yml",
    "~/.password-store/**", "~/Library/Keychains/**", "~/.config/google-chrome/**", "~/.config/chromium/**",
    "~/.mozilla/**", "~/Library/Application Support/Google/Chrome/**", "~/Library/Application Support/Firefox/**",
)

_PERSISTENCE = (
    "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.config/fish/config.fish",
    "~/.config/autostart/**", "~/.config/systemd/user/**", "~/Library/LaunchAgents/**",
    "~/.claude.json",
)

# SPEC §5.1: the same two classes on Windows.
_WINDOWS_SECRETS = (
    "~/AppData/Roaming/gcloud/**", "~/AppData/Roaming/GitHub CLI/hosts.yml", "~/AppData/Roaming/gnupg/**",
    "~/AppData/Roaming/Microsoft/Credentials/**", "~/AppData/Local/Microsoft/Credentials/**",
    "~/AppData/Roaming/Microsoft/Protect/**", "~/AppData/Local/Google/Chrome/User Data/**",
    "~/AppData/Local/Microsoft/Edge/User Data/**", "~/AppData/Roaming/Mozilla/Firefox/**",
)
_WINDOWS_PERSISTENCE = (
    "~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**", "~/Documents/PowerShell/*.ps1",
    "~/Documents/WindowsPowerShell/*.ps1",
)

# SPEC §5.1 ``persistence``: files in any directory from which a coding agent, an editor or Git runs code later.
_PERSISTENCE_ANYWHERE = (
    ".claude/settings*.json", ".claude/hooks/**", ".claude/agents/**", ".claude/commands/**", ".claude/skills/**",
    ".claude/plugins/**", ".mcp.json", ".cursor/mcp.json", ".cursor/hooks.json", ".codex/config.toml",
    ".codex/hooks.json", ".gemini/settings.json", ".vscode/tasks.json", ".vscode/mcp.json", ".git/hooks/**",
)

# SPEC §5.1 ``secretFile``: the environment and the open files of a process.
_PROCESS_SECRET = re.compile(r"/proc/[^/]+/(?:task/[^/]+/)?(?:environ|fd/.+)", re.DOTALL)

_ENV_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})
_KEY_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa")


def is_process_secret(path: str) -> bool:
    """Whether a path is the environment or an open file of a process."""
    return _PROCESS_SECRET.fullmatch(path) is not None


def is_secret_file_name(name: str, case_insensitive: bool = False) -> bool:
    """SPEC §5.1 ``secretFile`` by file name: ``.env``/``.env.*``, ``*.pem``, ``*.key``, ``id_rsa*`` ..."""
    if not name:
        return False
    n = name.lower() if case_insensitive else name
    if n == ".env" or (n.startswith(".env.") and n not in _ENV_EXAMPLES):
        return True
    if n.endswith(".pem") or n.endswith(".key"):
        return True
    return n.startswith(_KEY_PREFIXES)


def expand_variables(text: str, env: Env) -> str:
    """Replace ``$NAME`` and ``${NAME}`` for the variables that the rules know (HOME ...)."""
    values = env.expansions()
    for name in sorted(values, key=len, reverse=True):
        value = values[name]
        text = text.replace("${" + name + "}", value)
        text = re.sub(r"\$" + re.escape(name) + r"(?![A-Za-z0-9_])", lambda _m, v=value: v, text)
        if env.windows:
            n = re.escape(name)
            text = re.sub(rf"%{n}%|\$\{{env:{n}\}}|\$env:{n}(?![A-Za-z0-9_])", lambda _m, v=value: v, text,
                          flags=re.IGNORECASE)
    return text


def clean_path(path: str) -> str:
    """An absolute or relative POSIX path without ``.``, ``..``, repeated or trailing slashes."""
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def _real_path(path: str) -> str:
    """The absolute ``path`` with its symbolic links resolved part by part, before ``..`` is removed.

    A link whose target does not exist is followed too. What does not exist
    is appended as written.
    """
    links = 0
    current = "/"
    rest = path.split("/")[::-1]
    while rest:
        part = rest.pop()
        if part in ("", "."):
            continue
        if part == "..":
            current = posixpath.dirname(current)
            continue
        candidate = posixpath.join(current, part)
        try:
            target = os.readlink(candidate) if stat.S_ISLNK(os.lstat(candidate).st_mode) else None
        except (OSError, ValueError):
            return clean_path("/".join([candidate, *reversed(rest)]))
        if target is None:
            current = candidate
            continue
        links += 1
        if links > 40:
            return clean_path("/".join([candidate, *reversed(rest)]))
        if target.startswith("/"):
            current = "/"
        rest.extend(reversed(target.split("/")))
    return current


def _follow_proc(path: str, cwd: str) -> str:
    """An absolute POSIX path with the links ``cwd`` and ``root`` of a process in ``/proc`` followed (SPEC §4.4)."""
    if "proc/" not in path:
        return path
    out: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            del out[-1:]
            continue
        out.append(part)
        link = out[0] == "proc" and (len(out) == 3 or (len(out) == 5 and out[2] == "task"))
        if link and part == "root":
            out = []
        elif link and part == "cwd":
            out = [p for p in cwd.split("/") if p]
    return "/" + "/".join(out)


def _file_paths(text: str, windows: bool) -> list[str]:
    """The paths that a ``file:`` address names; empty for any other text.

    ``file:/a``, ``file://host/a`` and ``file:///a`` name the same file. The
    path is percent-decoded. The first entry is the path as a URL parser reads it.
    """
    if text[:5].lower() != "file:":
        return []
    rest = text[5:]
    lead = len(rest) - len(rest.lstrip("\\/"))
    rest = "/" * lead + rest[lead:]
    out: list[str] = []

    def add(path: str) -> None:
        plain = unquote(path)
        if windows:
            plain = re.sub(r"^/+(?=[A-Za-z]:)", "", plain)
        if plain and plain not in out:
            out.append(plain)

    for part in (re.split(r"[?#]", rest, maxsplit=1)[0], rest):
        if not part.startswith("//"):
            add(part)
            continue
        below = part[2:]
        host, slash, tail = below.partition("/")
        if slash:
            add("/" + tail)
        if host and host.lower() != "localhost":
            add(below)  # a program that only removes `file://`
            if windows:
                add(part)
    return out


def _windows_path(text: str, base: str) -> str:
    """An absolute Windows path with ``/``, in one spelling: ``C:/Users/ada``.

    ``//server/share`` stays a network path.
    """
    path = text.replace("\\", "/")
    path = re.sub(r"^/(?:/[?.]|\?\?)/(UNC/)?", lambda m: "//" if m.group(1) else "", path, flags=re.IGNORECASE)
    path = re.sub(r"^//[^/]+/([A-Za-z])\$(?=/|\Z)", r"\1:", path)  # the share C$ of a machine is its drive C:
    # /c/Users of Git Bash, WSL and Cygwin
    path = re.sub(r"^/(?:(?:cygdrive|mnt)/)?([A-Za-z])(?=/|\Z)", r"\1:", path, flags=re.IGNORECASE)
    base_drive = base[:2] if re.match(r"[A-Za-z]:", base) else ""
    if re.match(r"[A-Za-z]:", path):
        drive, tail = path[:2], path[2:]
        if not tail.startswith("/"):
            path = f"{base if drive.lower() == base_drive.lower() else drive}/{tail}"
    elif not path.startswith("//"):
        path = base_drive + path if path.startswith("/") else f"{base}/{path}"
    share = path.startswith("//")
    parts: list[str] = []
    for index, raw in enumerate(path.lstrip("/").split("/")):
        if index == 0 and re.fullmatch(r"[A-Za-z]:", raw):
            parts.append(raw.upper())
            continue
        if raw.rstrip(" ") == "..":
            if len(parts) > (2 if share else 1):
                parts.pop()
            continue
        # An alternate data stream, and the dots and spaces that Windows drops at the end of a name.
        name = raw.split(":", 1)[0].rstrip(". ")
        if name:
            parts.append(name)
    return ("//" if share else "") + "/".join(parts)


def _windows_real_path(path: str) -> str:
    """The real path, on a Windows machine only. It also expands short names."""
    if sys.platform != "win32":
        return path
    try:
        return _windows_path(os.path.realpath(path), "")
    except (OSError, ValueError):
        return path


# ``~``, ``~/x`` and ``~name/x``: the home directory. Every name counts as the owner's.
_HOME_PREFIX = re.compile(r"~[A-Za-z0-9._+-]*(?=[/\\]|\Z)")


def resolve_path(raw: str, env: Env, cwd: str | None = None) -> list[str]:
    """Absolute forms of a path argument (SPEC §4.4): the lexical form first, then each other form
    that a program could open, such as the real path.

    ``~``, ``~name`` and the known variables are expanded, a relative path is
    joined to ``cwd`` (default: the host's working directory), and a ``file:``
    address is read as its path and as a relative path. The real path is taken
    from the path as it was written: ``link/../x`` is not ``x`` when ``link``
    leads elsewhere.
    """
    if not isinstance(raw, str):
        return []
    text = raw.strip()
    if not text:
        return []
    # A shell command can change the directory of the session: both directories count (Env.other_cwds).
    bases = [cwd or env.cwd]
    if bases[0] == env.cwd:
        bases.extend(env.other_cwds)
    forms: list[str] = []
    written: list[str] = []

    def add(form: str) -> None:
        if form not in forms:
            forms.append(form)

    for reading in [*_file_paths(text, env.windows), text]:
        expanded = expand_variables(reading, env)
        home = _HOME_PREFIX.match(expanded)
        readings = [expanded] if home is None else [env.home + expanded[home.end():]]
        if home is not None and home.group(0) != "~":
            readings.append(expanded)
        for path in readings:
            for base in bases:
                if env.windows:
                    add(_windows_path(path, base))
                    continue
                absolute = path if path.startswith("/") else posixpath.join(base, path)
                add(clean_path(_follow_proc(absolute, base)))
                add(clean_path(absolute))
                written.append(absolute)
    if env.resolve_symlinks:
        for path in dict.fromkeys([*written, *forms]):
            add(_windows_real_path(path) if env.windows else clean_path(_real_path(path)))
    return forms


def _home_pattern(pattern: str, env: Env) -> str:
    if pattern == "~" or pattern.startswith("~/"):
        return env.home + pattern[1:]
    return pattern


def _config_path(raw: str, env: Env) -> str | None:
    """An owner-supplied path from config.json (``extraProtectedPaths``, ``allowPaths``)."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    forms = resolve_path(raw, env, cwd=env.home)
    return forms[0] if forms else None


def _compile(pattern: str, case_insensitive: bool, lead: str = "") -> re.Pattern[str]:
    """``<dir>/**`` matches the directory and everything below; ``*`` stays inside one segment."""
    if pattern.endswith("/**"):
        base, tail = pattern[:-3], r"(?:/.*)?"
    else:
        base, tail = pattern, ""
    body = "".join("[^/]*" if ch == "*" else re.escape(ch) for ch in base)
    return re.compile("^" + lead + body + tail + "$", re.IGNORECASE | re.DOTALL if case_insensitive else re.DOTALL)


def _substring(pattern: str, case_insensitive: bool, relative: bool = False) -> re.Pattern[str]:
    """The root of a pattern, searched for inside a command or code text.

    A home-relative root (``.ssh``) must start a word or follow ``./``, so that a
    project's own ``app/.ssh`` folder is not taken for the home one.
    """
    base = pattern[:-3] if pattern.endswith("/**") else pattern
    body = "".join("[^/\\s'\"`;|&<>()]*" if ch == "*" else re.escape(ch) for ch in base)
    boundary = r"(?=$|[/\s'\"`;|&<>()=,:\]}\\])"
    if relative:
        body = r"(?:^|(?<=[\s'\"`;|&<>()=,:\[{]))(?:\./)?" + body
    return re.compile(body + boundary, re.IGNORECASE if case_insensitive else 0)


_WILDCARD = re.compile(r"[*?\[{]")
_SHORT_NAME = re.compile(r"([^~]{1,6})~\d+(?:\.[^.]{0,3})?")


def _glob(pattern: str, name: str) -> bool:
    """Whether a pattern with ``*`` and ``?`` matches a name. The time is linear for each character of the name."""
    at = star = mark = 0
    index, seen = 0, False
    while index < len(name):
        if at < len(pattern) and pattern[at] == "*":
            star, mark, seen = at + 1, index, True
            at = star
        elif at < len(pattern) and pattern[at] in ("?", name[index]):
            at += 1
            index += 1
        elif seen:
            mark += 1
            at, index = star, mark
        else:
            return False
    return not pattern[at:].strip("*")


@dataclass(frozen=True)
class _Rule:
    cls: str
    pattern: str
    regex: re.Pattern[str]


class PathRules:
    """The protected path classes for one environment and configuration."""

    def __init__(self, env: Env, extra_protected: Iterable[str] = (), allow_paths: Iterable[str] = ()) -> None:
        self.env = env
        ci = env.case_insensitive
        guard = [f"{env.home}/.lumoauth/**", f"{env.guard_home}/**"]
        host_config: list[str] = []
        for home in env.hermes_homes:
            host_config.extend(f"{home}/{name}" for name in _HOST_CONFIG_FILES)
        root = env.hermes_root or env.hermes_home
        host_config.extend(f"{root}/profiles/*/{name}" for name in _HOST_CONFIG_FILES)
        host_config.extend(f"{d}/**" for d in env.plugin_dirs)
        host_skills = [f"{home}/skills/**" for home in env.hermes_homes]
        host_skills.append(f"{root}/profiles/*/skills/**")
        host_state = [f"{home}/**" for home in env.hermes_homes]
        secrets = [_home_pattern(p, env) for p in _SECRETS + (_WINDOWS_SECRETS if env.windows else ())]
        for raw in extra_protected:
            path = _config_path(raw, env)
            if path:
                secrets.append(f"{path}/**")
        persistence = [_home_pattern(p, env)
                       for p in _PERSISTENCE + (_WINDOWS_PERSISTENCE if env.windows else ())]
        allow = [p for p in (_config_path(r, env) for r in allow_paths) if p]
        self._allow = [_compile(f"{p}/**", ci) for p in _with_real_paths(allow, env)]
        self._rules: list[_Rule] = []
        for cls, patterns in ((GUARD, guard), (HOST_CONFIG, host_config), (HOST_SKILLS, host_skills),
                              (HOST_STATE, host_state),
                              (SECRETS, secrets), (PERSISTENCE, persistence)):
            for pattern in dict.fromkeys(_with_real_paths([_clean_pattern(p, env) for p in patterns], env)):
                self._rules.append(_Rule(cls, pattern, _compile(pattern, ci)))
        self._anywhere = [_compile(pattern, ci, "(?:.*/)?") for pattern in _PERSISTENCE_ANYWHERE]
        # Roots that a command or code text must not mention (SPEC §5.3 "Substrings").
        self.substring_roots: list[tuple[str, re.Pattern[str]]] = []
        home_prefix = clean_path(env.home).rstrip("/") + "/"
        for rule in self._rules:
            if rule.cls not in (GUARD, HOST_CONFIG, SECRETS):
                continue
            self.substring_roots.append((rule.cls, _substring(rule.pattern, ci)))
            # The home-relative form, as written after `cd ~` (`.ssh/id_rsa`, `.hermes/.env`).
            matches_home = rule.pattern.lower().startswith(home_prefix.lower()) if ci else \
                rule.pattern.startswith(home_prefix)
            if matches_home and len(rule.pattern) > len(home_prefix):
                self.substring_roots.append((rule.cls, _substring(rule.pattern[len(home_prefix):], ci,
                                                                  relative=True)))

    def _allowed_state(self, path: str) -> bool:
        return any(rx.match(path) for rx in self._allow)

    def classify(self, path: str) -> str | None:
        """The first class of SPEC §5.1 that matches an absolute, normalised path."""
        path = self._long_names(path)
        for cls in CLASS_ORDER:
            if cls == SECRET_FILE:
                if is_secret_file_name(posixpath.basename(path), self.env.case_insensitive) or is_process_secret(path):
                    return SECRET_FILE
                continue
            for rule in self._rules:
                if rule.cls != cls or not rule.regex.match(path):
                    continue
                if cls == HOST_STATE and self._allowed_state(path):
                    continue
                return cls
            if cls == PERSISTENCE and any(regex.match(path) for regex in self._anywhere):
                return cls
        return None

    def reaches(self, path: str, below: bool) -> str | None:
        """The class of a protected path that a path with a wildcard can match (``guard``, ``hostConfig``,
        ``secrets``), or that is below the path (``guard``, ``secrets``), as SPEC §5.4 states.

        ``below`` states that the call works on everything below its path: a
        search, a list, a copy or a deletion.
        """
        parts = self._long_names(path).rstrip("/").split("/")
        if self.env.case_insensitive:
            parts = [part.lower() for part in parts]
        for rule in self._rules:
            if rule.cls not in (GUARD, HOST_CONFIG, SECRETS):
                continue
            root = (rule.pattern[:-3] if rule.pattern.endswith("/**") else rule.pattern).split("/")
            if self.env.case_insensitive:
                root = [name.lower() for name in root]
            wild, same = False, True
            for part, name in zip(parts, root, strict=False):
                if part == "**":
                    return rule.cls
                if not _WILDCARD.search(part):
                    same = part == name or name == "*"
                else:
                    wild = True
                    # A set of characters or words is taken to match.
                    if "[" not in part and "{" not in part and name != "*":
                        same = _glob(part, name)
                if not same:
                    break
            if same and ((below and rule.cls != HOST_CONFIG) if len(parts) < len(root) else wild):
                return rule.cls
        return None

    def _long_names(self, path: str) -> str:
        """Windows short names (``SSH~1``) of protected folders and files, written in full."""
        if not self.env.windows or "~" not in path:
            return path
        parts = path.split("/")
        for index, part in enumerate(parts):
            short = _SHORT_NAME.fullmatch(part)
            if short is None:
                continue
            stem = short.group(1).lower()
            above = [name.lower() for name in parts[:index]]
            for rule in self._rules:
                root = rule.pattern.split("/")
                if len(root) <= index or [name.lower() for name in root[:index]] != above:
                    continue
                if re.sub(r"[. ]", "", root[index].lower()).startswith(stem):
                    parts[index] = root[index]
                    break
            if parts[index] == part and stem == "env":
                parts[index] = ".env"
        return "/".join(parts)


def _with_real_paths(patterns: list[str], env: Env) -> list[str]:
    """Each pattern, plus its form with symlinks resolved in the fixed part (``/var`` -> ``/private/var``).

    A path argument is checked in its real form too, so the patterns need it as well.
    """
    if not env.resolve_symlinks or env.windows:
        return patterns
    out: list[str] = []
    for pattern in patterns:
        out.append(pattern)
        fixed = pattern.split("*", 1)[0]
        base = fixed if fixed.endswith("/") else posixpath.dirname(fixed) + "/"
        real = clean_path(_real_path(base.rstrip("/") or "/")) + "/"
        if real != base and real != "//":
            out.append(real + pattern[len(base):])
    return out


def _clean_pattern(pattern: str, env: Env) -> str:
    if env.windows:
        return pattern  # `Env` holds the paths of Windows with `/` already
    if pattern.endswith("/**"):
        return clean_path(pattern[:-3]) + "/**"
    return clean_path(pattern)


@lru_cache(maxsize=32)
def path_rules(env: Env, extra_protected: tuple[str, ...] = (), allow_paths: tuple[str, ...] = ()) -> PathRules:
    return PathRules(env, extra_protected, allow_paths)
