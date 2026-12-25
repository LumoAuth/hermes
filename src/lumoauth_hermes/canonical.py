"""JSON text that matches JavaScript's ``JSON.stringify`` (SPEC §7.4, §6.4).

``canonical_json`` sorts object keys at every level (by UTF-16 code units,
like ``Array.prototype.sort``), writes no whitespace and formats numbers and
strings the way ``JSON.stringify`` does, so that a receipt's
``arguments_sha256`` is the same in every plugin. ``compact_json`` keeps the
key order as given (used for approval text).

``call_sha256`` is the digest of one exact call (SPEC §11.7). It follows
RFC 8785 strictly, because LumoAuth computes the same digest when an approval
is redeemed.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
_MAX_SAFE_INT = 2**53
_MAX_DEPTH = 200


def _js_string(value: str) -> str:
    text = json.dumps(value, ensure_ascii=False)
    # A Python str holds a lone surrogate as one code point; JSON.stringify escapes it.
    return _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)


def js_number(value: float | int) -> str:
    """``Number.prototype.toString`` for a finite number (NaN and infinities become ``null``)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            return str(value)
        value = float(value)
    if not math.isfinite(value):
        return "null"
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    digits, point = _shortest_digits(abs(value))
    k = len(digits)
    n = point  # value = 0.digits * 10**n
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    exponent = n - 1
    mark = "+" if exponent >= 0 else "-"
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{sign}{mantissa}e{mark}{abs(exponent)}"


def _shortest_digits(value: float) -> tuple[str, int]:
    """Shortest round-trip digits of a positive float and the position of the decimal point."""
    text = repr(value)
    exponent = 0
    if "e" in text or "E" in text:
        mantissa, exp = text.lower().split("e")
        exponent = int(exp)
    else:
        mantissa = text
    if "." in mantissa:
        whole, frac = mantissa.split(".")
    else:
        whole, frac = mantissa, ""
    if frac == "0":
        frac = ""
    raw = whole + frac
    point = len(whole) + exponent
    stripped = raw.lstrip("0")
    point -= len(raw) - len(stripped)
    stripped = stripped.rstrip("0") or "0"
    return stripped, point


def _encode(value: Any, sort_keys: bool, depth: int) -> str:
    if depth > _MAX_DEPTH:
        raise ValueError("arguments are nested too deeply")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return js_number(value)
    if isinstance(value, str):
        return _js_string(value)
    if isinstance(value, dict):
        items = [(str(k), v) for k, v in value.items()]
        if sort_keys:
            items.sort(key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_js_string(k)}:{_encode(v, sort_keys, depth + 1)}" for k, v in items) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(v, sort_keys, depth + 1) for v in value) + "]"
    return _js_string(str(value))


def canonical_json(value: Any) -> str:
    """Keys sorted at every level, no whitespace, ``JSON.stringify`` number and string forms."""
    return _encode(value, True, 0)


def compact_json(value: Any) -> str:
    """``JSON.stringify(value)``: key order as given, no whitespace."""
    return _encode(value, False, 0)


def arguments_sha256(arguments: Any) -> str:
    """Hex SHA-256 of the canonical JSON of a tool call's arguments."""
    data = canonical_json(arguments if arguments is not None else {}).encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


# ── The digest of one exact call (RFC 8785, SPEC §11.7) ─────────────────────
#
# ``call_sha256`` is the value that makes a LumoAuth approval usable for one call only. LumoAuth
# computes the same digest, so this text follows RFC 8785 (JSON Canonicalization Scheme) exactly,
# and a value that RFC 8785 cannot write has no digest. The lenient functions above stay as they
# are for receipts and for approval text.

class NoCanonicalForm(ValueError):
    """A call that RFC 8785 cannot write. The message names a kind of value, never a value."""


def _strict_string(value: str) -> str:
    if _LONE_SURROGATE.search(value):
        raise NoCanonicalForm("a string holds half of a surrogate pair")
    # json.dumps writes the short escapes and \u00xx in lower case, as JSON.stringify does.
    return json.dumps(value, ensure_ascii=False)


def _strict_number(value: float | int) -> str:
    if isinstance(value, int) and not -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
        try:
            value = float(value)  # a number is an IEEE 754 double
        except OverflowError as exc:
            raise NoCanonicalForm("a whole number is too large") from exc
    if isinstance(value, float) and not math.isfinite(value):
        raise NoCanonicalForm("a number is not finite")
    return js_number(value)


def _strict(value: Any, depth: int) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _strict_string(value)
    if isinstance(value, (int, float)):
        return _strict_number(value)
    if depth > _MAX_DEPTH:
        raise NoCanonicalForm("the arguments are nested too deeply")
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise NoCanonicalForm("an object has a key that is not a string")
        # RFC 8785 sorts member names by UTF-16 code units.
        keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_strict_string(key)}:{_strict(value[key], depth + 1)}" for key in keys) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_strict(item, depth + 1) for item in value) + "]"
    raise NoCanonicalForm(f"a value of the type {type(value).__name__} is not JSON")


def _copy(value: Any, depth: int) -> Any:
    """A deep copy of a JSON value, with the checks of :func:`_strict`."""
    if value is None or value is True or value is False:
        return value
    if isinstance(value, str):
        _strict_string(value)
        return value
    if isinstance(value, (int, float)):
        _strict_number(value)
        return value
    if depth > _MAX_DEPTH:
        raise NoCanonicalForm("the arguments are nested too deeply")
    if isinstance(value, dict):
        copied: dict[str, Any] = {}
        for key, item in list(value.items()):
            if not isinstance(key, str):
                raise NoCanonicalForm("an object has a key that is not a string")
            _strict_string(key)
            copied[key] = _copy(item, depth + 1)
        return copied
    if isinstance(value, list):
        return [_copy(item, depth + 1) for item in list(value)]
    if isinstance(value, tuple):
        return tuple(_copy(item, depth + 1) for item in value)
    raise NoCanonicalForm(f"a value of the type {type(value).__name__} is not JSON")


def freeze_arguments(arguments: Any) -> dict[str, Any]:
    """A private deep copy of a call's arguments (``{}`` for absent ones).

    Raises :class:`NoCanonicalForm` when the arguments are not an object or hold a value that
    RFC 8785 cannot write: a number that is not finite, a key that is not a string, half of a
    surrogate pair, a value that is not JSON, a cycle.
    """
    if arguments is None:
        return {}
    if not isinstance(arguments, dict):
        raise NoCanonicalForm("the arguments are not an object")
    try:
        return _copy(arguments, 0)
    except RecursionError as exc:
        raise NoCanonicalForm("the arguments are nested too deeply") from exc


def call_canonical(name: Any, arguments: Any) -> str:
    """The RFC 8785 text of ``{"arguments": <arguments>, "name": <name>}``.

    ``name`` is the tool's name exactly as the host gives it. Absent arguments count as ``{}``.
    """
    if not isinstance(name, str):
        raise NoCanonicalForm("the name of the tool is not a string")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise NoCanonicalForm("the arguments are not an object")
    try:
        return _strict({"arguments": arguments, "name": name}, 0)
    except RecursionError as exc:
        raise NoCanonicalForm("the arguments are nested too deeply") from exc


def call_sha256(name: Any, arguments: Any) -> str:
    """``call_sha256``: lower-case hex SHA-256 of the UTF-8 bytes of :func:`call_canonical`.

    ``tests/contract/vectors/call-digest.json`` is the reference. Raises :class:`NoCanonicalForm`
    for a call that has no digest: such a call cannot be approved through LumoAuth.
    """
    return hashlib.sha256(call_canonical(name, arguments).encode("utf-8")).hexdigest()
