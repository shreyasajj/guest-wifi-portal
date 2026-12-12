"""Checks for same-origin redirect targets: application return paths and the admin sign-in `next`."""

from __future__ import annotations

import unicodedata
from urllib.parse import quote, unquote

# Every printable ASCII character stays as it is; anything else is percent-encoded as UTF-8.
_ASCII_PRINTABLE = "".join(chr(c) for c in range(0x20, 0x7F))


def has_control(value: str) -> bool:
    return any(unicodedata.category(ch)[0] == "C" for ch in value)


def bad_path(value: str) -> bool:
    """Not a plain same-origin path: missing leading slash, scheme-relative, backslash, control chars."""
    return not value.startswith("/") or value.startswith("//") or "\\" in value or has_control(value)


def dot_segment(path: str) -> bool:
    return any(segment in (".", "..") for segment in path.split("/"))


def clean_path(value: str) -> tuple[str, str] | None:
    """The path part of `value` (before any query or fragment), raw and percent-decoded, or None when the
    value is not a path a browser would follow unchanged: no leading "/", "//", a backslash, a control
    character, a "." or ".." segment, or percent-encoding applied twice, in the raw or the decoded form.
    The caller checks the prefix on both forms, so nothing can normalise into another place."""
    path = value.split("?", 1)[0].split("#", 1)[0]
    decoded = unquote(path)
    if bad_path(value) or bad_path(decoded) or unquote(decoded) != decoded:
        return None
    if dot_segment(path) or dot_segment(decoded):
        return None
    return path, decoded


def ascii_path(value: str) -> str:
    """`value` with every non-ASCII character percent-encoded (UTF-8), so it fits in a Location header."""
    return quote(value, safe=_ASCII_PRINTABLE)
