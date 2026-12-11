"""Checks for same-origin redirect targets: application return paths and the admin sign-in `next`."""

from __future__ import annotations

import unicodedata
from urllib.parse import unquote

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

