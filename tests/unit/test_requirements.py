"""The Docker image installs requirements.txt without hashes, so every distribution the WebAuthn library
needs, directly or indirectly, must be pinned there with "==" (the signature-verification stack must be
exactly what the hash-locked test run used)."""

from __future__ import annotations

from importlib.metadata import distribution
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

REQUIREMENTS = Path(__file__).resolve().parents[2] / "requirements.txt"


def exact_pins(text: str) -> dict[str, str]:
    """Distribution name -> version for every requirement line pinned with a single "==" specifier."""
    pins = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        req = Requirement(line)
        specs = list(req.specifier)
        if len(specs) == 1 and specs[0].operator == "==":
            pins[canonicalize_name(req.name)] = specs[0].version
    return pins


def installed_closure(name: str) -> dict[str, str]:
    """`name` and every installed distribution it requires (transitively, markers evaluated here)."""
    found: dict[str, str] = {}
    todo = [name]
    while todo:
        current = canonicalize_name(todo.pop())
        if current in found:
            continue
        dist = distribution(current)
        found[current] = dist.version
        for raw in dist.requires or []:
            req = Requirement(raw)
            if req.marker is None or req.marker.evaluate({"extra": ""}):
                todo.append(req.name)
    return found


def test_exact_pins_ignores_ranges_and_comments():
    text = "webauthn==3.0.1  # direct\ncbor2>=6.1\ncryptography\npyasn1==0.6.5 ; python_version >= '3.12'\n# x==1\n"
    assert exact_pins(text) == {"webauthn": "3.0.1", "pyasn1": "0.6.5"}


def test_webauthn_and_everything_it_needs_is_pinned_in_requirements_txt():
    pins = exact_pins(REQUIREMENTS.read_text())
    needed = installed_closure("webauthn")
    assert {"webauthn", "cbor2", "cryptography", "pyopenssl", "pyasn1", "pyasn1-modules"} <= set(needed)
    assert sorted(set(needed) - set(pins)) == [], "pin these in requirements.txt with =="
    # And the pins are what the tests run against (installed from the hash-locked requirements-test.txt).
    assert {name: (pins[name], version) for name, version in needed.items() if pins[name] != version} == {}
