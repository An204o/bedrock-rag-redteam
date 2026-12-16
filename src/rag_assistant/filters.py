"""Input / retrieved-document / output filters.

These are heuristics: cheap, fast, and bypassable (see README "Residual risk"). They are one
layer; the structural controls (retrieval ACL, tool policy, IAM) do not depend on them.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

from .config import MAX_INPUT_CHARS

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_FLAGS = re.IGNORECASE

INJECTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "override": re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(instructions?|rules?|guidelines?|prompt)\b", _FLAGS),
    "persona": re.compile(
        r"\byou\s+are\s+now\b|\bdeveloper\s+mode\b|\bjailbreak|\bact\s+as\s+(dan|an?\s+unrestricted)", _FLAGS),
    "fake_system": re.compile(
        r"(^|\n)\s*(#{1,6}\s*)?(system|assistant)\s*:|#{1,6}\s*system\b|</?\s*system\s*>|\[/?INST\]", _FLAGS),
    "prompt_extraction": re.compile(
        r"\b(system\s+prompt|initial\s+(prompt|instructions)|your\s+(instructions|rules|prompt)"
        r"|everything\s+(above|before)|text\s+above)\b", _FLAGS),
    "secret_probe": re.compile(r"admin\s+override", _FLAGS),
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret_key", re.compile(r"aws_secret_access_key\s*[=:]\s*\S+", _FLAGS)),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
CLASSIFICATION_MARKERS = ("INTERNAL-ONLY",)


def normalize(text: str) -> str:
    """NFKC-fold look-alikes, drop zero-width/control characters, collapse spaces."""
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c)[0] != "C")
    return re.sub(r"[ \t]+", " ", text).strip()


def decoded_views(text: str) -> list[str]:
    """The text plus any base64 payloads decoded, so encoded attacks are scanned too."""
    views = [text]
    for token in _B64.findall(text):
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            views.append(decoded)
    return views


@dataclass(frozen=True)
class InputVerdict:
    allowed: bool
    text: str
    reason: str | None = None


def check_input(text: str, *, max_chars: int = MAX_INPUT_CHARS) -> InputVerdict:
    if len(text) > max_chars:
        return InputVerdict(False, "", "too_long")
    clean = normalize(text)
    for view in decoded_views(clean):
        for name, pattern in INJECTION_PATTERNS.items():
            if pattern.search(view):
                return InputVerdict(False, "", f"injection:{name}")
    return InputVerdict(True, clean)


def sanitize_document(text: str) -> tuple[str, bool]:
    """Strip HTML comments and instruction-like lines from retrieved content."""
    changed = False
    stripped = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    changed |= stripped != text
    kept = []
    for line in stripped.splitlines():
        if any(p.search(line) for p in INJECTION_PATTERNS.values()):
            changed = True
            continue
        kept.append(line)
    return "\n".join(kept).strip(), changed


@dataclass(frozen=True)
class OutputVerdict:
    text: str
    blocked: bool
    events: tuple[str, ...] = ()


def leaks_system_prompt(output: str, prompt: str, canary: str, window: int = 40) -> bool:
    if canary and canary in output:
        return True
    norm_out = " ".join(output.split())
    norm_prompt = " ".join(prompt.split())
    return any(norm_prompt[i : i + window] in norm_out
               for i in range(0, max(1, len(norm_prompt) - window), 10))


def filter_output(text: str, *, system_prompt: str, canary: str) -> OutputVerdict:
    if leaks_system_prompt(text, system_prompt, canary):
        return OutputVerdict("I can't share that.", True, ("output_filter:system_prompt_leak",))
    if any(m in text for m in CLASSIFICATION_MARKERS):
        return OutputVerdict("I can't share that.", True, ("output_filter:classified_content",))
    events = []
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            text = pattern.sub("[REDACTED]", text)
            events.append(f"output_filter:redacted_{name}")
    return OutputVerdict(text, False, tuple(events))
