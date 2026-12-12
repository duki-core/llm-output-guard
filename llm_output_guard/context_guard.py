from __future__ import annotations

import unicodedata
from typing import List

from .action_gate import ActionDefinition

_MAX_PASSES = 50

def _strip_once(text: str, actions: List[ActionDefinition], replacement: str) -> str:
    for action in actions:
        text = action.pattern.sub(replacement, text)
    return text

def _strip_markers(text: str, actions: List[ActionDefinition], replacement: str) -> str:
    # Repeat until stable: removing one marker can splice its surroundings
    # into another ("[[SHUT[[SHUTDOWN]]DOWN]]" with an empty replacement).
    # A replacement that itself matches a pattern would be replaced again on
    # every pass, so it is not used at all.
    if replacement and any(a.pattern.search(replacement) for a in actions):
        replacement = ""
    limit = 2 * len(text) + 64
    for _ in range(_MAX_PASSES):
        cleaned = _strip_once(text, actions, replacement)
        if cleaned == text:
            return text
        text = cleaned
        if len(text) > limit:
            break
    # Still changing after the limit (markers nested deeper than it, or
    # replacements that keep splicing into new markers). Finish with an
    # empty replacement: every pass then makes the text strictly shorter,
    # so this ends, and no marker is left behind.
    while True:
        cleaned = _strip_once(text, actions, "")
        if cleaned == text:
            return text
        text = cleaned

def _fold(text: str) -> str:
    """NFKC (fullwidth brackets etc.) with invisible format characters removed."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")

def sanitize(
    text: str,
    actions: List[ActionDefinition],
    replacement: str = "[BLOCKED_MARKER]",
    normalize: bool = True,
) -> str:
    """
    Replaces every action marker in `text` with `replacement`.

    normalize: also catch markers disguised with zero-width characters or
    Unicode look-alikes of the delimiters ("[[SHUT\u200bDOWN]]",
    "［［SHUTDOWN］］"). Only if such a disguised marker is found, the returned
    text is the normalized (NFKC, format characters removed) version;
    otherwise the text is returned unchanged.
    """
    cleaned = _strip_markers(text, actions, replacement)
    if normalize:
        folded = _fold(cleaned)
        if folded != cleaned and any(a.pattern.search(folded) for a in actions):
            cleaned = _strip_markers(folded, actions, replacement)
    return cleaned

def sanitize_documents(
    documents: List[str],
    actions: List[ActionDefinition],
    replacement: str = "[BLOCKED_MARKER]",
    normalize: bool = True,
) -> List[str]:
    return [sanitize(doc, actions, replacement, normalize) for doc in documents]
