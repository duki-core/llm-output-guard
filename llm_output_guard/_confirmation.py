from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from typing import Any, Iterable, List, Union

_NEGATORS = frozenset({
    # English ("...n't" forms are recognised by their ending, see _is_negator)
    "not", "no", "never", "without", "cannot", "neither", "nor",
    "dont", "doesnt", "didnt", "cant", "wont", "wouldnt", "couldnt",
    "shouldnt", "mustnt", "isnt", "arent", "wasnt", "werent", "havent",
    "hasnt", "hadnt", "neednt", "aint",
    # Russian
    "не", "ни", "нет", "нельзя", "без", "никогда", "никак",
})

# Negators that do not carry across a comma: "no, delete it" / "нет, удали"
# is an interjection, while "do not, under any circumstances, delete" is not.
_NON_CARRYING = frozenset({"no", "without", "neither", "nor", "нет", "ни", "без"})

# Words right AFTER a keyword that negate it: "delete nothing", "удаляй ничего".
_POST_NEGATORS = frozenset({"nothing", "none", "nobody", "ничего", "никого"})

# Words that start a new clause: negation before them doesn't carry over
# ("don't open it but delete the file").
_CLAUSE_WORDS = frozenset({
    "but", "however", "instead", "so", "then",
    "но", "однако", "зато", "а", "поэтому", "затем", "потом",
})

# Punctuation that always ends a clause. A comma is handled separately: it
# ends a clause unless the negator is left dangling right before it.
_CLAUSE_BREAK = re.compile(r"[.;:!?\n\r()\[\]—–]")

_TOKEN = re.compile(r"[\w']+", re.UNICODE)

_APOSTROPHES = dict.fromkeys(map(ord, "’‘ʼ`´ʹ′＇"), "'")

def normalize_text(value: Any, match_case: bool = False) -> str:
    """
    Collapsed whitespace, plus NFKC + casefold unless `match_case` is set.
    Used for comparing strings.
    """
    text = str(value).replace("’", "'")
    if not match_case:
        text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if match_case else text.casefold()

def _normalize_message(value: Any) -> str:
    """Like normalize_text, but keeps newlines (they end a clause)."""
    text = unicodedata.normalize("NFKC", str(value)).translate(_APOSTROPHES)
    return re.sub(r"[^\S\n]+", " ", text).casefold()

def _is_negator(token: str) -> bool:
    return token in _NEGATORS or token.endswith("n't")

def _after_clause_word(tokens: List[str]):
    """Tokens after the last clause word (but/но), and whether one was found."""
    for i in range(len(tokens) - 1, -1, -1):
        if tokens[i] in _CLAUSE_WORDS:
            return tokens[i + 1:], True
    return tokens, False

def _is_negated(text: str, match_start: int, match_end: int = -1) -> bool:
    """
    True if the keyword at `match_start` is negated within its clause:

    - a negator anywhere between the start of the clause and the keyword
      ("I do not want you to open it");
    - a negator left dangling before a comma earlier in the same sentence
      ("do not, under any circumstances, delete it");
    - "nothing"/"none" right after the keyword ("delete nothing").

    A clause starts at sentence punctuation, at a comma, or at but/so/но/а.
    """
    clause = _CLAUSE_BREAK.split(text[:match_start])[-1]
    segments = clause.split(",")
    carried = False
    for segment in segments[:-1]:
        tokens, reset = _after_clause_word(_TOKEN.findall(segment))
        if reset:
            carried = False
        if tokens and _is_negator(tokens[-1]) and tokens[-1] not in _NON_CARRYING:
            carried = True
    tokens, reset = _after_clause_word(_TOKEN.findall(segments[-1]))
    if reset:
        carried = False
    if carried or any(_is_negator(t) for t in tokens):
        return True
    if match_end >= 0:
        following = _TOKEN.match(text[match_end:].lstrip(" "))
        if following and following.group(0) in _POST_NEGATORS:
            return True
    return False

@lru_cache(maxsize=1024)
def _keyword_pattern(keyword: str):
    """Compiled whole-word pattern for a keyword, or None for an empty one."""
    normalized = _normalize_message(keyword).replace("\n", " ").strip()
    if not normalized:
        return None
    return re.compile(r"(?<!\w)" + re.escape(normalized) + r"(?!\w)")

def validate_keywords(keywords: Any, owner: str) -> None:
    """Raises on the configuration mistakes that would silently confirm everything."""
    if isinstance(keywords, (str, bytes)) or not isinstance(keywords, (list, tuple, set, frozenset)):
        raise TypeError(
            f"{owner}: confirm_keywords must be a list of strings, got {type(keywords).__name__}"
        )
    for keyword in keywords:
        if not isinstance(keyword, str) or not keyword.strip():
            raise ValueError(f"{owner}: confirm_keywords contains an empty or non-string keyword")

def is_confirmed_by_keywords(
    user_message: str,
    keywords: Union[str, Iterable[str]],
    reject_negated: bool = False,
) -> bool:
    """
    True if any keyword appears in the message as a whole word.

    reject_negated: if True, an occurrence that is negated within the same
    clause ("don't delete", "не удаляй") does not count. A keyword confirms
    only if at least one of its occurrences is NOT negated.

    Empty keywords are ignored (they never confirm anything).
    """
    if isinstance(keywords, str):
        keywords = [keywords]
    text = _normalize_message(user_message or "")
    for keyword in keywords:
        pattern = _keyword_pattern(keyword) if isinstance(keyword, str) else None
        if pattern is None:
            continue
        for m in pattern.finditer(text):
            if not reject_negated or not _is_negated(text, m.start(), m.end()):
                return True
    return False

# A value counts as "typed by the user" only as a whole whitespace-delimited
# token: it may be wrapped in quotes/brackets and followed by sentence
# punctuation, but it must not be a fragment of a longer path, file name,
# e-mail address or number ("logs" in "logs/old/a.txt", "corp.com" in
# "alice@corp.com", "100" in "100.50").
_VALUE_LEFT = r"""(?<![^\s"'“‘«(\[{<`])"""
_VALUE_RIGHT = r"""(?=[.,;:!?"'”’»)\]}>`]*(?:\s|$))"""

# Leading/trailing whitespace, any whitespace other than a plain space,
# doubled spaces, and control characters.
_IRREGULAR_SPACE = re.compile(r"^\s|\s$|[^\S ]|  |[\x00-\x1f\x7f-\x9f]")

def value_appears_in_text(value: Any, user_message: str, match_case: bool = False) -> bool:
    """
    True if `value` literally appears in the message as a whole token.

    match_case: compare exactly (no casefold / Unicode compatibility
    folding). Use it for values where case matters, e.g. paths on a
    case-sensitive filesystem.
    """
    if isinstance(value, (list, tuple)):
        return bool(value) and all(
            value_appears_in_text(v, user_message, match_case) for v in value
        )
    if isinstance(value, dict) or value is None:
        return False
    if isinstance(value, str) and _IRREGULAR_SPACE.search(value):
        # Comparison collapses whitespace, so " a.txt", "a.txt\n" or
        # "a\tb" would match a typed "a.txt" / "a b" while the tool gets
        # a different value. Only single plain spaces between words count.
        return False
    needle = normalize_text(value, match_case)
    if not needle:
        return False
    haystack = normalize_text(user_message or "", match_case)
    pattern = _VALUE_LEFT + re.escape(needle) + _VALUE_RIGHT
    return re.search(pattern, haystack) is not None
