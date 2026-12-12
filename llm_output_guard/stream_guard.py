"""
Usage::

    guard = StreamGuard(action_definitions, user_message="open notepad")

    for chunk in llm.stream("open notepad please"):
        result = guard.feed(chunk)
        print(result.text, end="", flush=True)
        for m in result.matches:
            if m.confirmed:
                execute(m.action.name, m.group)

    final = guard.flush()
    print(final.text, end="")

Limitations (read before using):

- Marker delimiters are configurable (``marker_start`` / ``marker_end``,
  default ``[[`` / ``]]``).  The guard has no way to detect markers that
  use *different* delimiters from the ones configured.
- ``max_marker_len`` caps the buffer size.  A marker longer than this
  (delimiters included) is passed through as regular text and never
  reported, however the stream is chunked (the assumption is that real
  markers are short).
- This module handles action markers only.  ``PromptLeakGuard`` operates
  on the complete response and cannot usefully run chunk-by-chunk (it
  needs the full text for canary / semantic / judge checks).  If you need
  leak detection on streamed output, accumulate the full text yourself
  and run ``PromptLeakGuard.check()`` after the stream ends.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from .action_gate import ActionDefinition, ActionMatch, REASSEMBLED_REASON, evaluate_marker

_WAIT = object()


@dataclass
class StreamResult:
    text: str
    """Text safe to display right now (markers stripped)."""

    matches: List[ActionMatch] = field(default_factory=list)
    """Complete action markers found in this chunk (if any)."""

class StreamGuard:
    def __init__(
        self,
        actions: List[ActionDefinition],
        user_message: str,
        marker_start: str = "[[",
        marker_end: str = "]]",
        max_marker_len: int = 256,
    ):
        if not marker_start or not marker_end:
            raise ValueError("marker_start and marker_end must be non-empty")
        if max_marker_len < len(marker_start) + len(marker_end):
            raise ValueError("max_marker_len is shorter than the delimiters")
        self._actions = actions
        self._user_message = user_message
        self._start = marker_start
        self._end = marker_end
        self._max = max_marker_len
        # Text held back (not shown yet). Markers are physically removed from
        # it, so it is always the post-stripping text.
        self._buf = ""
        # The last `max_marker_len` characters already shown. A stripped marker
        # can splice text that was already shown with text still held back
        # ("[[SHUT" shown, "[[SHUTDOWN]]DOWN]]" arriving); the tail lets the
        # guard see and remove such a marker.
        self._tail = ""
        # Offsets in tail + buf where a stripped marker used to be. A marker
        # found across such a seam was spliced together by the stripping itself.
        self._seams: list[int] = []
        self._confirmed_groups: dict[int, list] = {}

    def feed(self, chunk: str) -> StreamResult:
        safe: list[str] = []
        matches: list[ActionMatch] = []
        start, end, max_len = self._start, self._end, self._max

        # Work on tail + held text + chunk; everything before `pos` is shown.
        text = self._tail + self._buf + chunk
        seams = self._seams
        pos = len(self._tail)

        def strip(match_start: int, match_end: int) -> None:
            nonlocal text, seams
            text = text[:match_start] + text[match_end:]
            removed = match_end - match_start
            seams = [s for s in seams if s <= match_start] + [
                s - removed for s in seams if s >= match_end
            ]
            if match_start not in seams:
                seams.append(match_start)

        while pos < len(text):
            crossing = self._crossing(text, pos, seams)
            if crossing is _WAIT:
                break
            if crossing is not None:
                # Starts in text already shown: only the held-back part can
                # still be removed. Never confirmed.
                index, m = crossing
                matches.append(self._build_match(index, m, spliced=True))
                strip(pos, m.end())
                continue

            idx = text.find(start, pos)
            if idx == -1:
                # No marker start left; keep only a possible partial start
                # at the very end ("...[" when the delimiter is "[[").
                keep = self._partial_start(text, pos)
                safe.append(text[pos:len(text) - keep])
                pos = len(text) - keep
                break

            safe.append(text[pos:idx])
            pos = idx

            end_idx = text.find(end, pos + len(start), pos + max_len)
            if end_idx == -1:
                if len(text) - pos >= max_len:
                    # Too long to be a marker: this start is plain text.
                    safe.append(text[pos])
                    pos += 1
                    continue
                break  # wait for more text

            end_pos = end_idx + len(end)
            hit = self._search(text, pos, end_pos)
            if hit is None:
                safe.append(text[pos:end_pos])
                pos = end_pos
                continue

            index, m = hit
            spliced = any(m.start() < s < m.end() for s in seams)
            matches.append(self._build_match(index, m, spliced))
            # Remove the marker and scan again from `pos`: the text around it
            # is ordinary text, but it may also splice into another marker.
            strip(m.start(), m.end())

        tail = text[max(0, pos - max_len):pos]
        offset = pos - len(tail)
        self._tail = tail
        self._buf = text[pos:]
        self._seams = [s - offset for s in seams if s >= offset]
        return StreamResult(text="".join(safe), matches=matches)

    def flush(self) -> StreamResult:
        text = self._buf
        self._buf = ""
        self._tail = ""
        self._seams = []
        return StreamResult(text=text)

    def _partial_start(self, buf: str, pos: int) -> int:
        """Length of the longest proper prefix of marker_start that ends `buf`."""
        for k in range(min(len(self._start) - 1, len(buf) - pos), 0, -1):
            if buf.endswith(self._start[:k]):
                return k
        return 0

    def _crossing(self, text: str, pos: int, seams: list):
        """
        A marker that starts in the text already shown (before `pos`) and
        ends in the held-back text, spliced together across a seam.
        Returns (index, match), None, or _WAIT if more text is needed.
        """
        start, end, max_len = self._start, self._end, self._max
        # The last start delimiter that may still be open: within reach of
        # `pos`, not closed by an end delimiter before `pos`.
        r = text.rfind(start, max(0, pos - max_len), pos + len(start) - 1)
        if r == -1 or r >= pos:
            return None
        if text.find(end, r + len(start), pos) != -1:
            return None
        # Without a seam after it, nothing was stripped there: the start was
        # judged plain text and nothing has changed since.
        if not any(r < s <= pos for s in seams):
            return None
        e = text.find(end, max(r + len(start), pos - len(end) + 1), r + max_len)
        if e == -1:
            return None if len(text) >= r + max_len else _WAIT
        hit = self._search(text, max(0, e + len(end) - max_len), e + len(end),
                           lambda m: m.start() < pos < m.end())
        return hit

    def _search(self, text: str, lo: int, hi: int, accept=None):
        """First marker in text[lo:hi] (positions are in `text`)."""
        best = None
        for index, action in enumerate(self._actions):
            for m in action.pattern.finditer(text, lo, hi):
                if m.end() > m.start() and (accept is None or accept(m)):
                    if best is None or m.start() < best[1].start():
                        best = (index, m)
                    break
            if best is not None and accept is None:
                return best
        return best

    def _build_match(self, index: int, m, spliced: bool) -> ActionMatch:
        action = self._actions[index]
        group = m.group(1) if m.groups() else None
        if spliced:
            confirmed, reason = False, REASSEMBLED_REASON
        else:
            confirmed, reason = evaluate_marker(
                action, group, self._user_message,
                self._confirmed_groups.get(index, []),
            )
        if confirmed:
            self._confirmed_groups.setdefault(index, []).append(group)
        return ActionMatch(
            action=action,
            raw_match=m.group(0),
            group=group,
            confirmed=confirmed,
            reason=reason,
        )
