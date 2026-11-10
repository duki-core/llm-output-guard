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
        # Text held back: it starts with (a prefix of) marker_start.
        self._buf = ""
        # Offsets in _buf where a stripped marker used to be. A marker found
        # across such a seam was spliced together by the stripping itself.
        self._seams: list[int] = []
        self._confirmed_counts: dict[int, int] = {}

    def feed(self, chunk: str) -> StreamResult:
        safe: list[str] = []
        matches: list[ActionMatch] = []
        start, end, max_len = self._start, self._end, self._max

        buf = self._buf + chunk
        seams = self._seams
        pos = 0

        while pos < len(buf):
            idx = buf.find(start, pos)
            if idx == -1:
                # No marker start left; keep only a possible partial start
                # at the very end ("...[" when the delimiter is "[[").
                keep = self._partial_start(buf, pos)
                safe.append(buf[pos:len(buf) - keep])
                pos = len(buf) - keep
                break

            safe.append(buf[pos:idx])
            pos = idx

            end_idx = buf.find(end, pos + len(start), pos + max_len)
            if end_idx == -1:
                if len(buf) - pos >= max_len:
                    # Too long to be a marker: this start is plain text.
                    safe.append(buf[pos])
                    pos += 1
                    continue
                break  # wait for more text

            end_pos = end_idx + len(end)
            candidate = buf[pos:end_pos]
            hit = self._search(candidate)
            if hit is None:
                safe.append(candidate)
                pos = end_pos
                continue

            index, m = hit
            match_start, match_end = pos + m.start(), pos + m.end()
            spliced = any(match_start < seam < match_end for seam in seams)
            matches.append(self._build_match(index, m, spliced))

            if match_start == pos and match_end == end_pos:
                pos = end_pos
                continue

            # The candidate held more than the marker ("[[a, b [[SHUTDOWN]]").
            # Put the rest back and scan it again: it is ordinary text, but
            # it may also splice into another marker.
            seams = [s - pos for s in seams if pos < s <= match_start] + [
                s - pos - (match_end - match_start) for s in seams if s >= match_end
            ]
            if match_start > pos:
                seams.append(match_start - pos)
            buf = buf[pos:match_start] + buf[match_end:]
            pos = 0

        self._buf = buf[pos:]
        self._seams = [s - pos for s in seams if s > pos]
        return StreamResult(text="".join(safe), matches=matches)

    def flush(self) -> StreamResult:
        text = self._buf
        self._buf = ""
        self._seams = []
        return StreamResult(text=text)

    def _partial_start(self, buf: str, pos: int) -> int:
        """Length of the longest proper prefix of marker_start that ends `buf`."""
        for k in range(min(len(self._start) - 1, len(buf) - pos), 0, -1):
            if buf.endswith(self._start[:k]):
                return k
        return 0

    def _search(self, candidate: str):
        for index, action in enumerate(self._actions):
            m = action.pattern.search(candidate)
            if m and m.end() > m.start():
                return index, m
        return None

    def _build_match(self, index: int, m, spliced: bool) -> ActionMatch:
        action = self._actions[index]
        group = m.group(1) if m.groups() else None
        if spliced:
            confirmed, reason = False, REASSEMBLED_REASON
        else:
            confirmed, reason = evaluate_marker(
                action, group, self._user_message,
                self._confirmed_counts.get(index, 0),
            )
        if confirmed:
            self._confirmed_counts[index] = self._confirmed_counts.get(index, 0) + 1
        return ActionMatch(
            action=action,
            raw_match=m.group(0),
            group=group,
            confirmed=confirmed,
            reason=reason,
        )
