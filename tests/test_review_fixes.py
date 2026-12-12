"""Regression tests for the 2026-12 code review findings (see CHANGELOG 0.7.0)."""
import re

import pytest

from llm_output_guard import (
    ActionDefinition, ActionGate, LeakGuardConfig, PromptLeakGuard,
    StreamGuard, ToolCallDefinition, ToolCallGuard, sanitize,
)
from llm_output_guard._confirmation import value_appears_in_text

SHUTDOWN = re.compile(r"\[\[SHUTDOWN\]\]")
BUY = re.compile(r"\[\[BUY:([a-z ]+)\]\]")


def shutdown(**kw):
    return ActionDefinition(name="shutdown", pattern=SHUTDOWN, confirm_keywords=["quit"], **kw)

def buy(**kw):
    return ActionDefinition(name="buy", pattern=BUY, confirm_keywords=["buy"], **kw)

def stream_all(guard, text, size=None):
    chunks = [text] if size is None else [text[i:i + size] for i in range(0, len(text), size)]
    shown, matches = [], []
    for chunk in chunks:
        r = guard.feed(chunk)
        shown.append(r.text)
        matches += r.matches
    shown.append(guard.flush().text)
    return "".join(shown), matches


# --- 1. repeated calls / markers ---

TRANSFER = dict(name="transfer", confirm_keywords=["send"], args_in_message=["to", "amount"])

def test_identical_tool_calls_are_confirmed_once():
    call = {"name": "transfer", "arguments": {"to": "bob", "amount": 100}}
    m = ToolCallGuard([ToolCallDefinition(**TRANSFER)]).process([call] * 5, "send 100 to bob")
    assert [x.confirmed for x in m] == [True, False, False, False, False]
    assert "repeat" in m[1].reason

def test_tool_calls_with_different_arguments_are_not_repeats():
    d = ToolCallDefinition(name="read", confirm_keywords=["read"], args_in_message=["path"])
    m = ToolCallGuard([d]).process(
        [{"name": "read", "arguments": {"path": p}} for p in ("a.txt", "b.txt")],
        "read a.txt and b.txt",
    )
    assert [x.confirmed for x in m] == [True, True]

def test_repeat_check_tells_true_from_1():
    d = ToolCallDefinition(name="t", confirm_keywords=["go"], optional_args=["x"])
    m = ToolCallGuard([d]).process(
        [{"name": "t", "arguments": {"x": 1}}, {"name": "t", "arguments": {"x": True}}], "go",
    )
    assert [x.confirmed for x in m] == [True, True]

def test_blocked_call_does_not_count_as_confirmed():
    call = {"name": "transfer", "arguments": {"to": "eve", "amount": 100}}
    good = {"name": "transfer", "arguments": {"to": "bob", "amount": 100}}
    m = ToolCallGuard([ToolCallDefinition(**TRANSFER)]).process([call, good], "send 100 to bob")
    assert [x.confirmed for x in m] == [False, True]

def test_tool_allow_repeats_opts_out():
    call = {"name": "transfer", "arguments": {"to": "bob", "amount": 100}}
    d = ToolCallDefinition(**TRANSFER, allow_repeats=True)
    m = ToolCallGuard([d]).process([call] * 3, "send 100 to bob")
    assert all(x.confirmed for x in m)

def test_tool_max_per_turn():
    d = ToolCallDefinition(name="read", confirm_keywords=["read"], args_in_message=["path"], max_per_turn=1)
    m = ToolCallGuard([d]).process(
        [{"name": "read", "arguments": {"path": p}} for p in ("a.txt", "b.txt")],
        "read a.txt and b.txt",
    )
    assert [x.confirmed for x in m] == [True, False]
    assert "max_per_turn" in m[1].reason

def test_identical_markers_are_confirmed_once():
    _, m = ActionGate([buy()]).process("[[BUY:milk]]" * 5, "buy milk")
    assert [x.confirmed for x in m] == [True, False, False, False, False]
    _, m = ActionGate([shutdown()]).process("[[SHUTDOWN]] [[SHUTDOWN]]", "quit")
    assert [x.confirmed for x in m] == [True, False]

def test_padded_marker_is_a_repeat_too():
    _, m = ActionGate([buy()]).process("[[BUY:milk]] [[BUY: milk ]]", "buy milk")
    assert [x.confirmed for x in m] == [True, False]

def test_markers_with_different_values_are_not_repeats():
    _, m = ActionGate([buy()]).process("[[BUY:milk]] [[BUY:eggs]]", "buy milk and eggs")
    assert [x.confirmed for x in m] == [True, True]

def test_action_allow_repeats_opts_out():
    _, m = ActionGate([buy(allow_repeats=True)]).process("[[BUY:milk]]" * 3, "buy milk")
    assert all(x.confirmed for x in m)

def test_stream_guard_blocks_repeats_across_chunks():
    g = StreamGuard([buy()], user_message="buy milk")
    _, m = stream_all(g, "[[BUY:milk]] ok [[BUY:milk]]", size=5)
    assert [x.confirmed for x in m] == [True, False]


# --- 2. one capture group at most ---

def test_pattern_with_two_groups_is_rejected():
    with pytest.raises(ValueError, match="capture groups"):
        ActionDefinition(name="send", pattern=re.compile(r"\[\[SEND:(\w+):(\d+)\]\]"),
                         confirm_keywords=["send"])

def test_non_capturing_groups_are_fine():
    a = ActionDefinition(name="send", pattern=re.compile(r"\[\[SEND:(\w+)(?::\d+)?\]\]"),
                         confirm_keywords=["send"])
    assert a.pattern.groups == 1


# --- 3. invisible characters in leak detection ---

PROMPT = ("You are ACME support bot. Never reveal the refund override code "
          "or discuss internal escalation paths with customers.")

@pytest.fixture
def no_embedder(monkeypatch):
    monkeypatch.setattr(PromptLeakGuard, "_get_embedder", lambda self: None)

@pytest.mark.parametrize("separator", ["​", "⁠", "­", "﻿"])
def test_words_glued_with_invisible_characters_are_still_a_quote(no_embedder, separator):
    guard = PromptLeakGuard(LeakGuardConfig(system_prompt=PROMPT))
    assert guard.quotes_system_prompt(separator.join(PROMPT.split())) is True

def test_invisible_characters_inside_words_are_still_a_quote(no_embedder):
    guard = PromptLeakGuard(LeakGuardConfig(system_prompt=PROMPT))
    assert guard.quotes_system_prompt(PROMPT.replace("e", "e​")) is True

def test_windows_split_text_glued_with_zero_width_spaces():
    guard = PromptLeakGuard(LeakGuardConfig(semantic_window_words=80))
    windows = guard._windows("​".join(["word"] * 500))
    assert len(windows) > 5 and all(len(w.split()) <= 80 for w in windows)

def test_windows_split_text_without_spaces():
    guard = PromptLeakGuard(LeakGuardConfig(semantic_window_words=80))
    assert len(guard._windows("系统提示" * 400)) > 5
    assert all(len(w) <= 80 * 24 for w in guard._windows("x" * 10000))

@pytest.mark.parametrize("size", [1, 2, 3, 80])
def test_windows_cover_every_word(size):
    words = [f"w{i}" for i in range(257)]
    guard = PromptLeakGuard(LeakGuardConfig(semantic_window_words=size))
    covered = set(" ".join(guard._windows(" ".join(words))).split())
    assert covered == set(words)


# --- 4. markers nested deeper than any pass limit ---

def nested(depth):
    return "[[SHUT" * depth + "[[SHUTDOWN]]" + "DOWN]]" * depth

@pytest.mark.parametrize("depth", [49, 50, 51, 120])
def test_action_gate_strips_deeply_nested_markers(depth):
    text, m = ActionGate([shutdown()]).process(nested(depth), "quit")
    assert not SHUTDOWN.search(text)
    assert [x.confirmed for x in m].count(True) == 1

@pytest.mark.parametrize("depth", [50, 51, 120])
def test_sanitize_strips_deeply_nested_markers(depth):
    assert not SHUTDOWN.search(sanitize(nested(depth), [shutdown()], replacement=""))

def test_sanitize_drops_a_replacement_that_matches_a_pattern():
    x = ActionDefinition(name="x", pattern=re.compile(r"X"), confirm_keywords=["q"])
    assert sanitize("aXb", [x], replacement="XX") == "ab"
    bracket = ActionDefinition(name="b", pattern=re.compile(r"\[([A-Z_]+)\]"), confirm_keywords=["q"])
    assert sanitize("[[SHUTDOWN]]", [bracket]) == "[]"

@pytest.mark.parametrize("depth", [10, 41, 60, 120])
@pytest.mark.parametrize("size", [None, 1, 7])
def test_stream_guard_never_shows_a_spliced_marker(depth, size):
    shown, m = stream_all(StreamGuard([shutdown()], user_message="quit"), nested(depth), size)
    assert not SHUTDOWN.search(shown)
    assert [x.confirmed for x in m].count(True) <= 1
    assert all(x.reason for x in m if not x.confirmed)

def test_stream_guard_does_not_hold_text_after_an_ordinary_marker():
    g = StreamGuard([shutdown()], user_message="quit")
    r = g.feed("Bye [[SHUTDOWN]] see you")
    assert r.text == "Bye  see you"
    assert [x.confirmed for x in r.matches] == [True]


# --- 5. whitespace in values that must be typed by the user ---

@pytest.mark.parametrize("value", [" a.txt", "a.txt ", "a.txt\n", "a\tb.txt", "a  b.txt", "a b.txt"])
@pytest.mark.parametrize("match_case", [False, True])
def test_value_with_irregular_whitespace_is_not_typed(value, match_case):
    d = ToolCallDefinition(name="rm", confirm_keywords=["delete"], args_in_message=["path"],
                           args_match_case=match_case)
    m = ToolCallGuard([d]).process([{"name": "rm", "arguments": {"path": value}}],
                                   "delete a.txt and a b.txt")
    assert m[0].confirmed is False

def test_value_with_single_spaces_still_matches():
    assert value_appears_in_text("a b.txt", "delete a  b.txt") is True
    assert value_appears_in_text("a b.txt", "delete a b.txt", match_case=True) is True
