# Changelog

## 0.7.0

Fixes for the December 2026 code review. Regression tests: `tests/test_review_fixes.py`.

### Breaking

- `ToolCallGuard` and `ActionGate`/`StreamGuard`: an identical call (same name and arguments) or
  marker (same action and captured value) repeated in one turn is confirmed only once. Opt out per
  definition with `allow_repeats=True`.
- `ActionDefinition` raises if the pattern has more than one capture group (only the first one was
  checked against the user's message).
- `args_in_message` / `group_in_message`: a string value with leading or trailing whitespace, doubled
  spaces, tabs, newlines, non-breaking spaces or control characters never counts as typed by the user.
  It used to be collapsed before comparison, so `" a.txt"` matched a typed `a.txt`.

### Added

- `ToolCallDefinition.max_per_turn`, like `ActionDefinition.max_per_turn`.

### Fixed

- `ActionGate`, `sanitize()`: markers nested more than 50 levels deep
  (`"[[SHUT" * 51 + "[[SHUTDOWN]]" + "DOWN]]" * 51`) survived the strip loop. Stripping now runs until
  nothing is left. `sanitize()` no longer uses a replacement that itself matches a pattern.
- `StreamGuard`: a marker spliced together from text that was already shown and text still held back
  (nesting deeper than `max_marker_len`) was shown to the user. The guard keeps the last
  `max_marker_len` shown characters and removes the held-back part of such a marker (reported as
  unconfirmed).
- `PromptLeakGuard.quotes_system_prompt`: words joined with zero-width or other invisible format
  characters were read as one word and defeated the quote check.
- `PromptLeakGuard` semantic windows: text without spaces (zero-width separators, CJK) was scored as
  a single window, so only its beginning reached the embedding model. Windows now count invisible
  characters as spaces, each CJK character as a unit and cut long runs. `semantic_window_words=1`
  no longer drops the last word.

## 0.6.0

Security hardening for the findings in `SECURITY_AUDIT.md`. Regression tests: `tests/test_hardening.py`.

### Breaking

- `ActionDefinition.group_in_message` is on by default: a marker's captured value must literally
  appear in the user's message. Opt out per action with `group_in_message=False`.
- `ToolCallGuard`: `default_deny` now defaults to `True`.
- `ToolCallGuard`: a call carrying an argument that is not declared in `required_args`,
  `args_in_message`, `optional_args` or `arg_validators` is blocked. Opt out per definition with
  `allow_extra_args=True`.
- `ToolCallGuard`: arguments listed in `args_in_message` are now required.
- `ToolCallGuard`: `arguments` that is not a dict blocks the call (it used to be replaced with `{}`).
  A call without a usable `name`, or a call that is not a dict, is returned as blocked in both
  `default_deny` modes.
- `args_in_message` matches whole whitespace-delimited tokens only: `logs` no longer matches
  `logs/old/a.txt`, `corp.com` no longer matches `alice@corp.com`, `100` no longer matches `100.50`.
- `is_safe_token()` rejects words starting with `-`, doubled/leading/trailing spaces, control
  characters and non-strings. `ё`/`Ё` are now accepted.

- `LeakGuardConfig.fail_closed_on_error` now defaults to `True`.
- `judge_fn` must return a boolean. A string, `None` or an un-awaited coroutine is a judge error
  (it used to be read as "leak" because it was truthy).
- Negation is detected across the whole clause instead of the 3 preceding words, across commas
  after a dangling negator ("do not, under any circumstances, delete"), for all `...n't` forms,
  for any apostrophe character, and for "delete nothing". More requests are blocked as negated.
- `is_allowed_domain()` rejects URLs containing backslashes, whitespace or control characters,
  hosts with anything but ASCII letters/digits/dots/hyphens, and no longer strips the value.
- `is_safe_path()` rejects control characters and network paths (`\\host\share`, `//host/share`).
- Configuration mistakes raise at construction time: `confirm_keywords` given as a string or
  containing an empty keyword, a pattern that is not compiled or matches the empty string,
  duplicate tool definitions, empty canaries, a judge template without `{text}`,
  `is_allowed_domain("good.com")`, empty `StreamGuard` delimiters.
- `StreamGuard`: a marker longer than `max_marker_len` is plain text however the stream is chunked
  (it used to be reported when it arrived in one chunk).
- The default judge prompt template no longer quotes the text with `"""`.

### Fixed

- `ActionGate` / `sanitize()`: stripping one marker could splice the surrounding text into another
  (`[[SHUT[[SHUTDOWN]]DOWN]]`). Stripping now repeats until stable; a spliced marker is reported
  as unconfirmed.
- `StreamGuard` dropped ordinary text that shared a candidate with a marker
  (`[[a, b [[SHUTDOWN]]`), missed a marker that followed an unterminated `[[`, looped forever with
  `marker_end=""`, and was quadratic on text with many `[`. Its output is now independent of
  chunking and identical to `ActionGate`.
- Keywords with non-word edges (`c++`) never matched; doubled spaces in the message broke
  multi-word keywords.
- `sanitize()` missed markers disguised with zero-width characters or fullwidth brackets.
- A broken `sentence-transformers` install (any import error, not just `ImportError`) no longer
  breaks importing the library.

### Added

- `LeakGuardConfig.system_prompt` + `overlap_ngram`: flags verbatim quotes of your real prompt.
- Canary matching that ignores case, spacing, punctuation, zero-width characters and dash look-alikes.
- `LeakGuardConfig.semantic_window_words`: long responses are embedded in overlapping windows.
- `LeakGuardConfig.require_semantic`, `LeakGuardConfig.judge_max_chars`.
- `make_judge()`, `build_judge_messages()`, `parse_judge_reply()`.
- `is_allowed_domain(ports=...)`, `resolve_safe_path()`.
- `sanitize(normalize=...)`.

- `ActionDefinition.group_in_message` (see Breaking).
- `ActionDefinition.max_per_turn`: cap on confirmed markers of one action per message.
- `ActionMatch.reason`.
- `ToolCallDefinition.optional_args`, `allow_extra_args`, `args_match_case`.
- A validator that raises now counts as a failed validation instead of crashing `process()`.

### Internal

- `ActionGate` and `StreamGuard` share one `evaluate_marker()` function.
