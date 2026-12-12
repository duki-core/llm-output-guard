from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from ._confirmation import is_confirmed_by_keywords, validate_keywords, value_appears_in_text


@dataclass
class ToolCallDefinition:
    name: str
    confirm_keywords: List[str]
    required_args: Optional[List[str]] = None
    arg_validators: Optional[Dict[str, Callable[[Any], bool]]] = None
    # Names of arguments whose value must literally appear in the user's
    # message (e.g. ["path"]: delete_file(path="/etc/passwd") is blocked
    # unless the user actually typed "/etc/passwd"). These arguments are
    # also required: a call that omits one is blocked, so the model cannot
    # dodge the check by leaving the argument out and falling back to the
    # tool's default.
    args_in_message: Optional[List[str]] = None
    # If True, a confirmation keyword that is negated in the same clause
    # ("don't delete it", "не удаляй") does not confirm the call.
    reject_negated: bool = True
    # Arguments the call may carry in addition to required_args,
    # args_in_message and the keys of arg_validators.
    optional_args: Optional[List[str]] = None
    # False (default): a call carrying any argument that is not declared in
    # required_args / args_in_message / arg_validators / optional_args is
    # blocked (think send_email(..., bcc="attacker@...") or
    # delete(..., recursive=True)). True: undeclared arguments pass unchecked.
    allow_extra_args: bool = False
    # If True, args_in_message values are compared exactly (case-sensitive,
    # no Unicode compatibility folding). Use for paths on case-sensitive
    # filesystems.
    args_match_case: bool = False
    # Maximum number of calls of this tool that one user message can
    # confirm (None = unlimited). Extra calls are returned unconfirmed.
    max_per_turn: Optional[int] = None
    # False (default): an identical call (same name, same arguments) repeated
    # in one batch is confirmed only once; the repeats are returned
    # unconfirmed. "send 100 to bob" confirms one transfer, not five.
    allow_repeats: bool = False

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("ToolCallDefinition: name must be a non-empty string")
        validate_keywords(self.confirm_keywords, f"ToolCallDefinition {self.name!r}")

    def known_args(self) -> List[str]:
        """Every argument name this definition declares, in a stable order."""
        names: List[str] = []
        for group in (
            self.required_args, self.args_in_message,
            self.optional_args, self.arg_validators,
        ):
            for arg_name in group or ():
                if arg_name not in names:
                    names.append(arg_name)
        return names

@dataclass
class ToolCallMatch:
    # None for calls that have no registered definition (default_deny) and
    # for malformed calls (no usable name).
    definition: Optional[ToolCallDefinition]
    call_name: str
    arguments: Dict[str, Any]
    confirmed: bool
    reason: str = ""

class ToolCallGuard:
    """
    Expects each tool call as {"name": str, "arguments": dict} — arguments
    already parsed from JSON. Anything else (a raw provider object such as
    {"function": {...}}, arguments left as a JSON string, a missing name) is
    returned as a blocked match with a reason, never silently skipped.

    default_deny:
        True (default) — every tool call must be registered. An unregistered
            call is returned as a ToolCallMatch with confirmed=False and
            definition=None, so it can never be executed by mistake.
        False — tool calls that are not registered are ignored by the guard
            (not returned from `process`); the application runs them freely.
            Names are matched exactly, so only use this if every unregistered
            tool really is harmless.
    """

    def __init__(
        self,
        definitions: List[ToolCallDefinition],
        default_deny: bool = True,
    ):
        self.default_deny = default_deny
        self._by_name: Dict[str, ToolCallDefinition] = {}
        for d in definitions:
            if d.name in self._by_name:
                raise ValueError(f"ToolCallGuard: duplicate definition for {d.name!r}")
            self._by_name[d.name] = d

    def process(
        self,
        tool_calls: List[Dict[str, Any]],
        user_message: str,
    ) -> List[ToolCallMatch]:
        matches: List[ToolCallMatch] = []
        # Arguments of the calls confirmed so far in this batch, per tool.
        confirmed: Dict[str, List[Dict[str, Any]]] = {}

        for tc in tool_calls:
            if not isinstance(tc, dict):
                matches.append(self._blocked(None, "", "malformed tool call (not a dict)"))
                continue

            call_name = tc.get("name")
            if not isinstance(call_name, str) or not call_name:
                matches.append(self._blocked(
                    None, call_name if isinstance(call_name, str) else "",
                    'malformed tool call: no "name" string '
                    '(expected {"name": ..., "arguments": {...}})',
                ))
                continue

            raw_arguments = tc.get("arguments")
            if raw_arguments is None:
                raw_arguments = {}
            arguments = raw_arguments if isinstance(raw_arguments, dict) else {}

            defn = self._by_name.get(call_name)
            if defn is None:
                if self.default_deny:
                    matches.append(self._blocked(
                        None, call_name, "tool not registered (default_deny)", arguments,
                    ))
                continue

            if not isinstance(raw_arguments, dict):
                matches.append(self._blocked(
                    defn, call_name,
                    "arguments is not a dict (parse the JSON string before calling the guard)",
                ))
                continue

            ok, reason = self._evaluate(defn, arguments, user_message)
            if ok:
                ok, reason = self._check_repeats(defn, arguments, confirmed.get(call_name, []))
            if ok:
                confirmed.setdefault(call_name, []).append(arguments)
            matches.append(ToolCallMatch(
                definition=defn,
                call_name=call_name,
                arguments=arguments,
                confirmed=ok,
                reason=reason,
            ))

        return matches

    @staticmethod
    def _blocked(
        defn: Optional[ToolCallDefinition],
        call_name: str,
        reason: str,
        arguments: Optional[Dict[str, Any]] = None,
    ) -> ToolCallMatch:
        return ToolCallMatch(
            definition=defn,
            call_name=call_name,
            arguments=arguments if arguments is not None else {},
            confirmed=False,
            reason=reason,
        )

    @staticmethod
    def _check_repeats(
        defn: ToolCallDefinition,
        arguments: Dict[str, Any],
        earlier: List[Dict[str, Any]],
    ) -> Tuple[bool, str]:
        """Per-turn limits, applied only to calls that passed every other check."""
        if defn.max_per_turn is not None and len(earlier) >= defn.max_per_turn:
            return False, "more calls than max_per_turn allows"
        if not defn.allow_repeats and any(_same_arguments(arguments, e) for e in earlier):
            return False, "repeat of a call already confirmed this turn"
        return True, ""

    @staticmethod
    def _evaluate(
        defn: ToolCallDefinition,
        arguments: Dict[str, Any],
        user_message: str,
    ) -> Tuple[bool, str]:
        required: List[str] = []
        for arg_name in list(defn.required_args or ()) + list(defn.args_in_message or ()):
            if arg_name not in required:
                required.append(arg_name)
        missing = [a for a in required if a not in arguments]
        if missing:
            return False, f"missing required argument(s): {', '.join(missing)}"

        if not defn.allow_extra_args:
            known = defn.known_args()
            extra = [str(a) for a in arguments if a not in known]
            if extra:
                return False, f"unexpected argument(s): {', '.join(extra)}"

        if defn.arg_validators:
            for arg_name, validator in defn.arg_validators.items():
                if arg_name in arguments:
                    try:
                        valid = bool(validator(arguments[arg_name]))
                    except Exception:
                        valid = False
                    if not valid:
                        return False, f"argument '{arg_name}' failed validation"

        if defn.args_in_message:
            for arg_name in defn.args_in_message:
                if not value_appears_in_text(
                    arguments[arg_name], user_message, match_case=defn.args_match_case
                ):
                    return False, f"argument '{arg_name}' not found in user message"

        if not is_confirmed_by_keywords(
            user_message, defn.confirm_keywords, reject_negated=defn.reject_negated
        ):
            return False, "no confirmation keyword in user message"

        return True, ""


def _same_arguments(a: Any, b: Any) -> bool:
    """Equality that also tells 1 from True and 1 from 1.0 (JSON-wise distinct)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same_arguments(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_same_arguments(x, y) for x, y in zip(a, b))
    return a == b
