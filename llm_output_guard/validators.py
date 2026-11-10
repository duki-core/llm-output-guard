"""
Ready-made validators for `ToolCallDefinition.arg_validators`.

Each function is a factory that returns a `Callable[[Any], bool]`:

    ToolCallDefinition(
        name="read_file",
        confirm_keywords=["read", "open"],
        required_args=["path"],
        arg_validators={"path": is_safe_path("/srv/app/files")},
        args_in_message=["path"],
    )

Validators never raise: anything unexpected (wrong type, malformed value)
is simply "not valid" (False).
"""
from __future__ import annotations

import os
import re
from typing import Any, Callable, Iterable, Optional, Sequence
from urllib.parse import urlparse


_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_SLASHES = ("/", "\\")


def _resolve_inside(base: str, value: Any, allow_base: bool) -> Optional[str]:
    """`base` must already be a real path. Returns the resolved path or None."""
    if not isinstance(value, str) or not value or _CONTROL_CHARS.search(value):
        return None
    try:
        # A network path (\\host\share, //host/share) is rejected before it
        # is touched: merely resolving one makes Windows connect to the host.
        if value[0] in _SLASHES and value[1:2] in _SLASHES:
            lexical = os.path.normcase(os.path.normpath(value))
            if not lexical.startswith(os.path.normcase(base) + os.sep):
                return None
        resolved = os.path.realpath(os.path.join(base, value))
        if os.path.commonpath([base, resolved]) != base:
            return None
    except (ValueError, OSError):  # e.g. different drives on Windows
        return None
    if resolved == base and not allow_base:
        return None
    return resolved


def resolve_safe_path(base_dir: str, value: Any, allow_base: bool = False) -> Optional[str]:
    """
    The checked path itself: the absolute, symlink-resolved path if `value`
    stays inside `base_dir` (same rules as `is_safe_path`), otherwise None.

    Use the returned path in your tool instead of the raw argument, so the
    path you act on is exactly the path that was validated.
    """
    return _resolve_inside(os.path.realpath(base_dir), value, allow_base)


def is_safe_path(base_dir: str, allow_base: bool = False) -> Callable[[Any], bool]:
    """
    The path (relative to `base_dir`) must stay inside `base_dir` after
    resolving `..` and symlinks. Absolute paths are resolved on their own, so
    they are only valid if they happen to point inside `base_dir`.

    allow_base: whether the path may resolve to `base_dir` itself
    (e.g. "." or ""). Default False — you rarely want a tool to operate on
    the root directory itself (think `delete_file(path=".")`).

    Rejected outright: non-strings, empty strings, control characters
    (including NUL and newlines) and network paths outside `base_dir`.

    Notes:
    - The value is treated as a literal file name. "~/x", "$HOME/x" and "*"
      are valid names *inside* base_dir — do not expand them afterwards
      (no shell, no expanduser, no glob), and prefer `resolve_safe_path()`
      so you act on the validated path.
    - This checks the filesystem state at validation time. If another
      process can create symlinks inside `base_dir` between the check and the
      use, you still need OS-level isolation.
    """
    base = os.path.realpath(base_dir)

    def validator(value: Any) -> bool:
        return _resolve_inside(base, value, allow_base) is not None

    return validator


# What a URL may not contain anywhere: whitespace, control characters and
# backslashes. Clients disagree on how to read them ("https://evil.com\.good.com"
# is host "evil.com" to browsers and most HTTP libraries), so they are refused.
_BAD_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
# host[:port] and nothing else: no userinfo, no percent-escapes, no IPv6 literals.
_NETLOC = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?)(?::(\d{1,5}))?")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}


def is_allowed_domain(
    domains: Iterable[str],
    allow_subdomains: bool = True,
    schemes: Sequence[str] = ("https",),
    ports: Optional[Iterable[int]] = None,
) -> Callable[[Any], bool]:
    """
    A URL must use one of `schemes` and point to one of `domains`.

    - `https://good.com@evil.com/` is judged by its real host (evil.com) and
      URLs carrying credentials (user:pass@) are rejected outright.
    - allow_subdomains=True: `docs.good.com` matches `good.com`, but
      `notgood.com` and `good.com.evil.com` do not.
    - Default schemes is https only; pass ("http", "https") to allow both.
    - ports: allowed port numbers, e.g. (443,). The scheme's default port
      counts when the URL has none. Default None — any port.
    - The host must be plain ASCII letters/digits/dots/hyphens. URLs with
      whitespace, control characters, backslashes or percent-escapes in the
      host are rejected; IDN hosts must be given (and listed) in punycode.

    This validates the URL you were given, not where the request ends up:
    disable or re-validate HTTP redirects in the tool that fetches it.
    """
    if isinstance(domains, (str, bytes)):
        raise TypeError("is_allowed_domain: domains must be a list of host names, not a single string")
    if isinstance(schemes, (str, bytes)):
        raise TypeError("is_allowed_domain: schemes must be a list of scheme names, not a single string")
    allowed = {d.lower().strip(".") for d in domains} - {""}
    allowed_schemes = {s.lower() for s in schemes}
    allowed_ports = None if ports is None else {int(p) for p in ports}

    def validator(value: Any) -> bool:
        if not isinstance(value, str) or _BAD_URL_CHARS.search(value):
            return False
        try:
            parsed = urlparse(value)
            port = parsed.port  # raises ValueError on a malformed port
        except ValueError:
            return False
        scheme = parsed.scheme.lower()
        if scheme not in allowed_schemes:
            return False
        netloc = _NETLOC.fullmatch(parsed.netloc)
        if netloc is None:
            return False
        host = netloc.group(1).lower().rstrip(".")
        if not host or ".." in host:
            return False
        if allowed_ports is not None:
            effective = port if port is not None else _DEFAULT_PORTS.get(scheme)
            if effective not in allowed_ports:
                return False
        if host in allowed:
            return True
        return allow_subdomains and any(host.endswith("." + d) for d in allowed)

    return validator


def max_len(limit: int) -> Callable[[Any], bool]:
    """A string no longer than `limit` characters."""
    def validator(value: Any) -> bool:
        return isinstance(value, str) and len(value) <= limit
    return validator


def one_of(*allowed: Any) -> Callable[[Any], bool]:
    """The value must be exactly one of `allowed` (compared with ==)."""
    options = list(allowed)
    def validator(value: Any) -> bool:
        return any(value == o and type(value) is type(o) for o in options)
    return validator
