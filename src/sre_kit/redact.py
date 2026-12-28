"""Remove likely secrets from text before it is saved or sent to the LLM.

This is a best-effort filter for log lines, trace names and alert text. It errs on
the side of removing too much: a redacted log pattern is still useful for triage,
a leaked token is not.
"""

from __future__ import annotations

import re

MASK = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), MASK),
    # Authorization headers / bearer and basic tokens
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + MASK),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), MASK),
    # AWS access key ids and well-known token prefixes (GitHub, Slack, Stripe, Google)
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), MASK),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), MASK),
    (re.compile(r"\b[sr]k_(live|test)_[A-Za-z0-9]{10,}\b"), MASK),
    (re.compile(r"\bAIza[A-Za-z0-9_-]{30,}\b"), MASK),
    # key=value / key: value / "key": "value" for secret-looking keys
    (re.compile(r"""(?ix)
        (["']?\b[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|
              private[_-]?key|client[_-]?secret|credential|session[_-]?id|auth)[\w.-]*["']?)
        (\s*[:=]\s*)
        ("[^"]*"|'[^']*'|[^\s,;&}]+)"""), r"\1\2" + MASK),
    # credentials inside URLs: scheme://user:pass@host
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+@", re.I), r"\1" + MASK + "@"),
    # long opaque strings (hex or base64) of 32+ characters
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), MASK),
    (re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"), MASK),
]


def redact(text: str) -> str:
    """``text`` with likely secrets replaced by ``[REDACTED]``."""
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


_VOLATILE: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "<ts>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.I), "<hex>"),
    (re.compile(r'"[^"]{0,200}"'), '"<str>"'),
    (re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|us|ns)?\b"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def log_pattern(line: str, max_len: int = 200) -> str:
    """Group-able pattern for a log line: redacted, with ids, numbers and strings masked."""
    text = redact(line.strip())
    for pattern, repl in _VOLATILE:
        text = pattern.sub(repl, text)
    return text[:max_len]
