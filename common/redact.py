"""Secret redaction applied before anything is written to the trusted log.

Two layers, in order of reliability:

1. **Registered literals.** A service that holds a secret registers it at
   startup. Any occurrence of that exact string is replaced. This is the layer
   that actually protects the Anthropic key, because it does not depend on the
   key matching a pattern we guessed correctly.
2. **Patterns and sensitive key names.** Catches credentials we never held --
   e.g. a token that appeared inside a fetched web page, or a header echoed back
   by an upstream API.

Redaction is applied to log payloads, never to the data path. A caller that
needs the real value must not route it through here.
"""

from __future__ import annotations

import re
from typing import Any

PLACEHOLDER = "[REDACTED]"

# Keys whose values are replaced wholesale, regardless of the value's shape.
SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api_key",
        "apikey",
        "anthropic_api_key",
        "search_api_key",
        "token",
        "access_token",
        "refresh_token",
        "capability_token",
        "bearer",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "seed",
        "seed_phrase",
        "mnemonic",
        "cookie",
        "set-cookie",
        "session",
        "csrf_token",
        "totp_secret",
    }
)

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}"),          # Anthropic
    re.compile(r"(?:a001[a-z]{0,4}|cp(?:inf|fch|cap|pkg|git|rfr|brd|btx|bpu|bmt))_[A-Za-z0-9_\-]{16,}"),  # our capability tokens
    re.compile(r"AKIA[0-9A-Z]{16}"),                     # AWS access key id
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),           # GitHub
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),        # Slack
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
)

MAX_STRING_LEN = 8192


class Redactor:
    def __init__(self) -> None:
        self._literals: list[str] = []

    def register_secret(self, secret: str | None, *, min_len: int = 8) -> None:
        """Register a live secret held by this process.

        Short or empty values are ignored: registering a 3-character string
        would redact unrelated text everywhere it appeared.
        """
        if not secret or len(secret) < min_len:
            return
        if secret not in self._literals:
            self._literals.append(secret)
            # Longest first, so a key that contains a shorter registered value
            # is still replaced as a whole.
            self._literals.sort(key=len, reverse=True)

    def scrub_text(self, value: str) -> str:
        for literal in self._literals:
            if literal in value:
                value = value.replace(literal, PLACEHOLDER)
        for pattern in _PATTERNS:
            value = pattern.sub(PLACEHOLDER, value)
        if len(value) > MAX_STRING_LEN:
            value = value[:MAX_STRING_LEN] + f"...[truncated {len(value)} bytes]"
        return value

    def scrub(self, value: Any, _depth: int = 0) -> Any:
        """Recursively redact a JSON-compatible structure."""
        if _depth > 32:
            return "[REDACTED: max depth]"
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for key, item in value.items():
                if isinstance(key, str) and key.strip().lower() in SENSITIVE_KEYS:
                    out[key] = PLACEHOLDER
                else:
                    out[key] = self.scrub(item, _depth + 1)
            return out
        if isinstance(value, (list, tuple)):
            return [self.scrub(item, _depth + 1) for item in value]
        return value


#: Process-wide redactor. Each service registers its own secrets into this at
#: startup, before it serves a single request.
default_redactor = Redactor()
