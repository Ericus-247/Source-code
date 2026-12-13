from __future__ import annotations
import re
from typing import Optional

SECRET_PATTERNS = [
    # AWS Access Key ID
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    # GitHub tokens
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # Stripe / OpenAI / Anthropic / Slack / Generic Bearer
    re.compile(r"\b(sk_live|sk_test|pk_live|rk_live|xoxb|xoxp|AIza)[A-Za-z0-9_\-]{12,}\b"),
    # JWT tokens
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    # PEM private keys
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    # Connection strings with user:password@host
    re.compile(r"([a-zA-Z0-9+.-]+://[^:\s/]+:)([^@\s]+)(@[^\s'\"]+)"),
]

ASSIGNMENT_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret|client[_-]?secret|db[_-]?pass(?:word)?)\b(\s*[:=]\s*)(['\"`])([^'\"`]{4,})\3"
)


def mask_secret_value(secret: Optional[str]) -> str:
    if not secret:
        return "********"
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}{'*' * min(16, len(cleaned) - 6)}{cleaned[-2:]}"


def mask_snippet(text: str, exact_secret: Optional[str] = None) -> str:
    if not text:
        return ""
    masked = text
    if exact_secret and len(exact_secret.strip()) >= 4:
        masked = masked.replace(exact_secret, mask_secret_value(exact_secret))

    # Mask URL credentials
    masked = SECRET_PATTERNS[-1].sub(
        lambda m: f"{m.group(1)}{mask_secret_value(m.group(2))}{m.group(3)}",
        masked,
    )

    # Mask PEM blocks
    masked = SECRET_PATTERNS[-2].sub("[REDACTED PRIVATE KEY BLOCK]", masked)

    # Mask known key/token prefixes
    for pattern in SECRET_PATTERNS[:-2]:
        masked = pattern.sub(lambda m: mask_secret_value(m.group(0)), masked)

    # Mask secret variable assignments
    masked = ASSIGNMENT_SECRET_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{mask_secret_value(m.group(4))}{m.group(3)}",
        masked,
    )
    return masked
