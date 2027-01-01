"""Offline URL parsing only. Never resolve a host from an untrusted report."""

from urllib.parse import SplitResult, urlsplit, urlunsplit

MAX_ROUTES = 32
MAX_AUTHORIZED_ROUTES = MAX_ROUTES
MAX_AUTHORIZED_CUSTOM_ORIGINS = 64


class TargetError(ValueError):
    """Raised when a saved URL is malformed."""


def normalize_url(value: str) -> str:
    """Validate an absolute HTTP(S) URL and remove its non-request fragment."""
    try:
        if any(character.isspace() or not character.isprintable() for character in value):
            raise TargetError("Target URLs cannot contain whitespace or control characters.")
        parsed = urlsplit(value.strip())
        _validate_parts(parsed)
        # Fragments are not sent in HTTP requests and should not affect reports.
        return urlunsplit(
            (parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, "")
        )
    except (TypeError, ValueError) as exc:
        raise TargetError(
            "Invalid URL. Supply an absolute http:// or https:// URL without credentials."
        ) from exc


def _validate_parts(parsed: SplitResult) -> None:
    if parsed.scheme.lower() not in {"http", "https"}:
        raise TargetError("Only http:// and https:// targets are supported.")
    if not parsed.netloc or not parsed.hostname:
        raise TargetError("A target URL must include a host.")
    if "@" in parsed.netloc or "\\" in parsed.netloc:
        raise TargetError("Credentials in target URLs are not supported.")
    # Accessing .port validates malformed and out-of-range port values.
    _ = parsed.port
