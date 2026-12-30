"""Classification of upstream stream responses.

Arena answers a streaming request in several unhelpful ways that look alike from the
handler's point of view: a 3xx redirect to another origin, a 429 with a ``Retry-After``
header, or a 403 whose body is an HTML challenge, a reCAPTCHA rejection, or a plain
gateway error. These helpers turn a response into those facts so the request handler can
decide what to do without parsing anything inline.
"""

from __future__ import annotations

import json

RECAPTCHA_FAILURE_MARKER = "recaptcha validation failed"
CLOUDFLARE_CHALLENGE_MARKERS = ("cf-chl", "cloudflare turnstile", "just a moment")


def is_redirect(status_code: int) -> bool:
    return 300 <= int(status_code or 0) < 400


def redirect_location(headers) -> str:
    """Return the Location header of a redirect response, tolerating odd header objects."""
    try:
        location = headers.get("location") or headers.get("Location") or ""
    except Exception:
        return ""
    return str(location).strip()


def detect_recaptcha_failure(body_text: str) -> bool:
    """Whether an upstream error body reports a reCAPTCHA validation failure.

    Arena reports it as ``{"error": "recaptcha validation failed"}`` on the JSON path,
    but HTML error pages and gateway bodies reach us as text, so both are checked.
    """
    text = str(body_text or "")
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = None
    if isinstance(parsed, dict) and parsed.get("error") == RECAPTCHA_FAILURE_MARKER:
        return True
    return RECAPTCHA_FAILURE_MARKER in text.lower()


def detect_cloudflare_challenge(body_text: str) -> bool:
    """Whether a 403 body looks like a Cloudflare browser challenge page."""
    text = str(body_text or "").lower()
    return any(marker in text for marker in CLOUDFLARE_CHALLENGE_MARKERS)
