from __future__ import annotations

import base64
import re
from urllib.parse import unquote, urlparse

MAX_PAYLOAD_LENGTH = 2048
SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
}


def _has_suspicious_encoding(payload: str) -> bool:
    decoded_once = unquote(payload)
    if decoded_once != payload and ("%" in decoded_once or re.search(r"\\x[0-9a-fA-F]{2}", decoded_once)):
        return True
    if re.search(r"(?:%[0-9a-fA-F]{2}){3,}", payload):
        return True
    compact = re.sub(r"\s+", "", payload)
    if len(compact) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        try:
            padded = compact + "=" * (-len(compact) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            if raw and sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / len(raw) < 0.7:
                return True
        except Exception:
            pass
    return False


def validate_qr_payload(payload: str) -> dict:
    """Validate QR payload format and flag basic tampering, encoding, or URL risks."""
    flags: list[str] = []
    score = 100

    if not isinstance(payload, str) or not payload.strip():
        return {"is_valid": False, "flags": ["empty_or_non_string_payload"], "qr_score": 0}

    text = payload.strip()

    if "\x00" in payload or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", payload):
        flags.append("control_chars_detected")
        score -= 35

    if len(text) > MAX_PAYLOAD_LENGTH:
        flags.append("payload_too_long")
        score -= 25

    if _has_suspicious_encoding(text):
        flags.append("suspicious_encoding")
        score -= 20

    lowered = text.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:", "file:")):
        flags.append("dangerous_scheme")
        score -= 50
    elif "://" in text or lowered.startswith("www."):
        candidate = f"https://{text}" if lowered.startswith("www.") else text
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()

        if parsed.scheme == "http":
            flags.append("insecure_http")
            score -= 20
        elif parsed.scheme and parsed.scheme != "https":
            flags.append("non_https_scheme")
            score -= 15

        if "@" in parsed.netloc:
            flags.append("userinfo_redirect_tamper")
            score -= 30

        if host in SHORTENER_HOSTS:
            flags.append("url_shortener_redirect")
            score -= 15

        query_lower = parsed.query.lower()
        if any(k in query_lower for k in ("redirect=", "url=", "next=", "return=", "dest=", "target=")):
            flags.append("open_redirect_param")
            score -= 20

    qr_score = max(0, min(100, score))
    is_valid = (
        "empty_or_non_string_payload" not in flags
        and "dangerous_scheme" not in flags
        and qr_score >= 40
    )
    return {"is_valid": is_valid, "flags": flags, "qr_score": qr_score}
