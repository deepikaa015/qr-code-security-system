import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "secure", "update", "bank", "account",
    "password", "signin", "wallet", "kyc", "free", "bonus",
    "gift", "prize", "urgent", "confirm", "refund", "support"
}

HIGH_RISK_TLDS = {
    ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf",
    ".ga", ".zip", ".mov", ".rest", ".icu", ".vip", ".loan"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"
}

IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _extract_host(domain_or_url: str) -> str:
    value = domain_or_url.strip().lower()
    if not value:
        return ""
    if "://" not in value:
        value = f"http://{value}"
    parsed = urlparse(value)
    return parsed.hostname or ""


def _estimate_domain_risk(host: str, full_input: str) -> tuple[int, list[str]]:
    score = 0
    labels: list[str] = []

    if not host:
        return 100, ["invalid_domain"]

    # 1. Raw IP address instead of a domain name
    if IP_PATTERN.match(host):
        score += 45
        labels.append("ip_address_host")

    # 2. Known URL shortener (hides final destination)
    if host in URL_SHORTENERS:
        score += 30
        labels.append("url_shortener")

    # 3. High-risk / commonly abused TLD heuristic
    for tld in HIGH_RISK_TLDS:
        if host.endswith(tld):
            score += 25
            labels.append("high_risk_tld")
            break

    # 4. Suspicious phishing keywords in domain or URL
    lower_input = full_input.lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_input]
    if matched_keywords:
        keyword_points = min(30, len(matched_keywords) * 10)
        score += keyword_points
        labels.append("phishing_keywords")

    # 5. Excessive subdomains (e.g., a.b.c.d.example.com)
    parts = host.split(".")
    if len(parts) >= 4:
        score += 15
        labels.append("excessive_subdomains")

    # 6. Unusual characters / excessive hyphens / very long host
    if host.count("-") >= 3:
        score += 15
        labels.append("excessive_hyphens")
    if len(host) > 40:
        score += 10
        labels.append("long_domain_name")
    if "@" in full_input:
        score += 30
        labels.append("at_symbol_redirect")
    if host.startswith("xn--") or ".xn--" in host:
        score += 25
        labels.append("punycode_homograph")

    # Clamp score between 0 and 100
    score = max(0, min(100, score))

    if not labels:
        labels.append("clean")

    return score, labels


def classify_domain(domain_or_url: str) -> dict:
    """
    Classify a domain or URL using lightweight heuristic & scoring rules.

    Returns:
        {
            "is_suspicious": bool,
            "labels": list[str],
            "domain_risk_score": int  # 0 to 100
        }
    """
    host = _extract_host(domain_or_url)
    score, labels = _estimate_domain_risk(host, domain_or_url)
    is_suspicious = score >= 40

    return {
        "is_suspicious": is_suspicious,
        "labels": labels,
        "domain_risk_score": int(score),
    }
