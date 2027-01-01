"""Offline URL feature extraction (UCI 8 URL-only features + richer lexical cues)."""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qs, urlparse

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "tiny.cc",
    "rb.gy",
    "shorturl.at",
    "sho.rt.test",  # offline fixture mock shortener (RFC 2606)
}

SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "secure",
    "portal",
    "auth",
    "signin",
    "sign-in",
    "account",
    "update",
    "reset",
    "mfa",
    "password",
    "credential",
    "suspend",
    "confirm",
    "wallet",
    "banking",
    "kyc",
    "otp",
    "token",
    "session",
)

RISKY_TLDS = {
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "link",
    "work",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "buzz",
    "rest",
    "monster",
}

BENIGN_PATH_HINTS = (
    "checkin",
    "check-in",
    "menu",
    "map",
    "wifi",
    "wi-fi",
    "schedule",
    "agenda",
    "brochure",
    "badge",
    "docs",
    "help",
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _strip_test_tld(host: str) -> str:
    """Keep host intact for domain inspection; handle RFC 2606 .test cleanly."""
    return host.lower().strip(".")


def extract_uci_url_features(url: str) -> dict[str, int]:
    """Derive the 8 offline-computable UCI Phishing Websites features (-1 phishing, 0 suspicious, 1 legit)."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""

    # 1. having_IP_Address
    having_ip = -1 if _is_ip(host) else 1

    # 2. URL_Length (UCI rules: <54 legit, 54-75 suspicious, >75 phishing)
    length = len(url)
    url_len = 1 if length < 54 else (0 if length <= 75 else -1)

    # 3. Shortining_Service
    shortening = -1 if host in SHORTENER_DOMAINS or any(host.endswith(f".{d}") for d in SHORTENER_DOMAINS) else 1

    # 4. having_At_Symbol
    at_sym = -1 if "@" in url else 1

    # 5. double_slash_redirecting (any '//' after scheme at index > 6)
    ds_idx = url.rfind("//")
    double_slash = -1 if ds_idx > 7 else 1

    # 6. Prefix_Suffix ('-' in domain)
    prefix_suffix = -1 if "-" in host else 1

    # 7. having_Sub_Domain (count dots after stripping www.)
    norm_host = host[4:] if host.startswith("www.") else host
    dot_count = norm_host.count(".")
    if dot_count <= 1:
        subdomain = 1
    elif dot_count == 2:
        subdomain = 0
    else:
        subdomain = -1

    # 8. HTTPS_token ('https' embedded inside domain name)
    https_token = -1 if "https" in host or "http" in host else 1

    # Note: path check retained inside lexical features
    _ = path
    return {
        "having_IP_Address": having_ip,
        "URL_Length": url_len,
        "Shortining_Service": shortening,
        "having_At_Symbol": at_sym,
        "double_slash_redirecting": double_slash,
        "Prefix_Suffix": prefix_suffix,
        "having_Sub_Domain": subdomain,
        "HTTPS_token": https_token,
    }


def extract_lexical_features(url: str) -> dict:
    """Compute richer offline URL lexical signals with explainable indicator flags."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = _strip_test_tld(parsed.hostname or "")
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    full_low = url.lower()

    host_parts = [p for p in host.split(".") if p]
    tld = host_parts[-1] if host_parts else ""
    base_domain = host_parts[-2] if len(host_parts) >= 2 else host
    subdomain_count = max(0, len(host_parts) - 2)

    matched_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in host or kw in path or kw in query})
    host_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in host})
    benign_hints = sorted({h for h in BENIGN_PATH_HINTS if h in path})
    query_params = list(parse_qs(parsed.query).keys())

    is_shortener = host in SHORTENER_DOMAINS or any(host.endswith(f".{d}") for d in SHORTENER_DOMAINS)
    hyphen_count = host.count("-")
    digit_count_host = sum(ch.isdigit() for ch in host)
    entropy_host = round(shannon_entropy(base_domain), 3)
    entropy_url = round(shannon_entropy(url), 3)
    has_ip = _is_ip(host)
    has_at = "@" in url
    has_double_slash = url.rfind("//") > 7
    has_https_token_in_host = "https" in host or "http" in host
    has_risky_tld = tld in RISKY_TLDS
    has_session_param = any(k in ("session", "token", "sid", "auth", "redirect", "next") for k in query_params)
    # User-targeted subdomain or host pattern like "...-u032"
    has_target_id_pattern = bool(re.search(r"[-_/.]u\d{2,4}\b", full_low))

    return {
        "scheme": parsed.scheme.lower(),
        "host": host,
        "tld": tld,
        "url_length": len(url),
        "host_length": len(host),
        "path_depth": len([p for p in path.split("/") if p]),
        "subdomain_count": subdomain_count,
        "hyphen_count_host": hyphen_count,
        "digit_count_host": digit_count_host,
        "entropy_host": entropy_host,
        "entropy_url": entropy_url,
        "is_shortener": is_shortener,
        "has_ip": has_ip,
        "has_at_symbol": has_at,
        "has_double_slash_redirect": has_double_slash,
        "has_https_token_in_host": has_https_token_in_host,
        "has_risky_tld": has_risky_tld,
        "matched_keywords": matched_keywords,
        "host_keywords": host_keywords,
        "benign_hints": benign_hints,
        "query_params": query_params,
        "has_session_param": has_session_param,
        "has_target_id_pattern": has_target_id_pattern,
    }


def score_url_lexical(features: dict) -> tuple[float, list[str]]:
    """Compute an explainable lexical risk score in [0, 1] and matching reasons."""
    score = 0.0
    reasons: list[str] = []

    if features["has_ip"]:
        score += 0.35
        reasons.append("URL uses raw IP address instead of domain name")
    if features["has_at_symbol"]:
        score += 0.30
        reasons.append("URL contains '@' obfuscation symbol")
    if features["has_double_slash_redirect"]:
        score += 0.20
        reasons.append("URL contains secondary '//' redirect sequence")
    if features["has_https_token_in_host"]:
        score += 0.20
        reasons.append("Deceptive 'http/https' token embedded in hostname")
    if features["is_shortener"]:
        score += 0.22
        reasons.append(f"URL uses shortening service ({features['host']})")
    if features["has_risky_tld"]:
        score += 0.15
        reasons.append(f"Domain uses high-abuse TLD '.{features['tld']}'")

    host_kws = features["host_keywords"]
    all_kws = features["matched_keywords"]
    if len(host_kws) >= 2:
        score += 0.36
        reasons.append(f"Multiple credential/auth keywords in hostname: {', '.join(host_kws[:4])}")
    elif len(host_kws) == 1:
        score += 0.20
        reasons.append(f"Auth/security keyword in hostname: {host_kws[0]}")
    elif all_kws:
        score += min(0.18, 0.08 * len(all_kws))
        reasons.append(f"Suspicious URL path/query keywords: {', '.join(all_kws[:4])}")

    if features["hyphen_count_host"] >= 2:
        score += 0.18
        reasons.append(f"Multiple hyphens in hostname ({features['hyphen_count_host']})")
    elif features["hyphen_count_host"] == 1:
        score += 0.06
        reasons.append("Hyphenated hostname (lookalike pattern)")

    if features["has_session_param"]:
        score += 0.14
        reasons.append(f"Session/auth tracking parameter in query string ({', '.join(features['query_params'][:3])})")

    if features["has_target_id_pattern"]:
        score += 0.14
        reasons.append("URL encodes recipient/user identifier pattern (targeted lure)")

    if features["entropy_host"] >= 3.5:
        score += 0.12
        reasons.append(f"Elevated hostname character entropy ({features['entropy_host']})")

    if features["subdomain_count"] >= 3:
        score += 0.15
        reasons.append(f"Deeply nested subdomains ({features['subdomain_count']})")

    if features["url_length"] > 75:
        score += 0.10
        reasons.append(f"Long URL ({features['url_length']} chars)")

    if features["benign_hints"] and not host_kws:
        score = max(0.0, score - 0.12)

    return round(min(1.0, score), 4), reasons
