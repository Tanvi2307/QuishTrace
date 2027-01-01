"""Explainable email content & sender phishing-cue scorer (English, Hindi & Marathi)."""
from __future__ import annotations

import re

# Weighted patterns: (label, regex, weight)
CONTENT_CUES: list[tuple[str, re.Pattern, float]] = [
    (
        "Urgency / expiration threat",
        re.compile(
            r"\b(urgent|immediately|expires?\s+in\s+\d+|within\s+\d+\s+hours?|action\s+required|"
            r"avoid\s+suspension|suspended\s+today|final\s+notice|act\s+now)\b|"
            r"(तुरंत|अंतिम\s+चेतावनी|खाता\s+बंद|तातडीने|खाते\s+बंद|अंतिम\s+सूचना)",
            re.IGNORECASE,
        ),
        0.24,
    ),
    (
        "Credential / re-authentication request",
        re.compile(
            r"\b(re-?authenticate|verify\s+your\s+(identity|account)|reset\s+your\s+(password|mfa)|"
            r"confirm\s+your\s+(password|credentials|login)|sign\s+in\s+to\s+keep|"
            r"mailbox\s+storage\s+is\s+full|password\s+expir)\b|"
            r"(पासवर्ड\s+रीसेट|पहचान\s+सत्यापित|पुन्हा\s+लॉगिन|ओळख\s+पटवा|पडताळणी)",
            re.IGNORECASE,
        ),
        0.30,
    ),
    (
        "QR-code lure directive",
        re.compile(
            r"\b(scan\s+the\s+qr\s+code\s+(below\s+)?(with\s+your\s+phone\s+)?to\s+"
            r"(verify|continue|unlock|restore|upgrade|authenticate|reset|confirm))\b|"
            r"(QR\s*कोड\s*स्कैन|क्यूआर\s*कोड\s*स्कॅन)",
            re.IGNORECASE,
        ),
        0.22,
    ),
    (
        "Authority impersonation cue",
        re.compile(
            r"\b(it\s+security|hr\s+payroll|security\s+team|helpdesk|admin\s+team|all\s+employees\s+must|"
            r"compliance\s+mandatory)\b",
            re.IGNORECASE,
        ),
        0.12,
    ),
    (
        "Financial / KYC pressure lure",
        re.compile(
            r"\b(kyc\s+(update|pending|expired)|bank\s+account\s+(blocked|frozen)|upi\s+pin|"
            r"refund\s+pending|invoice\s+overdue)\b|"
            r"(केवायसी|बैंक\s+खाता|बँक\s+खाते)",
            re.IGNORECASE,
        ),
        0.26,
    ),
]

SENDER_SUSPICIOUS_RE = re.compile(
    r"(secure[-_]alerts?|corp[-_]notice|verify[-_]|support[-_]portal|login[-_]|auth[-_]|payroll[-_])",
    re.IGNORECASE,
)

BENIGN_CONTEXT_RE = re.compile(
    r"\b(workshop\s+seat|registration\s+confirmed|check\s+in\s+at\s+the\s+desk|cafeteria\s+menu|"
    r"event\s+pass|campus\s+events|parking\s+pass|conference\s+badge|meeting\s+room)\b",
    re.IGNORECASE,
)


def score_email_content(subject: str, body: str, sender: str = "") -> tuple[float, list[str]]:
    """Return an explainable content risk score in [0, 1] and triggered cues."""
    combined = f"{subject or ''}\n{body or ''}"
    score = 0.0
    reasons: list[str] = []

    for label, pattern, weight in CONTENT_CUES:
        match = pattern.search(combined)
        if match:
            score += weight
            snippet = match.group(0).strip()
            reasons.append(f"{label} (matched '{snippet[:48]}')")

    if sender and SENDER_SUSPICIOUS_RE.search(sender):
        score += 0.14
        reasons.append(f"Suspicious sender pattern: {sender}")

    if BENIGN_CONTEXT_RE.search(combined) and score < 0.25:
        score = max(0.0, score - 0.10)

    return round(min(1.0, score), 4), reasons
