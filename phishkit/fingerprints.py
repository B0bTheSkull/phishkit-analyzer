"""Known phishing-kit fingerprints.

Each fingerprint is a substring or regex pattern that's been observed in
publicly documented phishing kits (16shop, Storm-1567, BulletProofLink, etc).
A match is a strong indicator that the page came from a kit rather than a
hand-written one-off.

References:
- https://www.zscaler.com/blogs/security-research (16shop reports)
- https://www.microsoft.com/security/blog/ (Storm-1567 and BulletProofLink writeups)
"""

import re

# (name, pattern, severity_weight, source_note)
KIT_FINGERPRINTS = [
    ("16shop_marker", re.compile(r"16shop", re.IGNORECASE), 50, "16shop kit string"),
    (
        "16shop_path",
        re.compile(r"/admin/(?:vendor|setting|panel)\.php", re.IGNORECASE),
        25,
        "16shop common admin path",
    ),
    (
        "antibot_marker",
        re.compile(r"function\s+antibot|var\s+antibot\s*=", re.IGNORECASE),
        30,
        "anti-bot function commonly bundled with kits",
    ),
    (
        "blocked_country_check",
        re.compile(r"(?:blocked_countries|blocked_country|allowed_countries)\s*[:=]"),
        20,
        "geo-blocking config string used to evade researchers",
    ),
    (
        "telegram_exfil",
        re.compile(r"api\.telegram\.org/bot[0-9A-Za-z:_-]+/sendMessage"),
        45,
        "Telegram bot used for credential exfiltration",
    ),
    (
        "discord_webhook",
        re.compile(r"discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"),
        45,
        "Discord webhook used for credential exfiltration",
    ),
    (
        "obfuscated_eval",
        re.compile(r"eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)"),
        25,
        "eval() of decoded payload — typical kit obfuscation",
    ),
    (
        "credential_post_php",
        re.compile(
            r'<form[^>]+action\s*=\s*["\'][^"\']*\.php["\'][^>]*method\s*=\s*["\']post',
            re.IGNORECASE,
        ),
        15,
        "form POSTing to a .php endpoint — common kit pattern",
    ),
    (
        "redirect_to_legit",
        re.compile(
            r"window\.location\.(?:href|replace)\s*=\s*['\"]https?://(?:www\.)?(?:google|microsoft|apple|paypal)\.com",
            re.IGNORECASE,
        ),
        15,
        "redirect to legit brand domain after capture",
    ),
]
