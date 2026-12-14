import re
import ipaddress
from urllib.parse import urlparse
from email.utils import parseaddr

URGENT_WORDS = [
    "urgent", "immediately", "act now",
    "account suspended", "limited time",
    "verify now", "expires today"
]

CREDENTIAL_WORDS = [
    "password", "login", "bank account",
    "credit card", "otp", "pin",
    "verify your account", "security code"
]

FINANCIAL_WORDS = [
    "payment", "refund", "transaction",
    "transfer money", "bank details"
]

REWARD_WORDS = [
    "you won", "winner", "congratulations",
    "free gift", "claim your reward", "lottery"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "shorturl.at"
]

DISPOSABLE_DOMAINS = [
    "tempmail.com", "mailinator.com",
    "guerrillamail.com"
]

SUSPICIOUS_TLDS = [
    ".top", ".xyz", ".click", ".work"
]


def analyze_email(email):

    text = email.lower()
    score = 0
    reasons = []
    urls = []

    def add_threat(name, points, details):
        nonlocal score

        score += points

        reasons.append({
            "type": name,
            "details": details
        })

    def check_keywords(words, points, name):

        found = [word for word in words if word in text]

        if found:
            add_threat(name, points, found)

    check_keywords(
        URGENT_WORDS, 15,
        "Urgent language detected"
    )

    check_keywords(
        CREDENTIAL_WORDS, 25,
        "Credential-related language detected"
    )

    check_keywords(
        FINANCIAL_WORDS, 15,
        "Financial keywords detected"
    )

    check_keywords(
        REWARD_WORDS, 15,
        "Reward or lottery language detected"
    )

    found_urls = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        email,
        re.IGNORECASE
    )

    for url in found_urls:

        url = url.rstrip(".,;!?)\"]")

        if url.startswith("www."):
            url = "http://" + url

        urls.append(url)

        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()

        if not hostname:
            continue

        if parsed.username or parsed.password:
            add_threat(
                "URL contains misleading user information",
                25,
                [hostname]
            )

        if hostname in SHORTENERS:
            add_threat(
                "URL shortener detected",
                15,
                [hostname]
            )

        try:
            ipaddress.ip_address(hostname)
            add_threat(
                "IP-based URL detected",
                25,
                [hostname]
            )
        except ValueError:
            pass

        if hostname.startswith("xn--") or ".xn--" in hostname:
            add_threat(
                "Internationalized domain detected",
                20,
                [hostname]
            )

        if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
            add_threat(
                "Unusual domain extension detected",
                15,
                [hostname]
            )

        if parsed.scheme == "http":
            add_threat(
                "Unencrypted HTTP link detected",
                5,
                [hostname]
            )

    sender_match = re.search(
        r'^from:\s*(.+)$',
        email,
        re.IGNORECASE | re.MULTILINE
    )

    reply_match = re.search(
        r'^reply-to:\s*(.+)$',
        email,
        re.IGNORECASE | re.MULTILINE
    )

    sender = ""
    reply_to = ""

    if sender_match:
        sender = parseaddr(sender_match.group(1))[1].lower()

    if reply_match:
        reply_to = parseaddr(reply_match.group(1))[1].lower()

    if sender:

        sender_domain = sender.split("@")[-1]

        if sender_domain in DISPOSABLE_DOMAINS:
            add_threat(
                "Disposable sender domain detected",
                20,
                [sender_domain]
            )

        if reply_to:
            reply_domain = reply_to.split("@")[-1]

            if sender_domain != reply_domain:
                add_threat(
                    "Sender and Reply-To domain mismatch",
                    25,
                    [sender_domain, reply_domain]
                )

    score = min(score, 100)

    if score >= 60:
        status = "PHISHING"
        recommendation = (
            "Do not click links or share personal information. "
            "Report this email to your security team."
        )

    elif score >= 30:
        status = "SUSPICIOUS"
        recommendation = (
            "Verify the sender through an independent channel "
            "before responding or clicking links."
        )

    else:
        status = "SAFE"
        recommendation = (
            "No major phishing indicators detected. "
            "Always verify unexpected requests."
        )

    return {
        "risk_score": score,
        "status": status,
        "reasons": reasons,
        "urls": urls,
        "sender": sender or "Not identified",
        "reply_to": reply_to or "Not identified",
        "recommendation": recommendation
    }