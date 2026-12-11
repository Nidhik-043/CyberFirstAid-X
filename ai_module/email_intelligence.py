import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from pathlib import PurePath
from urllib.parse import urlsplit


MAX_EMAIL_LENGTH = 200_000

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".js",
    ".vbs", ".ps1", ".msi", ".lnk", ".hta"
}

SUSPICIOUS_PHRASES = (
    "verify your account",
    "urgent action required",
    "confirm your password",
    "account suspended",
    "claim your prize",
    "payment required",
    "share your otp",
    "reset your password",
)


def analyze_email(raw_email: str) -> dict:
    if not isinstance(raw_email, str):
        raise ValueError("Email must be text.")

    if not raw_email.strip():
        raise ValueError("Email cannot be empty.")

    if len(raw_email) > MAX_EMAIL_LENGTH:
        raise ValueError("Email exceeds the permitted size.")

    message = Parser(policy=policy.default).parsestr(raw_email)

    sender = parseaddr(str(message.get("From", "")))[1]
    reply_to = parseaddr(str(message.get("Reply-To", "")))[1]
    subject = str(message.get("Subject", ""))

    indicators = []
    score = 0
    attachments = []
    body_parts = []

    def add_indicator(code, explanation, weight):
        nonlocal score
        indicators.append({
            "code": code,
            "explanation": explanation,
            "weight": weight,
        })
        score += weight

    if not sender or "@" not in sender:
        add_indicator(
            "missing_sender",
            "Sender information is missing or invalid.",
            15,
        )

    if sender and reply_to:
        sender_domain = sender.rsplit("@", 1)[-1].lower()
        reply_domain = reply_to.rsplit("@", 1)[-1].lower()

        if sender_domain != reply_domain:
            add_indicator(
                "reply_to_mismatch",
                "Sender and reply-to domains differ.",
                20,
            )

    for part in message.walk():
        if part.is_multipart():
            continue

        filename = part.get_filename()

        if filename:
            filename = str(filename)[:255]
            extension = PurePath(filename).suffix.lower()

            attachments.append({
                "filename": filename,
                "extension": extension,
                "suspicious_extension":
                    extension in SUSPICIOUS_EXTENSIONS,
            })

            if extension in SUSPICIOUS_EXTENSIONS:
                add_indicator(
                    "suspicious_attachment",
                    "Attachment has a potentially dangerous extension.",
                    30,
                )

        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                content = part.get_content()
                if isinstance(content, str):
                    body_parts.append(content)
            except (LookupError, UnicodeError, ValueError):
                continue

    body = "\n".join(body_parts)
    combined = (subject + "\n" + body).lower()

    for phrase in SUSPICIOUS_PHRASES:
        if phrase in combined:
            add_indicator(
                "social_engineering",
                "Potential phishing phrase: " + phrase,
                10,
            )

    urls = list(dict.fromkeys(
        re.findall(r'https?://[^\s<>"\']+', body, re.I)
    ))[:100]

    links = []

    for url in urls:
        try:
            parsed = urlsplit(url)
            hostname = parsed.hostname or ""
        except ValueError:
            continue

        links.append({
            "url": url,
            "hostname": hostname,
            "visited": False,
        })

        if parsed.scheme.lower() == "http":
            add_indicator(
                "unencrypted_link",
                "Email contains an unencrypted HTTP link.",
                5,
            )

        if parsed.username or parsed.password:
            add_indicator(
                "misleading_url",
                "URL contains embedded user information.",
                20,
            )

    score = min(score, 100)

    if score >= 70:
        severity = "high"
    elif score >= 30:
        severity = "medium"
    else:
        severity = "low"

    return {
        "module": "email_intelligence",
        "threat_type": "email_phishing",
        "risk_score": score,
        "severity": severity,
        "sender": sender,
        "reply_to": reply_to,
        "subject": subject,
        "indicators": indicators,
        "links": links,
        "attachments": attachments,
        "simulated": False,
        "network_access": False,
        "analysis_method": "static_heuristic",
        "limitations": [
            "Risk score is heuristic, not a validated probability.",
            "Sender authenticity is not independently verified.",
            "Links are not visited.",
            "Attachments are not executed or scanned for malware.",
            "Low risk does not guarantee email safety.",
        ],
    }
