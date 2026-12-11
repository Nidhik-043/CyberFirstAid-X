import ipaddress
import re
from urllib.parse import urlsplit


MAX_URL_LENGTH = 8192

SUSPICIOUS_WORDS = {
    "verify", "login", "password", "secure",
    "account", "update", "wallet", "reward",
    "urgent", "confirm", "signin"
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "ow.ly"
}


def analyze_url(url: str) -> dict:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    url = url.strip()

    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL exceeds the permitted length.")

    if any(char.isspace() or ord(char) < 32 for char in url):
        raise ValueError("URL contains prohibited characters.")

    if "\\" in url:
        raise ValueError("URL contains ambiguous backslashes.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL format.") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not hostname:
        raise ValueError("URL must contain a hostname.")

    hostname = hostname.lower().rstrip(".")

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid hostname.") from exc

        labels = ascii_hostname.split(".")

        if len(ascii_hostname) > 253 or any(
            not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label,
                re.I,
            )
            for label in labels
        ):
            raise ValueError("Invalid hostname.")
    else:
        ascii_hostname = hostname

    indicators = []
    score = 0

    def add_indicator(code, explanation, weight):
        nonlocal score
        indicators.append({
            "code": code,
            "explanation": explanation,
            "weight": weight,
        })
        score += weight

    if parsed.scheme.lower() == "http":
        add_indicator(
            "unencrypted_http",
            "URL does not use HTTPS.",
            10,
        )

    if is_ip:
        add_indicator(
            "ip_address_hostname",
            "URL uses an IP address instead of a domain.",
            20,
        )

    if parsed.username is not None or parsed.password is not None:
        add_indicator(
            "embedded_user_information",
            "URL contains user information that may obscure its destination.",
            30,
        )

    if any(label.startswith("xn--") for label in ascii_hostname.split(".")):
        add_indicator(
            "internationalized_hostname",
            "Internationalized domain requires additional visual verification.",
            10,
        )

    if not is_ip and hostname.count(".") >= 4:
        add_indicator(
            "multiple_subdomains",
            "Hostname contains multiple nested labels.",
            10,
        )

    if hostname in SHORTENER_DOMAINS:
        add_indicator(
            "shortened_url",
            "URL shortening service may conceal the final destination.",
            15,
        )

    if len(url) > 150:
        add_indicator(
            "long_url",
            "Unusually long URL requires additional inspection.",
            10,
        )

    if len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 3:
        add_indicator(
            "encoded_characters",
            "URL contains multiple percent-encoded characters.",
            10,
        )

    words = set(re.findall(
        r"[a-z]+",
        (hostname + " " + parsed.path).lower()
    ))

    matched_words = sorted(words & SUSPICIOUS_WORDS)

    if matched_words:
        add_indicator(
            "suspicious_keywords",
            "Potential social engineering terms: "
            + ", ".join(matched_words),
            min(len(matched_words) * 5, 20),
        )

    if port is not None and port not in {80, 443}:
        add_indicator(
            "unusual_port",
            "URL uses a nonstandard web port.",
            10,
        )

    score = min(score, 100)

    if score >= 70:
        severity = "high"
    elif score >= 30:
        severity = "medium"
    else:
        severity = "low"

    return {
        "module": "url_intelligence",
        "threat_type": "url_phishing",
        "hostname": hostname,
        "scheme": parsed.scheme.lower(),
        "risk_score": score,
        "severity": severity,
        "indicators": indicators,
        "analysis_method": "static_heuristic",
        "visited": False,
        "network_access": False,
        "simulated": False,
        "limitations": [
            "Risk score is heuristic, not a validated probability.",
            "Website content is not inspected.",
            "Redirect destinations are not resolved.",
            "Domain ownership and reputation are not verified.",
            "HTTPS does not guarantee website safety.",
            "Low risk does not guarantee URL safety.",
        ],
    }
