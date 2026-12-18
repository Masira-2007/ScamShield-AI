"""Offline URL structure checks. This module never performs network requests."""

import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit


URL_PATTERN = re.compile(r"\b(?:https?://|www\.)[^\s<>\"{}|\\]+", re.IGNORECASE)
SHORTENER_HOSTS = {
    "bit.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "t.co",
    "tiny.cc",
    "tinyurl.com",
}
SUSPICIOUS_TLDS = {".click", ".gq", ".tk", ".top", ".work", ".xyz", ".zip"}
BRAND_WORDS = {"amazon", "apple", "google", "microsoft", "netflix", "paypal"}
RISKY_PATH_WORDS = {
    "confirm",
    "login",
    "password",
    "recover",
    "signin",
    "verify",
}
RISKY_QUERY_NAMES = {
    "continue",
    "next",
    "redirect",
    "redirect_url",
    "return",
    "target",
    "url",
}


def extract_urls(text: str) -> list[str]:
    """Extract explicit HTTP(S) or www links from a message."""
    return [match.rstrip(".,!?;:)]}") for match in URL_PATTERN.findall(text)][:10]


def _warning(
    code: str,
    points: int,
    severity: str,
    english: str,
    hindi: str,
    language: str,
) -> dict:
    return {
        "code": code,
        "severity": severity,
        "message": hindi if language == "hi" else english,
        "points": points,
    }


def inspect_url(value: str, language: str = "en") -> tuple[int, list[dict]]:
    """Return a structural risk score and explainable warnings for one URL."""
    raw = value.strip().rstrip(".,!?;:)]}")
    if not raw or any(character.isspace() or ord(character) < 32 for character in raw):
        raise ValueError("URL is empty or contains whitespace/control characters.")

    candidate = raw
    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError as error:
        raise ValueError("URL has an invalid host or port.") from error

    if scheme not in {"http", "https"} or not parsed.netloc or not host:
        raise ValueError("URL must use http or https and include a host.")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("URL port is outside the valid range.")

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("URL host is not valid.") from error

    signals: list[dict] = []
    if parsed.username is not None or parsed.password is not None:
        signals.append(
            _warning(
                "embedded_credentials",
                35,
                "HIGH",
                "URL contains embedded user information",
                "URL में उपयोगकर्ता की जानकारी शामिल है",
                language,
            )
        )

    try:
        ipaddress.ip_address(host)
        signals.append(
            _warning(
                "ip_address_host",
                32,
                "HIGH",
                "URL uses a direct IP address as its host",
                "URL में डोमेन के बजाय सीधा IP पता है",
                language,
            )
        )
    except ValueError:
        pass

    if "xn--" in ascii_host:
        signals.append(
            _warning(
                "punycode_host",
                30,
                "HIGH",
                "URL uses an encoded internationalized domain",
                "URL में एन्कोड किया हुआ अंतरराष्ट्रीय डोमेन है",
                language,
            )
        )

    if scheme != "https":
        signals.append(
            _warning(
                "no_https",
                15,
                "MEDIUM",
                "URL does not use HTTPS",
                "URL HTTPS का उपयोग नहीं करता",
                language,
            )
        )

    if host in SHORTENER_HOSTS:
        signals.append(
            _warning(
                "shortened_url",
                20,
                "MEDIUM",
                "URL uses a public link-shortening service",
                "URL सार्वजनिक लिंक छोटा करने वाली सेवा का उपयोग करता है",
                language,
            )
        )

    labels = host.split(".")
    registered_label = labels[-2] if len(labels) >= 2 else host
    if any(brand in host and brand not in registered_label for brand in BRAND_WORDS):
        signals.append(
            _warning(
                "lookalike_brand_domain",
                35,
                "HIGH",
                "A familiar brand name appears outside its main domain",
                "परिचित ब्रांड का नाम उसके मुख्य डोमेन के बाहर दिखाई देता है",
                language,
            )
        )

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        signals.append(
            _warning(
                "uncommon_tld",
                14,
                "MEDIUM",
                "URL uses a less common top-level domain",
                "URL कम प्रचलित शीर्ष-स्तरीय डोमेन का उपयोग करता है",
                language,
            )
        )

    path = parsed.path.lower()
    if any(word in path for word in RISKY_PATH_WORDS):
        signals.append(
            _warning(
                "credential_path",
                18,
                "MEDIUM",
                "URL path contains a sign-in or verification term",
                "URL पथ में साइन-इन या सत्यापन शब्द है",
                language,
            )
        )

    query_names = {
        name.lower()
        for name, _value in parse_qsl(parsed.query, keep_blank_values=True)
    }
    if query_names & RISKY_QUERY_NAMES:
        signals.append(
            _warning(
                "redirect_parameter",
                20,
                "MEDIUM",
                "URL contains a redirect-style parameter",
                "URL में रीडायरेक्ट करने वाला पैरामीटर है",
                language,
            )
        )

    if len(labels) >= 5:
        signals.append(
            _warning(
                "many_subdomains",
                14,
                "LOW",
                "URL contains several subdomain levels",
                "URL में कई सबडोमेन स्तर हैं",
                language,
            )
        )

    score = min(100, sum(signal["points"] for signal in signals))
    return score, signals
