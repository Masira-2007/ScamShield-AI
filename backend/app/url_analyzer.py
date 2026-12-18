"""Offline URL feature checks. Submitted URLs are never fetched."""

import ipaddress
import re
from urllib.parse import urlsplit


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
SUSPICIOUS_TLDS = {".click", ".gq", ".mov", ".top", ".work", ".zip"}
BRAND_WORDS = {"amazon", "apple", "google", "microsoft", "netflix", "paypal"}
RISKY_PATH_WORDS = {
    "confirm",
    "login",
    "password",
    "recover",
    "signin",
    "verify",
}


def extract_urls(text: str) -> list[str]:
    """Extract explicit HTTP(S) or www links from a message."""
    return [match.rstrip(".,!?;:)]}") for match in URL_PATTERN.findall(text)][:10]


def _signal(code: str, label: str, severity: str) -> dict[str, str]:
    return {"code": code, "label": label, "severity": severity}


def inspect_url(value: str) -> tuple[int, list[dict[str, str]]]:
    """Score structural URL indicators without opening the address."""
    raw = value.strip().rstrip(".,!?;:)]}")
    if not raw:
        return 0, []

    candidate = raw
    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate
    elif "://" not in candidate:
        candidate = "http://" + candidate

    parsed = urlsplit(candidate)
    signals: list[dict[str, str]] = []
    points = 0
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = host

    if scheme not in {"http", "https"} or not host:
        signals.append(_signal("invalid_url_structure", "Unusual or incomplete URL structure", "high"))
        points += 40
        return points, signals

    if parsed.username is not None or parsed.password is not None:
        signals.append(_signal("embedded_credentials", "URL contains embedded user information", "high"))
        points += 35

    try:
        ipaddress.ip_address(host)
        signals.append(_signal("ip_address_host", "URL uses a direct IP address as its host", "high"))
        points += 35
    except ValueError:
        pass

    if "xn--" in ascii_host:
        signals.append(_signal("punycode_host", "URL uses an encoded internationalized domain", "high"))
        points += 30

    if scheme != "https":
        signals.append(_signal("no_https", "URL does not use HTTPS", "medium"))
        points += 15

    if host in SHORTENER_HOSTS:
        signals.append(_signal("shortened_url", "URL uses a public link-shortening service", "medium"))
        points += 20

    registered_label = host.split(".")[-2] if len(host.split(".")) >= 2 else host
    if any(brand in host and brand not in registered_label for brand in BRAND_WORDS):
        signals.append(_signal("brand_in_subdomain_or_path", "URL places a familiar brand name outside its main domain", "high"))
        points += 30

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        signals.append(_signal("uncommon_tld", "URL uses an uncommon top-level domain", "medium"))
        points += 15

    path_and_query = f"{parsed.path} {parsed.query}".lower()
    if any(word in path_and_query for word in RISKY_PATH_WORDS):
        signals.append(_signal("credential_path", "URL path contains a sign-in or verification term", "medium"))
        points += 18

    labels = host.split(".")
    if len(labels) >= 5:
        signals.append(_signal("many_subdomains", "URL contains several subdomain levels", "low"))
        points += 10

    # Any observed structural warning should be surfaced as at least suspicious.
    return min(100, max(points, 35 if signals else 0)), signals


def inspect_urls_in_text(text: str) -> tuple[int, list[dict[str, str]]]:
    """Inspect links found in a message and retain the highest URL risk."""
    found = extract_urls(text)
    if not found:
        return 0, []

    results = [inspect_url(url) for url in found]
    highest_risk = max(score for score, _signals in results)
    combined_signals: list[dict[str, str]] = []
    seen_codes: set[str] = set()
    for _score, signals in results:
        for signal in signals:
            if signal["code"] not in seen_codes:
                combined_signals.append(signal)
                seen_codes.add(signal["code"])
    return highest_risk, combined_signals
