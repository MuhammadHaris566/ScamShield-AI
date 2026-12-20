import os
import requests
import re
import ipaddress
from urllib.parse import urlparse
from analysis import analyze_message

def extract_urls(text):

    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(pattern, text)

    urls = [
        url.rstrip(".,;!?)]}")
        for url in urls
    ]

    return list(dict.fromkeys(urls))

message = """
Please review the information at
https://example.com
"""

import ipaddress

def analyze_url_structure(url):

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    if parsed.scheme not in ("http", "https") or not domain:
        raise ValueError("Invalid HTTP or HTTPS URL.")

    warnings = []

    if parsed.scheme != "https":
        warnings.append("URL does not use HTTPS.")

    if len(url) > 150:
        warnings.append("Unusually long URL.")

    if domain.count(".") > 3:
        warnings.append("Multiple domain levels.")

    if "xn--" in domain:
        warnings.append("Internationalized domain requires review.")

    if parsed.username or parsed.password:
        warnings.append("URL contains embedded user information.")

    try:
        ipaddress.ip_address(domain)
        warnings.append("URL uses an IP address instead of a domain.")
    except ValueError:
        pass

    return {
        "url": url,
        "domain": domain,
        "https": parsed.scheme == "https",
        "warning_signs": warnings
    }

def check_url_reputation(url):
    key = os.getenv("SAFE_BROWSING_API_KEY")
    parsed = urlparse(url)
    if not key or parsed.query or parsed.fragment or parsed.username or parsed.password:
        return {"status": "UNKNOWN", "threat_types": [], "source": "Google Safe Browsing", "error": "Missing key or potentially sensitive URL; reputation check skipped."}


    endpoint = (
        "https://safebrowsing.googleapis.com"
        "/v4/threatMatches:find"
    )

    payload = {
        "client": {
            "clientId": "scamshield-ai",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }

    try:
        response = requests.post(
            endpoint,
            params={"key": key},
            json=payload,
            timeout=15
        )

        response.raise_for_status()

        data = response.json()
        matches = data.get("matches", [])

        return {
            "status": (
                "THREAT_DETECTED"
                if matches
                else "NO_KNOWN_THREAT"
            ),
            "threat_types": list({
                match["threatType"]
                for match in matches
            }),
            "source": "Google Safe Browsing"
        }

    except (requests.RequestException, ValueError):
        return {
            "status": "UNKNOWN",
            "threat_types": [],
            "source": "Google Safe Browsing",
            "error": "Reputation service unavailable."
        }

def verify_url(url):

    structure = analyze_url_structure(url)
    reputation = check_url_reputation(url)

    if reputation["status"] == "THREAT_DETECTED":
        risk = "HIGH"

    elif structure["warning_signs"]:
        risk = "MEDIUM"

    elif reputation["status"] == "UNKNOWN":
        risk = "UNKNOWN"

    else:
        risk = "LOW"

    return {
        "url": url,
        "domain": structure["domain"],
        "risk_level": risk,
        "structural_analysis": structure,
        "reputation_check": reputation,
        "disclaimer": (
            "No known threat does not guarantee safety."
        )
    }

def analyze_message_with_urls(message):

    text_analysis = analyze_message(message)

    urls = extract_urls(message)

    url_results = []

    for url in urls[:5]:

        try:
            url_results.append(verify_url(url))

        except ValueError:
            url_results.append({
                "url": url,
                "risk_level": "UNKNOWN",
                "error": "Invalid URL."
            })

    return {
        "text_analysis": text_analysis,
        "detected_urls": urls,
        "url_verification": url_results
    }

message = """
You have received an unexpected prize notification.
Visit https://example.com for more information.
"""

result = analyze_message_with_urls(message)
