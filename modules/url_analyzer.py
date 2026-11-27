import re
import ipaddress
from urllib.parse import urlparse

from modules.risk_engine import calculate_risk, get_risk_recommendations


def normalize_url(url):
    url = str(url).strip()

    if not url:
        return ""

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    return url


def get_url_category(domain):
    domain = domain.lower()

    categories = {
        "Video / Entertainment": [
            "youtube.com", "youtu.be", "netflix.com", "hotstar.com",
            "spotify.com"
        ],
        "Social Media": [
            "instagram.com", "facebook.com", "tiktok.com",
            "x.com", "twitter.com", "snapchat.com", "linkedin.com"
        ],
        "Shopping / E-commerce": [
            "amazon.in", "amazon.com", "flipkart.com", "meesho.com",
            "ebay.com", "myntra.com"
        ],
        "Banking / Finance": [
            "bank", "banking", "finance", "paypal.com",
            "paytm.com", "phonepe.com", "googlepay.com"
        ],
        "Education": [
            "edu", "coursera.org", "udemy.com"
        ],
        "News / Information": [
            "bbc.com", "bbc.co.uk", "reuters.com",
            "cnn.com", "ndtv.com"
        ]
    }

    for category, domains in categories.items():
        for item in domains:
            if domain == item or domain.endswith("." + item):
                return category

    if any(ext in domain for ext in [".gov", ".gov.in"]):
        return "Government"

    return "Unknown / Other"


def is_ip_address(domain):
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def analyze_url(url):
    original_url = str(url).strip()

    if not original_url:
        return {
            "classification": "Unknown",
            "url": "",
            "domain": "",
            "category": "Unknown / Other",
            "risk": {
                "score": None,
                "level": "Unknown",
                "reasons": [],
                "status": "No URL provided"
            },
            "indicators": [],
            "recommendations": [
                "Enter a URL to analyze."
            ],
            "technical_details": {}
        }

    normalized = normalize_url(original_url)

    try:
        parsed = urlparse(normalized)
        domain = (parsed.hostname or "").lower()
    except Exception:
        return {
            "classification": "Invalid URL",
            "url": original_url,
            "domain": "",
            "category": "Unknown / Other",
            "risk": {
                "score": None,
                "level": "Unknown",
                "reasons": [],
                "status": "URL parsing failed"
            },
            "indicators": [],
            "recommendations": [
                "Check the URL format and try again."
            ],
            "technical_details": {}
        }

    if not domain or parsed.scheme not in ("http", "https"):
        return {
            "classification": "Invalid or Unsupported URL",
            "url": original_url,
            "domain": domain,
            "category": "Unknown / Other",
            "risk": {
                "score": None,
                "level": "Unknown",
                "reasons": [],
                "status": "Unsupported URL format"
            },
            "indicators": [],
            "recommendations": [
                "Enter a valid HTTP or HTTPS website URL."
            ],
            "technical_details": {}
        }

    category = get_url_category(domain)
    indicators = []
    evidence = []

    def add_indicator(name, description, weight):
        indicators.append({
            "name": name,
            "description": description,
            "weight": weight
        })
        evidence.append({
            "weight": weight,
            "reason": description
        })

    # HTTPS check
    if parsed.scheme.lower() != "https":
        add_indicator(
            "Unencrypted HTTP",
            "The URL uses HTTP instead of HTTPS. Data protection during transit is not assured.",
            15
        )

    # IP address used instead of a domain
    if is_ip_address(domain):
        add_indicator(
            "IP Address URL",
            "The URL uses an IP address instead of a regular domain name.",
            30
        )

    # URL length
    if len(original_url) > 150:
        add_indicator(
            "Long URL",
            "The URL is unusually long and may require careful inspection.",
            15
        )

    # Suspicious characters
    if "@" in parsed.netloc:
        add_indicator(
            "At-Symbol in Address",
            "The address contains an @ symbol which can obscure the actual destination.",
            35
        )

    # Punycode / international domain encoding
    if "xn--" in domain:
        add_indicator(
            "Encoded Domain",
            "The domain contains Punycode encoding. Check carefully for lookalike characters.",
            25
        )

    # Excessive subdomains
    if len(domain.split(".")) >= 5:
        add_indicator(
            "Many Subdomains",
            "The domain contains multiple subdomain levels.",
            15
        )

    # Shortened URLs
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl",
        "ow.ly", "is.gd", "cutt.ly", "shorturl.at"
    ]

    if any(domain == item or domain.endswith("." + item) for item in shorteners):
        add_indicator(
            "URL Shortener",
            "The URL uses a shortening service, so the final destination is not visible here.",
            20
        )

    # Potentially suspicious words in URL
    suspicious_words = [
        "login", "verify", "verification", "password",
        "secure", "account", "update", "banking",
        "wallet", "signin", "confirm", "suspended"
    ]

    found_words = [
        word for word in suspicious_words
        if word in (domain + parsed.path + parsed.query).lower()
    ]

    if found_words:
        add_indicator(
            "Sensitive URL Keywords",
            "The URL contains sensitive-action keywords: "
            + ", ".join(found_words),
            15
        )

    # Risk assessment
    risk = calculate_risk(evidence)

    if risk["level"] == "High":
        classification = "High Risk - Suspicious URL"
    elif risk["level"] == "Medium":
        classification = "Potentially Suspicious URL"
    elif risk["level"] == "Low":
        classification = "Low Risk Indicators"
    else:
        classification = "Not Verified"

    recommendations = get_risk_recommendations(risk["level"])

    if risk["level"] == "Unknown":
        recommendations = [
            "URL reputation has not been verified.",
            "Do not enter passwords, OTPs or financial information.",
            "Check the domain through the official source.",
            "HTTPS alone does not prove a website is safe."
        ]

    technical_details = {
        "scheme": parsed.scheme,
        "domain": domain,
        "path": parsed.path or "/",
        "query_present": bool(parsed.query),
        "url_length": len(original_url),
        "https_enabled": parsed.scheme.lower() == "https",
        "ip_address_domain": is_ip_address(domain),
        "category": category,
        "reputation_status": "Not Verified",
        "external_lookup_performed": False
    }

    return {
        "classification": classification,
        "url": original_url,
        "domain": domain,
        "category": category,
        "risk": risk,
        "indicators": indicators,
        "recommendations": recommendations,
        "technical_details": technical_details
    }