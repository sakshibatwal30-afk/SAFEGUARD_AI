
import re

PRIVACY_PATTERNS = {
    "Phone Number": {
        "pattern": r"(?<!\d)(?:\+?91[\s\-]?)?[6-9]\d{9}(?!\d)",
        "weight": 25
    },
    "Email Address": {
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "weight": 20
    },
    "OTP / Verification Code": {
        "pattern": r"\b(?:otp|verification code|one.time password)\b.{0,30}\b\d{4,8}\b|\b\d{4,8}\b.{0,30}\b(?:otp|verification code)\b",
        "weight": 40
    },
    "Aadhaar-like Number": {
        "pattern": r"(?<!\d)\d{4}\s?\d{4}\s?\d{4}(?!\d)",
        "weight": 40
    },
    "PAN-like Identifier": {
        "pattern": r"\b[A-Z]{5}\d{4}[A-Z]\b",
        "weight": 35
    },
    "UPI ID": {
        "pattern": r"\b[\w.\-]{2,}@[a-zA-Z]{2,}\b",
        "weight": 25
    },
    "Bank Account Number": {
        "pattern": r"\b(?:account|a/c|acct)\s*(?:number|no\.?|#)?\s*[:\-]?\s*\d{9,18}\b",
        "weight": 40
    }
}


def mask_value(value):
    value = str(value)

    if len(value) <= 4:
        return "*" * len(value)

    return "*" * (len(value) - 4) + value[-4:]


def analyze_privacy(text):
    if not isinstance(text, str) or not text.strip():
        return {
            "classification": "Unknown",
            "risk": {
                "score": None,
                "level": "Unknown",
                "reasons": [],
                "status": "No text provided"
            },
            "exposed_data": [],
            "recommendations": ["Enter text to scan for privacy exposure."]
        }

    findings = []

    for category, details in PRIVACY_PATTERNS.items():
        matches = re.findall(
            details["pattern"],
            text,
            flags=re.IGNORECASE
        )

        if matches:
            unique_matches = list(dict.fromkeys(matches))

            findings.append({
                "category": category,
                "count": len(unique_matches),
                "examples": [
                    mask_value(item) for item in unique_matches[:3]
                ],
                "weight": details["weight"],
                "reason": f"{category} exposed in the supplied text."
            })

    from modules.risk_engine import calculate_risk

    evidence = [
        {
            "weight": item["weight"],
            "reason": item["reason"],
            "indicator": item["category"]
        }
        for item in findings
    ]

    risk = calculate_risk(evidence)

    if findings:
        classification = "Sensitive Information Detected"
        recommendations = [
            "Avoid sharing this text publicly.",
            "Remove or mask personal information before forwarding.",
            "Never share OTPs, passwords or authentication codes.",
            "If sensitive information was exposed publicly, remove it where possible.",
            "Watch for scam attempts using the exposed information."
        ]
    else:
        classification = "No Recognized Sensitive Data Found"
        recommendations = [
            "No recognized privacy patterns were found.",
            "This does not guarantee the text contains no sensitive information.",
            "Review the text manually before sharing."
        ]

    return {
        "classification": classification,
        "risk": risk,
        "exposed_data": findings,
        "recommendations": recommendations
    }
