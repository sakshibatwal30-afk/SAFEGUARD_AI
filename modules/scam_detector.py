
import re

SCAM_PATTERNS = {
    "Urgent Action / Threat": {
        "weight": 18,
        "patterns": [
            r"account.{0,30}(blocked|suspended|closed|locked)",
            r"(immediately|urgent|within \d+ (minutes|hours))",
            r"(act now|final warning|last warning)",
        ],
        "reason": "Urgent action or threatening language detected."
    },
    "OTP / Credential Theft": {
        "weight": 45,
        "patterns": [
            r"(share|send|tell|provide|enter).{0,35}(otp|password|pin|passcode)",
            r"(otp|password|pin|passcode).{0,35}(share|send|tell|provide)",
            r"verify.{0,30}(otp|password|pin)",
        ],
        "reason": "Authentication credential request detected."
    },
    "Prize / Lottery Scam": {
        "weight": 35,
        "patterns": [
            r"(you have won|winner|won a prize|lottery winner|claim your prize)",
            r"(lucky draw|cash prize|free gift|reward money)",
        ],
        "reason": "Unexpected prize or reward claim detected."
    },
    "Financial Pressure / Payment": {
        "weight": 30,
        "patterns": [
            r"(pay now|send money|transfer money|make payment immediately)",
            r"(account will be blocked|wallet will be blocked|payment pending)",
            r"(upi|bank account).{0,40}(verify|update|suspend|block)",
        ],
        "reason": "Financial pressure or suspicious payment wording detected."
    },
    "Fake Job / Work From Home": {
        "weight": 28,
        "patterns": [
            r"(work from home|part.time job|daily income|earn \d+ daily)",
            r"(job offer|no experience required|easy money|registration fee)",
        ],
        "reason": "Potential suspicious job or easy-income claim detected."
    },
    "Suspicious Link": {
        "weight": 32,
        "patterns": [
            r"https?://\S+",
            r"(bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd)/\S*",
        ],
        "reason": "Link detected; destination requires verification."
    },
    "Parcel / Delivery Scam": {
        "weight": 28,
        "patterns": [
            r"(parcel|package|courier|delivery).{0,50}(failed|hold|held|address|fee|customs)",
            r"(delivery fee|redelivery fee|parcel held)",
        ],
        "reason": "Parcel delivery issue or unexpected fee detected."
    },
    "Suspicious Bank Alert": {
        "weight": 35,
        "patterns": [
            r"(bank|account|card).{0,40}(suspend|blocked|expire|verify|update)",
            r"(kyc update|kyc expired|update your kyc)",
        ],
        "reason": "Bank or KYC warning requires official verification."
    }
}


def analyze_message(message):
    if not isinstance(message, str) or not message.strip():
        return {
            "classification": "Unknown",
            "risk": {
                "score": None,
                "level": "Unknown",
                "reasons": [],
                "status": "No message provided"
            },
            "matched_indicators": [],
            "recommendations": ["Enter a message to analyze."]
        }

    matched = []

    for category, details in SCAM_PATTERNS.items():
        for pattern in details["patterns"]:
            if re.search(pattern, message, flags=re.IGNORECASE):
                matched.append({
                    "category": category,
                    "weight": details["weight"],
                    "reason": details["reason"],
                    "indicator": category
                })
                break

    from modules.risk_engine import calculate_risk, get_risk_recommendations

    risk = calculate_risk(matched)

    if risk["level"] == "High":
        classification = "Scam Suspected"
    elif risk["level"] == "Medium":
        classification = "Suspicious"
    elif risk["level"] == "Low":
        classification = "Low Risk Indicators"
    else:
        classification = "Unknown"

    recommendations = get_risk_recommendations(
        risk["level"], risk["reasons"]
    )

    if not matched:
        classification = "No Known Scam Indicators Detected"
        recommendations = [
            "No known scam patterns were detected.",
            "This does not guarantee the message is genuine.",
            "Verify financial requests independently."
        ]

    return {
        "classification": classification,
        "risk": risk,
        "matched_indicators": matched,
        "recommendations": recommendations
    }
