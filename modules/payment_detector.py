
import re

PAYMENT_PATTERNS = {
    "Fake Payment Confirmation": {
        "weight": 40,
        "patterns": [
            r"payment (successful|completed|received)",
            r"successfully (paid|transferred|credited)",
            r"money (sent|transferred|credited) successfully",
            r"transaction successful",
            r"payment confirmed"
        ],
        "reason": "Payment confirmation claim detected; verify the transaction in the official app."
    },
    "Refund Scam": {
        "weight": 35,
        "patterns": [
            r"(refund|cashback).{0,40}(click|link|claim|verify|process)",
            r"(claim|receive|get).{0,30}(refund|cashback)",
            r"refund pending"
        ],
        "reason": "Refund or cashback claim requires independent verification."
    },
    "UPI Collect / Payment Request": {
        "weight": 35,
        "patterns": [
            r"(approve|accept|confirm).{0,30}(upi|payment request)",
            r"(upi collect|collect request)",
            r"request.{0,30}(money|payment)"
        ],
        "reason": "Payment approval or money collection request detected."
    },
    "Payment Urgency": {
        "weight": 25,
        "patterns": [
            r"(pay|transfer).{0,30}(immediately|urgent|now)",
            r"payment.{0,30}(deadline|expire|block)",
            r"(account|service).{0,30}(blocked|suspended).{0,30}(payment|pay)"
        ],
        "reason": "Urgent payment pressure detected."
    },
    "Fake Bank Credit Alert": {
        "weight": 40,
        "patterns": [
            r"(credited|deposited).{0,40}(account|bank|inr|rs\.?)",
            r"(received|credit).{0,30}(₹|inr|rs\.?)",
            r"(bank|account).{0,30}(credit|credited).{0,30}(verify|link|claim)"
        ],
        "reason": "Bank credit claim detected; verify using actual bank transaction history."
    },
    "Suspicious Payment Link": {
        "weight": 32,
        "patterns": [
            r"https?://\S+",
            r"(bit\.ly|tinyurl\.com|t\.co|rb\.gy)/\S*"
        ],
        "reason": "Link found in payment-related message; destination requires verification."
    }
}


def analyze_payment_message(message):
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
            "recommendations": [
                "Enter a payment message to analyze."
            ]
        }

    matched = []

    for category, details in PAYMENT_PATTERNS.items():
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
        classification = "Payment Scam Suspected"
    elif risk["level"] == "Medium":
        classification = "Suspicious Payment Message"
    elif risk["level"] == "Low":
        classification = "Low Risk Indicators"
    else:
        classification = "Unknown"

    recommendations = get_risk_recommendations(
        risk["level"], risk["reasons"]
    )

    if not matched:
        classification = "No Known Payment Scam Indicators"
        recommendations = [
            "No known payment scam patterns detected.",
            "This does not prove the payment message is genuine.",
            "Verify payments directly in your bank or UPI app.",
            "Never trust screenshots as proof of received money."
        ]

    return {
        "classification": classification,
        "risk": risk,
        "matched_indicators": matched,
        "recommendations": recommendations
    }
