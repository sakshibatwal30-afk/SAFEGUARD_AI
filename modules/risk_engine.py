
RISK_LEVELS = {
    "Low": (0, 30),
    "Medium": (31, 60),
    "High": (61, 100)
}


def calculate_risk(evidence=None):
    """
    Evidence-based risk scoring.
    Each evidence item must contain:
      - weight: integer from 1 to 100
      - reason: explanation
      - indicator: optional evidence identifier
    """

    evidence = evidence or []

    if not evidence:
        return {
            "score": None,
            "level": "Unknown",
            "reasons": [],
            "status": "Insufficient evidence"
        }

    valid_evidence = []

    for item in evidence:
        if not isinstance(item, dict):
            continue

        weight = item.get("weight")
        reason = item.get("reason")

        if not isinstance(weight, int) or not 1 <= weight <= 100:
            continue

        if not isinstance(reason, str) or not reason.strip():
            continue

        valid_evidence.append(item)

    if not valid_evidence:
        return {
            "score": None,
            "level": "Unknown",
            "reasons": [],
            "status": "Insufficient valid evidence"
        }

    # Combine evidence weights using diminishing returns.
    # Multiple overlapping indicators do not simply add up to 100.
    score = 0
    for item in valid_evidence:
        weight = item["weight"]
        score = score + (100 - score) * (weight / 100)

    score = round(score)

    if score <= 30:
        level = "Low"
    elif score <= 60:
        level = "Medium"
    else:
        level = "High"

    return {
        "score": score,
        "level": level,
        "reasons": [item["reason"] for item in valid_evidence],
        "status": "Evidence-based assessment"
    }


def get_risk_recommendations(level, reasons=None):
    reasons = reasons or []

    if level == "High":
        recommendations = [
            "Do not click suspicious links or download attachments.",
            "Do not share OTP, passwords, PINs or banking details.",
            "Verify the source using an official website or contact number.",
            "If credentials were shared, change them immediately.",
            "If money was lost in India, contact 1930 or cybercrime.gov.in."
        ]

    elif level == "Medium":
        recommendations = [
            "Verify the sender or website before proceeding.",
            "Avoid sharing sensitive personal information.",
            "Check for independent confirmation from an official source."
        ]

    elif level == "Low":
        recommendations = [
            "No major risk indicators were identified in the available evidence.",
            "Continue using normal security precautions."
        ]

    else:
        recommendations = [
            "There is insufficient evidence to determine the risk.",
            "Verify the information through an official source.",
            "Do not take risky actions until verification is complete."
        ]

    return recommendations
