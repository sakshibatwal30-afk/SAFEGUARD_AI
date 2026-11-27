import json
from datetime import datetime


def generate_report(scan_type, result):
    report = {
        "project": "SAFEGUARD AI",
        "report_generated_at": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "scan_type": scan_type,
        "classification": result.get("classification", "Unknown"),
        "risk": result.get("risk", {}),
        "indicators": result.get(
            "indicators",
            result.get("exposed_data", [])
        ),
        "recommendations": result.get("recommendations", []),
        "details": result.get("technical_details", {})
    }

    return report


def report_to_json(report):
    return json.dumps(report, indent=4, ensure_ascii=False)


def report_to_text(report):
    risk = report.get("risk", {})
    lines = [
        "SAFEGUARD AI - SECURITY SCAN REPORT",
        "=" * 40,
        f"Scan Type: {report.get('scan_type', 'Unknown')}",
        f"Generated: {report.get('report_generated_at', 'Unknown')}",
        f"Classification: {report.get('classification', 'Unknown')}",
        f"Risk Score: {risk.get('score', 'Unknown')}",
        f"Risk Level: {risk.get('level', 'Unknown')}",
        "",
        "DETECTION REASONS",
        "-" * 20
    ]

    reasons = risk.get("reasons", [])

    if reasons:
        for reason in reasons:
            lines.append(f"- {reason}")
    else:
        lines.append("No confirmed indicators available.")

    lines.extend(["", "RECOMMENDATIONS", "-" * 20])

    for recommendation in report.get("recommendations", []):
        lines.append(f"- {recommendation}")

    lines.extend(["", "SCAN DETAILS", "-" * 20])

    details = report.get("details", {})

    if details:
        for key, value in details.items():
            lines.append(f"{key}: {value}")
    else:
        lines.append("No additional technical details.")

    lines.extend(["", "DISCLAIMER"])
    lines.append(
        "This report is based on the indicators available during scanning. "
        "It does not guarantee that a message, URL or transaction is safe "
        "or malicious."
    )

    return "\n".join(lines)