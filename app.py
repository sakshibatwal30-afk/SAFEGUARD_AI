
import streamlit as st
import pandas as pd

from database.db import (
    init_db,
    save_scan,
    get_scan_history,
    get_scan_statistics
)

from modules.scam_detector import analyze_message
from modules.url_analyzer import analyze_url
from modules.payment_detector import analyze_payment_message
from modules.privacy_analyzer import analyze_privacy
from modules.report_generator import (
    generate_report,
    report_to_text,
    report_to_json
)

# ==================================================
# PAGE CONFIG
# ==================================================

st.set_page_config(
    page_title="SAFEGUARD AI",
    page_icon="🛡️",
    layout="wide"
)

init_db()

# ==================================================
# STYLING - TEXT VISIBILITY & COLORS FIX
# ==================================================

st.markdown("""
<style>

/* Main background */
.stApp {
    background-color: #0b1120;
    color: #f1f5f9;
}

/* General text */
.stApp p,
.stApp li,
.stApp label,
.stMarkdown p,
.stMarkdown li {
    color: #e2e8f0 !important;
}

/* Headings */
h1, h2, h3, h4, h5, h6 {
    color: #60a5fa !important;
}

/* Captions */
[data-testid="stCaptionContainer"] p {
    color: #aebed3 !important;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background-color: #111827 !important;
}

section[data-testid="stSidebar"] p,
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] span {
    color: #f1f5f9 !important;
}

/* Metric cards */
[data-testid="stMetric"] {
    background-color: #151f32 !important;
    border: 1px solid #334155 !important;
    padding: 18px !important;
    border-radius: 12px !important;
}

/* Metric labels */
[data-testid="stMetricLabel"],
[data-testid="stMetricLabel"] p {
    color: #cbd5e1 !important;
}

/* Metric values */
[data-testid="stMetricValue"],
[data-testid="stMetricValue"] div {
    color: #ffffff !important;
}

/* Text input */
.stTextInput input {
    background-color: #1e293b !important;
    color: #ffffff !important;
    border: 1px solid #475569 !important;
}

/* Text area */
.stTextArea textarea {
    background-color: #1e293b !important;
    color: #ffffff !important;
    border: 1px solid #475569 !important;
    caret-color: #ffffff !important;
}

/* Placeholder */
.stTextInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #94a3b8 !important;
}

/* Buttons */
div.stButton > button,
div.stDownloadButton > button {
    background-color: #2563eb !important;
    color: #ffffff !important;
    border-radius: 8px !important;
    border: 1px solid #3b82f6 !important;
    padding: 8px 18px !important;
}

/* Button text */
div.stButton > button p,
div.stDownloadButton > button p,
div.stButton > button span,
div.stDownloadButton > button span {
    color: #ffffff !important;
}

/* Button hover */
div.stButton > button:hover,
div.stDownloadButton > button:hover {
    background-color: #1d4ed8 !important;
    border-color: #60a5fa !important;
}

/* Alerts */
[data-testid="stAlert"] p {
    color: #f8fafc !important;
}

/* Dataframes */
[data-testid="stDataFrame"] {
    border: 1px solid #334155 !important;
    border-radius: 8px !important;
}

/* Expanders */
[data-testid="stExpander"] {
    background-color: #131e30 !important;
    border: 1px solid #334155 !important;
    border-radius: 8px !important;
}

[data-testid="stExpander"] p,
[data-testid="stExpander"] span {
    color: #e2e8f0 !important;
}

/* Radio navigation */
[data-testid="stRadio"] label {
    color: #e2e8f0 !important;
}

/* Dividers */
hr {
    border-color: #334155 !important;
}

/* Links */
a {
    color: #60a5fa !important;
}

/* JSON details */
[data-testid="stJson"] {
    color: #e2e8f0 !important;
}

/* Select boxes */
.stSelectbox div,
.stSelectbox span {
    color: #e2e8f0 !important;
}

/* Download buttons */
.stDownloadButton button {
    background-color: #059669 !important;
    color: white !important;
}

</style>
""", unsafe_allow_html=True)

# ==================================================
# HEADER
# ==================================================

st.title("🛡️ SAFEGUARD AI")
st.caption("AI-Based Digital Privacy & Scam Prevention System")
st.markdown("---")

# ==================================================
# HELPER FUNCTIONS
# ==================================================

def display_risk(risk):

    score = risk.get("score")
    level = risk.get("level", "Unknown")

    col1, col2 = st.columns(2)

    col1.metric(
        "Risk Score",
        f"{score}/100" if score is not None else "Not Verified"
    )

    col2.metric("Risk Level", level)

    if level == "High":
        st.error("🚨 High Risk — Suspicious indicators detected.")

    elif level == "Medium":
        st.warning("⚠️ Medium Risk — Verify before proceeding.")

    elif level == "Low":
        st.success("🟢 Low Risk Indicators — Stay cautious.")

    else:
        st.info("ℹ️ Not Verified — Insufficient evidence.")

    reasons = risk.get("reasons", [])

    if reasons:
        st.markdown("### 🧾 Detection Reasons")

        for reason in reasons:
            st.write(f"• {reason}")


def show_indicators(result):

    indicators = result.get(
        "matched_indicators",
        result.get(
            "indicators",
            result.get("exposed_data", [])
        )
    )

    if not indicators:
        return

    st.markdown("### 🔎 Detected Indicators")

    for item in indicators:

        if not isinstance(item, dict):
            continue

        name = item.get(
            "name",
            item.get(
                "category",
                item.get("indicator", "Indicator")
            )
        )

        description = item.get(
            "description",
            item.get("reason", "")
        )

        count = item.get("count")

        if count is not None:
            st.write(f"**{name}** — {description} (Count: {count})")
        else:
            st.write(f"**{name}** — {description}")


def show_recommendations(result):

    recommendations = result.get("recommendations", [])

    if recommendations:
        st.markdown("### 🧠 Safety Recommendations")

        for recommendation in recommendations:
            st.write(f"• {recommendation}")


def save_result(scan_type, result):

    risk = result.get("risk", {})
    score = risk.get("score")
    level = risk.get("level", "Unknown")

    classification = result.get(
        "classification",
        "Scan completed"
    )

    save_scan(
        scan_type=scan_type,
        category=classification,
        risk_score=score if score is not None else 0,
        risk_level=level,
        summary=classification
    )

    report = generate_report(scan_type, result)

    report["indicators"] = result.get(
        "matched_indicators",
        result.get(
            "indicators",
            result.get("exposed_data", [])
        )
    )

    st.session_state["last_report"] = report


def create_report(scan_type, result):

    report = generate_report(scan_type, result)

    report["indicators"] = result.get(
        "matched_indicators",
        result.get(
            "indicators",
            result.get("exposed_data", [])
        )
    )

    return report


def show_report_downloads(report, prefix="report"):

    st.markdown("### 📥 Download Security Report")

    txt_report = report_to_text(report)
    json_report = report_to_json(report)

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            "⬇️ Download TXT Report",
            data=txt_report,
            file_name=f"safeguard_{prefix}.txt",
            mime="text/plain",
            key=f"{prefix}_txt_download"
        )

    with col2:
        st.download_button(
            "⬇️ Download JSON Report",
            data=json_report,
            file_name=f"safeguard_{prefix}.json",
            mime="application/json",
            key=f"{prefix}_json_download"
        )


# ==================================================
# SIDEBAR NAVIGATION
# ==================================================

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Scam Message Detector",
        "URL Threat Analyzer",
        "Payment Message Detector",
        "Digital Privacy Analyzer",
        "Scan History"
    ]
)

st.sidebar.markdown("---")
st.sidebar.caption("SAFEGUARD AI • Security Prototype")

# ==================================================
# DASHBOARD
# ==================================================

if page == "Dashboard":

    st.subheader("📊 Security Dashboard")

    stats = get_scan_statistics()
    history = get_scan_history()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", stats["total_scans"])
    col2.metric("High Risk", stats["high_risk"])
    col3.metric("Medium Risk", stats["medium_risk"])
    col4.metric("Low Risk", stats["low_risk"])

    st.markdown("---")

    if history:

        df = pd.DataFrame(history)

        st.subheader("📈 Security Analytics")

        risk_counts = (
            df["risk_level"]
            .value_counts()
            .reindex(
                ["High", "Medium", "Low", "Unknown"],
                fill_value=0
            )
        )

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("#### Risk Distribution")
            st.bar_chart(risk_counts)

        with col2:
            st.markdown("#### Scan Type Distribution")
            st.bar_chart(df["scan_type"].value_counts())

        st.markdown("#### 🕘 Recent Scan Activity")

        st.dataframe(
            df[
                [
                    "scan_type",
                    "category",
                    "risk_score",
                    "risk_level",
                    "created_at"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No scan history yet. Run a scan to populate the dashboard.")

# ==================================================
# AUTOMATIC SCAM MESSAGE DETECTOR
# ==================================================

elif page == "Scam Message Detector":

    st.subheader("📩 Automatic Scam Message Detector")

    st.caption(
        "Paste a message below. The system analyzes it automatically."
    )

    message = st.text_area(
        "SMS / WhatsApp / Email Message",
        height=180,
        placeholder="Paste your message here...",
        key="automatic_scam_input"
    )

    if message.strip():

        result = analyze_message(message)

        st.markdown("---")
        st.markdown("### 🛡️ Automatic Scan Result")

        st.write(
            "**Classification:**",
            result.get("classification", "Unknown")
        )

        display_risk(result.get("risk", {}))
        show_indicators(result)
        show_recommendations(result)

        report = create_report("Scam Message", result)

        show_report_downloads(
            report,
            prefix="scam_message"
        )

    else:

        st.info("Paste a message to start automatic analysis.")

# ==================================================
# URL THREAT ANALYZER
# ==================================================

elif page == "URL Threat Analyzer":

    st.subheader("🌐 Universal URL & Cyber Threat Analyzer")

    url = st.text_input(
        "Enter Website URL",
        placeholder="https://example.com"
    )

    st.caption(
        "URLs are analyzed locally. Submitted websites are not opened."
    )

    if st.button("🔍 Analyze URL", key="url_scan"):

        if not url.strip():

            st.warning("Enter a URL first.")

        else:

            result = analyze_url(url)

            st.markdown("### 🌐 URL Analysis Result")

            st.write(
                "**Classification:**",
                result.get("classification", "Unknown")
            )

            st.write("**Domain:**", result.get("domain", "Unknown"))
            st.write("**Category:**", result.get("category", "Unknown"))

            display_risk(result.get("risk", {}))
            show_indicators(result)
            show_recommendations(result)

            with st.expander("Technical Details"):

                st.json(
                    result.get("technical_details", {})
                )

            save_result("URL Scan", result)

            show_report_downloads(
                st.session_state["last_report"],
                prefix="url_scan"
            )

# ==================================================
# PAYMENT MESSAGE DETECTOR
# ==================================================

elif page == "Payment Message Detector":

    st.subheader("💳 Fake Payment Message Detector")

    payment_message = st.text_area(
        "Payment / Refund / Bank Transaction Message",
        height=180,
        placeholder="Paste payment-related message here...",
        key="payment_input"
    )

    if st.button("🔍 Analyze Payment Message", key="payment_scan"):

        if not payment_message.strip():

            st.warning("Enter a payment message first.")

        else:

            result = analyze_payment_message(payment_message)

            st.markdown("### 💳 Payment Analysis Result")

            st.write(
                "**Classification:**",
                result.get("classification", "Unknown")
            )

            display_risk(result.get("risk", {}))
            show_indicators(result)
            show_recommendations(result)

            save_result("Payment Scan", result)

            show_report_downloads(
                st.session_state["last_report"],
                prefix="payment_scan"
            )

# ==================================================
# DIGITAL PRIVACY ANALYZER
# ==================================================

elif page == "Digital Privacy Analyzer":

    st.subheader("🔐 Digital Privacy Analyzer")

    privacy_text = st.text_area(
        "Text to Check for Sensitive Information",
        height=180,
        placeholder="Paste text containing phone, email, OTP, etc...",
        key="privacy_input"
    )

    if st.button("🔍 Scan Privacy", key="privacy_scan"):

        if not privacy_text.strip():

            st.warning("Enter text to scan.")

        else:

            result = analyze_privacy(privacy_text)

            st.markdown("### 🔐 Privacy Scan Result")

            st.write(
                "**Classification:**",
                result.get("classification", "Unknown")
            )

            display_risk(result.get("risk", {}))
            show_indicators(result)
            show_recommendations(result)

            save_result("Privacy Scan", result)

            show_report_downloads(
                st.session_state["last_report"],
                prefix="privacy_scan"
            )

# ==================================================
# SCAN HISTORY
# ==================================================

elif page == "Scan History":

    st.subheader("📜 Scan History & Reports")

    history = get_scan_history()

    if history:

        df = pd.DataFrame(history)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        csv_data = df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "⬇️ Download Scan History CSV",
            data=csv_data,
            file_name="safeguard_scan_history.csv",
            mime="text/csv",
            key="history_csv_download"
        )

    else:

        st.info("Scan history is empty.")

    st.markdown("---")

    last_report = st.session_state.get("last_report")

    if last_report:

        show_report_downloads(
            last_report,
            prefix="latest_history_report"
        )

    else:

        st.info("No report generated in this session yet.")

# ==================================================
# FOOTER
# ==================================================

st.markdown("---")

st.caption(
    "SAFEGUARD AI | Multi-Layer Cyber Threat Detection | "
    "Results are indicator-based and require independent verification."
)
