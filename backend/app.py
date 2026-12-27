
from flask import Flask, jsonify, request, send_file, send_from_directory
from flask_cors import CORS
import os

from io import BytesIO
from email import policy
from email.parser import BytesParser
from xml.sax.saxutils import escape

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import inch

from database import initialize_database, get_history, save_scan
from detector import analyze_email


FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
app = Flask(__name__)
CORS(app)

app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

initialize_database()


@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>")
def frontend_file(filename):
    return send_from_directory(FRONTEND_DIR, filename)


@app.route("/api/health")
def health():
    return jsonify({
        "status": "Healthy",
        "application": "PhishGuard AI"
    })


@app.route("/api/scan", methods=["POST"])
def scan():

    data = request.get_json(silent=True) or {}
    email = data.get("email", "")

    if not isinstance(email, str) or not email.strip():
        return jsonify({"error": "Invalid email content"}), 400

    if len(email) > 50000:
        return jsonify({"error": "Email is too large"}), 413

    result = analyze_email(email)

    save_scan(
        email,
        result["risk_score"],
        result["status"],
        str(result["reasons"])
    )

    return jsonify(result)


@app.route("/api/scan-file", methods=["POST"])
def scan_file():

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]

    if not file.filename or not file.filename.lower().endswith(".eml"):
        return jsonify({"error": "Only .eml files are supported"}), 400

    content = file.read(1024 * 1024 + 1)

    if len(content) > 1024 * 1024:
        return jsonify({"error": "File exceeds 1 MB"}), 413

    try:

        message = BytesParser(policy=policy.default).parsebytes(content)

        body = message.get_body(preferencelist=("plain",))
        body_text = body.get_content() if body else ""

        email_text = (
            f"From: {message.get('From', '')}\n"
            f"Reply-To: {message.get('Reply-To', '')}\n"
            f"Subject: {message.get('Subject', '')}\n"
            f"{body_text}"
        )

        if not email_text.strip():
            return jsonify({
                "error": "Email file contains no readable content"
            }), 400

        result = analyze_email(email_text)

        save_scan(
            email_text,
            result["risk_score"],
            result["status"],
            str(result["reasons"])
        )

        return jsonify(result)

    except Exception:
        return jsonify({
            "error": "Unable to parse the email file"
        }), 400


@app.route("/api/history")
def history():
    return jsonify(get_history())


@app.route("/api/report", methods=["POST"])
def generate_report():

    data = request.get_json(silent=True) or {}

    status = data.get("status")
    score = data.get("risk_score")
    reasons = data.get("reasons", [])
    urls = data.get("urls", [])
    recommendation = data.get("recommendation", "")

    sender = data.get("sender", "Not identified")
    reply_to = data.get("reply_to", "Not identified")

    if status not in ["SAFE", "SUSPICIOUS", "PHISHING"]:
        return jsonify({"error": "Invalid scan status"}), 400

    if type(score) is not int or not 0 <= score <= 100:
        return jsonify({"error": "Invalid risk score"}), 400

    if (
        not isinstance(reasons, list)
        or not isinstance(urls, list)
        or not isinstance(recommendation, str)
        or not isinstance(sender, str)
        or not isinstance(reply_to, str)
    ):
        return jsonify({"error": "Invalid report data"}), 400

    buffer = BytesIO()

    pdf = SimpleDocTemplate(
        buffer,
        pagesize=(8.5 * inch, 11 * inch),
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    elements = []

    title_style = styles["Title"]
    title_style.alignment = TA_CENTER
    title_style.textColor = colors.HexColor("#176CE5")

    elements.append(
        Paragraph("PHISHGUARD AI", title_style)
    )

    elements.append(
        Paragraph(
            "Email Security Analysis Report",
            styles["Heading2"]
        )
    )

    elements.append(Spacer(1, 20))

    severity = (
        "High" if status == "PHISHING"
        else "Medium" if status == "SUSPICIOUS"
        else "Low"
    )

    report_data = [
        ["Security Metric", "Analysis Result"],
        ["Risk Score", f"{score}/100"],
        ["Threat Classification", status],
        ["Severity", severity],
        ["Sender", sender or "Not identified"],
        ["Reply-To", reply_to or "Not identified"]
    ]

    table = Table(report_data, colWidths=[220, 220])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#176CE5")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 1, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 10),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F3F6FA"))
    ]))

    elements.append(table)
    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "Detected Threats / Reasons",
            styles["Heading2"]
        )
    )

    if reasons:

        for index, reason in enumerate(reasons, 1):

            if not isinstance(reason, dict):
                continue

            threat_type = escape(
                str(reason.get("type", "Unknown"))
            )

            details = reason.get("details", [])

            if isinstance(details, list):
                details_text = ", ".join(map(str, details))
            else:
                details_text = str(details)

            details_text = escape(details_text)

            elements.append(
                Paragraph(
                    f"<b>{index}. {threat_type}</b>",
                    styles["Normal"]
                )
            )

            elements.append(
                Paragraph(
                    f"Detected indicators: {details_text}",
                    styles["Normal"]
                )
            )

            elements.append(Spacer(1, 10))

    else:

        elements.append(
            Paragraph(
                "No suspicious reasons detected.",
                styles["BodyText"]
            )
        )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "Detected URLs",
            styles["Heading2"]
        )
    )

    if urls:

        for url in urls:

            elements.append(
                Paragraph(
                    escape(str(url)),
                    styles["BodyText"]
                )
            )

            elements.append(Spacer(1, 6))

    else:

        elements.append(
            Paragraph(
                "No URLs detected.",
                styles["BodyText"]
            )
        )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "Security Recommendation",
            styles["Heading2"]
        )
    )

    elements.append(
        Paragraph(
            escape(recommendation) if recommendation.strip()
            else "Follow standard email security practices.",
            styles["BodyText"]
        )
    )

    elements.append(Spacer(1, 25))

    elements.append(
        Paragraph(
            "Generated by PhishGuard AI - Email Security System",
            styles["Italic"]
        )
    )

    pdf.build(elements)

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="PhishGuard_AI_Report.pdf"
    )


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "File exceeds 1 MB"}), 413


if __name__ == "__main__":
    app.run(debug=True, port=5000)
