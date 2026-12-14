
from io import BytesIO
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


def generate_pdf_report(results):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=20,
        spaceAfter=15
    )

    heading_style = styles["Heading2"]
    normal_style = styles["BodyText"]

    elements = []

    scan = results["scan"]
    headers = results["headers"]
    cookies = results["cookies"]

    # Generate findings
    findings = []

    is_https = scan["final_url"].lower().startswith("https://")

    header_severity = {
        "Strict-Transport-Security": "Medium",
        "Content-Security-Policy": "Medium",
        "X-Content-Type-Options": "Low",
        "X-Frame-Options": "Low",
        "Referrer-Policy": "Low",
        "Permissions-Policy": "Low"
    }

    header_recommendations = {
        "Strict-Transport-Security":
            "Review and configure HSTS for HTTPS deployments.",

        "Content-Security-Policy":
            "Define a suitable Content Security Policy.",

        "X-Content-Type-Options":
            "Consider setting X-Content-Type-Options to nosniff.",

        "X-Frame-Options":
            "Review framing restrictions using X-Frame-Options or CSP frame-ancestors.",

        "Referrer-Policy":
            "Configure an appropriate Referrer-Policy.",

        "Permissions-Policy":
            "Restrict browser features that the application does not need."
    }

    for item in headers:

        if item["status"] == "Missing":

            severity = header_severity.get(
                item["header"], "Low"
            )

            if item["header"] == "Strict-Transport-Security" and not is_https:
                continue

            findings.append({
                "name": "Missing " + item["header"],
                "severity": severity,
                "recommendation": header_recommendations.get(
                    item["header"],
                    "Review the security configuration."
                )
            })

    # Analyze cookie attributes
    for cookie in cookies:

        attributes = cookie["attributes"]
        name = cookie["cookie_name"]

        is_session_cookie = any(
            word in name.lower()
            for word in ["session", "auth", "token"]
        )

        if not attributes["HttpOnly"]:
            findings.append({
                "name": "HttpOnly missing: " + name,
                "severity": "Medium" if is_session_cookie else "Low",
                "recommendation":
                    "If this cookie does not need JavaScript access, enable HttpOnly."
            })

        if is_https and not attributes["Secure"]:
            findings.append({
                "name": "Secure missing: " + name,
                "severity": "Medium",
                "recommendation":
                    "Enable the Secure attribute for cookies used over HTTPS."
            })

        same_site = attributes["SameSite"]

        if same_site == "Missing":
            findings.append({
                "name": "SameSite missing: " + name,
                "severity": "Low",
                "recommendation":
                    "Choose an appropriate SameSite policy based on application requirements."
            })

        elif str(same_site).lower() == "none" and not attributes["Secure"]:
            findings.append({
                "name": "SameSite=None without Secure: " + name,
                "severity": "Medium",
                "recommendation":
                    "Configure Secure when using SameSite=None."
            })

    # Report title
    elements.append(
        Paragraph("Website Security Assessment Report", title_style)
    )

    elements.append(
        Paragraph(
            "Mini Web Security Scanner",
            ParagraphStyle(
                "Subtitle",
                parent=normal_style,
                alignment=TA_CENTER
            )
        )
    )

    elements.append(Spacer(1, 20))

    # Scan information
    elements.append(Paragraph("1. Scan Summary", heading_style))

    scan_data = [
        ["Field", "Value"],
        ["Website", scan["url"]],
        ["Final URL", scan["final_url"]],
        ["HTTP Status", str(scan["status_code"])],
        ["Response Time", str(scan["response_time"]) + " seconds"],
        [
            "Generated At",
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        ]
    ]

    table = Table(scan_data, colWidths=[45 * mm, 115 * mm])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    elements.append(table)
    elements.append(Spacer(1, 20))

    # Security header analysis
    elements.append(
        Paragraph("2. Security Header Analysis", heading_style)
    )

    header_data = [["Header", "Status"]]

    for item in headers:
        header_data.append([
            item["header"],
            item["status"]
        ])

    header_table = Table(
        header_data,
        colWidths=[100 * mm, 60 * mm]
    )

    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    elements.append(header_table)
    elements.append(Spacer(1, 20))

    # Cookie analysis
    elements.append(
        Paragraph("3. Cookie Security Analysis", heading_style)
    )

    if cookies:

        cookie_data = [["Cookie", "HttpOnly", "Secure", "SameSite"]]

        for cookie in cookies:

            attributes = cookie["attributes"]

            cookie_data.append([
                cookie["cookie_name"],
                str(attributes["HttpOnly"]),
                str(attributes["Secure"]),
                str(attributes["SameSite"])
            ])

        cookie_table = Table(
            cookie_data,
            colWidths=[55 * mm, 30 * mm, 25 * mm, 50 * mm]
        )

        cookie_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7)
        ]))

        elements.append(cookie_table)

    else:
        elements.append(
            Paragraph("No cookies were found in the response.", normal_style)
        )

    elements.append(Spacer(1, 20))

    # Findings and recommendations
    elements.append(
        Paragraph("4. Security Findings and Recommendations", heading_style)
    )

    if findings:

        counts = {
            severity: sum(
                1 for finding in findings
                if finding["severity"] == severity
            )
            for severity in ["High", "Medium", "Low"]
        }

        elements.append(
            Paragraph(
                f"Total findings: {len(findings)} | "
                f"Medium: {counts['Medium']} | "
                f"Low: {counts['Low']}",
                normal_style
            )
        )

        elements.append(Spacer(1, 10))

        for index, finding in enumerate(findings, start=1):

            elements.append(
                Paragraph(
                    f"{index}. {finding['name']}",
                    styles["Heading3"]
                )
            )

            elements.append(
                Paragraph(
                    "Severity: " + finding["severity"],
                    normal_style
                )
            )

            elements.append(
                Paragraph(
                    "Recommendation: " + finding["recommendation"],
                    normal_style
                )
            )

            elements.append(Spacer(1, 10))

    else:
        elements.append(
            Paragraph(
                "No findings were identified by the configured checks.",
                normal_style
            )
        )

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "Disclaimer: This report covers basic HTTP security "
            "configuration checks only. It does not establish that "
            "a website is secure or vulnerable. Further manual "
            "assessment may be required.",
            normal_style
        )
    )

    document.build(elements)

    buffer.seek(0)

    return buffer
