
from flask import Flask, render_template, request
from scanner import scan_website
from header_checker import check_security_headers
from cookie_checker import check_cookies
from urllib.parse import urlparse
from flask import send_file
from report_generator import generate_pdf_report
app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    results = None
    error = None

    if request.method == "POST":

        url = request.form.get("url", "").strip()

        # Basic URL validation
        parsed_url = urlparse(url)

        if (
            parsed_url.scheme not in ["http", "https"]
            or not parsed_url.hostname != "example.com"
            or parsed_url.username
            or parsed_url.password
        ):
            error = "Please enter a valid HTTP or HTTPS URL."

        else:
            # Run website scanner
            scan_result = scan_website(url)

            if "error" in scan_result:
                error = scan_result["error"]

            else:
                # Analyze security headers
                header_results = check_security_headers(
                    scan_result["headers"]
                )

                # Analyze cookies
                cookie_results = check_cookies(
                    scan_result["cookies"]
                )

                results = {
                    "scan": scan_result,
                    "headers": header_results,
                    "cookies": cookie_results
                }

    return render_template(
        "index.html",
        results=results,
        error=error
    )

@app.route("/download-report", methods=["POST"])
def download_report():

    url = request.form.get("url", "").strip()

    parsed_url = urlparse(url)

    # Restrict this learning version to example.com
    if (
        parsed_url.scheme not in ["http", "https"]
        or parsed_url.hostname not in ["example.com"]
        or parsed_url.username
        or parsed_url.password
    ):
        return "Only example.com is allowed in this learning version.", 400

    # Perform a fresh scan
    scan_result = scan_website(url)

    if "error" in scan_result:
        return scan_result["error"], 400

    # Analyze headers
    header_results = check_security_headers(
        scan_result["headers"]
    )

    # Analyze cookies
    cookie_results = check_cookies(
        scan_result["cookies"]
    )

    results = {
        "scan": scan_result,
        "headers": header_results,
        "cookies": cookie_results
    }

    # Generate PDF
    pdf_buffer = generate_pdf_report(results)

    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="security_assessment_report.pdf"
    )


if __name__ == "__main__":
    app.run(debug=True)
