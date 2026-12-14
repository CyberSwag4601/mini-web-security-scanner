# Mini Web Security Scanner

A beginner-friendly Python-based web application that performs basic website security configuration checks and generates downloadable PDF assessment reports.

## Project Overview

The Mini Web Security Scanner is designed to identify selected HTTP security configuration issues in website responses.

It analyzes HTTP response headers, examines cookie security attributes, and generates a structured security assessment report.

## Features

- Website HTTP response scanning
- HTTP status code detection
- Response-time measurement
- Security header analysis
- Cookie security attribute analysis
- Identification of missing security configurations
- Security recommendations
- Downloadable PDF assessment reports
- Flask-based web dashboard

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Backend web framework |
| Requests | HTTP communication |
| HTML | Frontend structure |
| CSS | Dashboard styling |
| ReportLab | PDF report generation |

## Project Structure

```text
mini-web-security-scanner/
├── app.py
├── scanner.py
├── header_checker.py
├── cookie_checker.py
├── report_generator.py
├── requirements.txt
├── README.md
├── templates/
│   └── index.html
└── static/
    └── style.css
```

## Installation and Setup

1. Clone the repository:

   ```bash
   git clone https://github.com/CyberSwag4601/mini-web-security-scanner.git
   ```

2. Navigate to the project:

   ```bash
   cd mini-web-security-scanner
   ```

3. Create a virtual environment:

   ```bash
   python -m venv venv
   ```

4. Activate the environment on Windows:

   ```bash
   source venv\Scripts\activate
   ```

5. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

6. Run the application:

   ```bash
   python app.py
   ```

7. Open the application:

   http://127.0.0.1:5000

## Security Checks

### HTTP Security Headers

The application checks for:

- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

### Cookie Security Attributes

The application checks:

- HttpOnly
- Secure
- SameSite

## Report Generation

The application generates downloadable PDF reports containing:

- Website scan information
- HTTP security header analysis
- Cookie security analysis
- Potential security configuration issues
- Remediation recommendations

## Limitations

- This is a basic security configuration assessment tool, not a full vulnerability scanner.
- Missing security headers do not automatically indicate exploitable vulnerabilities.
- Cookie checks do not assess the complete authentication or session-management implementation.
- The current learning version restricts scanning to example.com.
- It does not perform penetration testing or exploit vulnerabilities.

## Future Enhancements

- OWASP ZAP integration
- Advanced security header validation
- Improved URL and destination validation
- Risk scoring and severity classification
- Scan history
- Enhanced dashboard
- More comprehensive security testing

## Disclaimer

This project is developed for educational purposes. Scan only websites you own or have explicit authorization to assess.

## Author

Buddigina Chaitanya Mani

Cybersecurity | Application Security | Web Development
