
def check_security_headers(headers):

    security_headers = {
        "Strict-Transport-Security":
            "Helps enforce secure HTTPS connections",

        "Content-Security-Policy":
            "Helps prevent content injection attacks",

        "X-Content-Type-Options":
            "Helps prevent MIME-type sniffing",

        "X-Frame-Options":
            "Helps prevent clickjacking",

        "Referrer-Policy":
            "Controls referrer information sharing",

        "Permissions-Policy":
            "Controls access to browser features"
    }

    # Normalize header names to lowercase
    normalized_headers = {
        key.lower(): value
        for key, value in headers.items()
    }

    results = []

    for header, description in security_headers.items():

        header_value = normalized_headers.get(header.lower())

        if header_value is not None:
            status = "Present"
            value = header_value

        else:
            status = "Missing"
            value = "Not configured in response"

        results.append({
            "header": header,
            "status": status,
            "value": value,
            "description": description
        })

    return results
