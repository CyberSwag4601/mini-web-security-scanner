
import requests
from urllib.parse import urlparse
import time


def scan_website(url):

    # Check URL format
    parsed_url = urlparse(url)

    if parsed_url.scheme not in ["http", "https"]:
        return {"error": "Only HTTP and HTTPS URLs are allowed"}

    if not parsed_url.hostname:
        return {"error": "Invalid website URL"}

    try:
        # Start timer
        start_time = time.time()

        # Send HTTP request
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False
        )
        set_cookie_headers = response.raw.headers.getlist("Set-Cookie")

        # Calculate response time
        response_time = round(time.time() - start_time, 2)

        # Collect website information
        results = {
            "url": url,
            "final_url": response.url,
            "status_code": response.status_code,
            "response_time": response_time,
            "headers": dict(response.headers),
            "cookies": set_cookie_headers
        }

        return results

    except requests.exceptions.RequestException as error:
        return {"error": str(error)}
