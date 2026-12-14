
from scanner import scan_website
from header_checker import check_security_headers

result = scan_website("https://example.com")

if "error" in result:
    print(result["error"])

else:
    headers = result["headers"]

    analysis = check_security_headers(headers)

    print("\n--- SECURITY HEADER ANALYSIS ---")

    for item in analysis:
        print("\nHeader:", item["header"])
        print("Status:", item["status"])
        print("Value:", item["value"])
        print("Purpose:", item["description"])
