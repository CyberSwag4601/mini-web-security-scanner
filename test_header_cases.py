
from header_checker import check_security_headers

# Test 1: All headers present
complete_headers = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()"
}

# Test 2: No security headers
empty_headers = {}

print("--- COMPLETE HEADERS TEST ---")

for item in check_security_headers(complete_headers):
    print(item["header"], ":", item["status"])

print("\n--- EMPTY HEADERS TEST ---")

for item in check_security_headers(empty_headers):
    print(item["header"], ":", item["status"])
