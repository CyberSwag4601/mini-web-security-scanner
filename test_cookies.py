
from cookie_checker import check_cookies

sample_cookies = [
    "session_id=abc123; Secure; HttpOnly; SameSite=Lax",

    "user_token=xyz789; Secure; SameSite=None",

    "tracking_id=track123"
]

results = check_cookies(sample_cookies)

print("\n--- COOKIE SECURITY ANALYSIS ---")

if not results:
    print("No cookies found.")

for item in results:

    print("\nCookie:", item["cookie_name"])

    for attribute, value in item["attributes"].items():
        print(attribute + ":", value)
