
from cookie_checker import check_cookies

test_cases = [
    "session_id=abc123; Secure; HttpOnly; SameSite=Lax",
    "user_token=xyz789; Secure",
    "tracking_id=track123"
]

results = check_cookies(test_cases)

for cookie in results:

    print("\nCookie:", cookie["cookie_name"])

    for attribute, value in cookie["attributes"].items():
        print(attribute, ":", value)
