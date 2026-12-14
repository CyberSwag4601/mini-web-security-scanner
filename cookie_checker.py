
from http.cookies import SimpleCookie


def check_cookies(set_cookie_headers):

    results = []

    for cookie_header in set_cookie_headers:

        cookie = SimpleCookie()

        try:
            cookie.load(cookie_header)

            for name, morsel in cookie.items():

                attributes = {
                    "HttpOnly": bool(morsel["httponly"]),
                    "Secure": bool(morsel["secure"]),
                    "SameSite": morsel["samesite"] or "Missing"
                }

                results.append({
                    "cookie_name": name,
                    "attributes": attributes
                })

        except Exception:
            continue

    return results
