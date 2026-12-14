
from scanner import scan_website

# Test using a public example domain
result = scan_website("https://example.com")

print("\n--- SCAN RESULTS ---")

for key, value in result.items():
    print(f"{key}: {value}")
