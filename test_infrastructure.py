from scanner.infrastructure_scanner import analyze_infrastructure


url = "https://example.com"


print("=" * 60)
print("TECHNICAL INFRASTRUCTURE TEST")
print("=" * 60)


result = analyze_infrastructure(url)


print("\nSTATUS:")
print(result.get("status"))


print("\nSCORE:")
print(result.get("score"))


print("\nSEVERITY:")
print(result.get("severity"))


data = result.get("data", {})


print("\n--- TARGET INFORMATION ---")


print("URL:")
print(data.get("url"))


print("Final URL:")
print(data.get("final_url"))


print("Hostname:")
print(data.get("hostname"))


print("IP:")
print(data.get("ip"))


print("Hosting Provider:")
print(data.get("hosting_provider"))


print("Geo Location:")
print(data.get("geo_location"))


print("Server:")
print(data.get("server"))


print("Content Type:")
print(data.get("content_type"))


print("HTTPS:")
print(data.get("https"))


print("\n--- SECURITY HEADERS ---")

print(
    data.get("security_headers")
)


print("\n--- MISSING SECURITY HEADERS ---")

print(
    data.get("missing_security_headers")
)


print("\n--- FINDINGS ---")


for finding in result.get("findings", []):

    print(
        f"[{finding.get('type')}] "
        f"{finding.get('title')}: "
        f"{finding.get('message')}"
    )


print("\n--- RECOMMENDATIONS ---")


for recommendation in result.get(
    "recommendations",
    []
):

    print(
        f"- {recommendation.get('title')}: "
        f"{recommendation.get('message')}"
    )


print("\n" + "=" * 60)
print("TEST COMPLETE")
print("=" * 60)