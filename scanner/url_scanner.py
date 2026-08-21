"""
URL Intelligence Scanner
Defensive analysis of a submitted URL.
"""

from urllib.parse import urlparse
import ipaddress
import re


def analyze_url(url: str) -> dict:
    """
    Analyze basic URL characteristics and return
    structured security signals.
    """

    result = {
        "module": "URL Intelligence",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "findings": [],
        "data": {
            "url": url,
            "scheme": None,
            "hostname": None,
            "url_length": len(url),
            "is_https": False,
            "is_ip_address": False,
            "subdomain_count": 0,
        },
        "error": None,
    }

    try:
        # -----------------------------------------
        # Basic validation
        # -----------------------------------------

        if not isinstance(url, str) or not url.strip():
            raise ValueError("URL is empty.")

        url = url.strip()

        if len(url) > 2048:
            result["score"] += 15

            result["findings"].append({
                "type": "warning",
                "title": "Very long URL",
                "message": "The submitted URL is unusually long."
            })

        # -----------------------------------------
        # Parse URL
        # -----------------------------------------

        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            result["status"] = "failed"
            result["error"] = (
                "URL must use HTTP or HTTPS."
            )
            return result

        hostname = parsed.hostname

        if not hostname:
            result["status"] = "failed"
            result["error"] = "Hostname could not be detected."
            return result

        hostname = hostname.lower()

        result["data"]["scheme"] = parsed.scheme
        result["data"]["hostname"] = hostname
        result["data"]["is_https"] = (
            parsed.scheme == "https"
        )

        # -----------------------------------------
        # HTTPS
        # -----------------------------------------

        if parsed.scheme == "http":

            result["score"] += 15

            result["findings"].append({
                "type": "warning",
                "title": "HTTPS not detected",
                "message": (
                    "The submitted URL uses HTTP instead of HTTPS."
                )
            })

        # -----------------------------------------
        # IP address instead of domain
        # -----------------------------------------

        try:

            ipaddress.ip_address(hostname)

            result["data"]["is_ip_address"] = True

            result["score"] += 20

            result["findings"].append({
                "type": "warning",
                "title": "IP address used as hostname",
                "message": (
                    "The URL directly uses an IP address "
                    "instead of a domain name."
                )
            })

        except ValueError:
            pass

        # -----------------------------------------
        # Subdomain analysis
        # -----------------------------------------

        parts = hostname.split(".")

        subdomain_count = max(
            len(parts) - 2,
            0
        )

        result["data"]["subdomain_count"] = (
            subdomain_count
        )

        if subdomain_count >= 4:

            result["score"] += 10

            result["findings"].append({
                "type": "warning",
                "title": "Multiple subdomains",
                "message": (
                    "The hostname contains an unusually "
                    "large number of subdomain levels."
                )
            })

        # -----------------------------------------
        # Suspicious URL characters
        # -----------------------------------------

        suspicious_patterns = [
            r"@",
            r"%40",
            r"%2f",
            r"%5c",
        ]

        suspicious_found = False

        for pattern in suspicious_patterns:

            if re.search(
                pattern,
                url,
                re.IGNORECASE
            ):
                suspicious_found = True
                break

        if suspicious_found:

            result["score"] += 15

            result["findings"].append({
                "type": "warning",
                "title": "Suspicious URL encoding",
                "message": (
                    "The URL contains characters or "
                    "encoding that deserve additional review."
                )
            })

        # -----------------------------------------
        # Suspicious keywords
        # -----------------------------------------

        suspicious_keywords = [
            "login",
            "verify",
            "verification",
            "account",
            "secure",
            "update",
            "password",
            "signin",
            "confirm",
        ]

        keyword_matches = []

        url_lower = url.lower()

        for keyword in suspicious_keywords:

            if keyword in url_lower:
                keyword_matches.append(keyword)

        if keyword_matches:

            result["score"] += min(
                len(keyword_matches) * 3,
                12
            )

            result["findings"].append({
                "type": "info",
                "title": "Sensitive-action keywords",
                "message": (
                    "The URL contains terms commonly "
                    "associated with account or verification pages."
                ),
                "keywords": keyword_matches,
            })

        # -----------------------------------------
        # Final severity
        # -----------------------------------------

        score = min(
            result["score"],
            100
        )

        result["score"] = score

        if score >= 70:
            result["severity"] = "critical"

        elif score >= 50:
            result["severity"] = "high"

        elif score >= 25:
            result["severity"] = "medium"

        elif score > 0:
            result["severity"] = "low"

        else:
            result["severity"] = "safe"

        # -----------------------------------------
        # No problems
        # -----------------------------------------

        if not result["findings"]:

            result["findings"].append({
                "type": "success",
                "title": "No obvious URL anomalies",
                "message": (
                    "No obvious suspicious URL characteristics "
                    "were detected by this module."
                )
            })

        return result

    except Exception as exc:

        result["status"] = "error"

        result["error"] = (
            f"URL analysis failed: {exc}"
        )

        return result