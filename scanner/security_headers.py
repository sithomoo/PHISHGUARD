"""
Security Headers Scanner

Defensive analysis of HTTP security headers.
"""

from urllib.parse import urlparse

import requests


SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "high",
        "description": "Helps enforce HTTPS connections."
    },
    "Content-Security-Policy": {
        "severity": "high",
        "description": "Helps reduce XSS and unwanted content execution."
    },
    "X-Content-Type-Options": {
        "severity": "medium",
        "description": "Helps prevent MIME-type sniffing."
    },
    "Referrer-Policy": {
        "severity": "low",
        "description": "Controls referrer information sent by the browser."
    },
    "Permissions-Policy": {
        "severity": "low",
        "description": "Controls access to selected browser capabilities."
    },
}


def analyze_security_headers(url: str) -> dict:
    """
    Check common HTTP security headers.

    Network failures are handled safely so the complete
    URL analysis can continue.
    """

    result = {
        "module": "Security Headers",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "findings": [],
        "data": {
            "headers": {},
            "present": [],
            "missing": [],
        },
        "error": None,
    }

    try:
        # -----------------------------------------
        # Validate URL
        # -----------------------------------------

        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = (
                "Only HTTP and HTTPS URLs are supported."
            )
            return result

        # -----------------------------------------
        # Request headers only
        # -----------------------------------------

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            stream=True,
            headers={
                "User-Agent": (
                    "SmartPhishingDefensiveScanner/1.0"
                )
            },
        )

        try:
            response_headers = {
                key.lower(): value
                for key, value in response.headers.items()
            }

            for header_name, info in SECURITY_HEADERS.items():

                value = response_headers.get(
                    header_name.lower()
                )

                if value:

                    result["data"]["headers"][
                        header_name
                    ] = value

                    result["data"]["present"].append(
                        header_name
                    )

                else:

                    result["data"]["missing"].append(
                        header_name
                    )

            # -------------------------------------
            # Score missing headers
            # -------------------------------------

            for header_name in result["data"]["missing"]:

                header_info = SECURITY_HEADERS[
                    header_name
                ]

                severity = header_info["severity"]

                if severity == "high":
                    result["score"] += 15

                elif severity == "medium":
                    result["score"] += 8

                else:
                    result["score"] += 4

                result["findings"].append({
                    "type": "warning",
                    "title": (
                        f"Missing {header_name}"
                    ),
                    "message": (
                        header_info["description"]
                    ),
                    "recommendation": (
                        f"Configure {header_name} "
                        "on the legitimate website."
                    ),
                })

            # -------------------------------------
            # All present
            # -------------------------------------

            if not result["data"]["missing"]:

                result["findings"].append({
                    "type": "success",
                    "title": "Security headers detected",
                    "message": (
                        "The checked security headers "
                        "were present in the response."
                    ),
                })

            # -------------------------------------
            # Severity
            # -------------------------------------

            result["score"] = min(
                result["score"],
                100
            )

            if result["score"] >= 50:
                result["severity"] = "high"

            elif result["score"] >= 25:
                result["severity"] = "medium"

            elif result["score"] > 0:
                result["severity"] = "low"

            else:
                result["severity"] = "safe"

            return result

        finally:

            response.close()

    # ---------------------------------------------
    # Timeout
    # ---------------------------------------------

    except requests.exceptions.Timeout:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = "Request timed out."

        result["findings"].append({
            "type": "warning",
            "title": "Security header check timed out",
            "message": (
                "The website did not respond within "
                "the configured timeout."
            ),
        })

        return result

    # ---------------------------------------------
    # Connection / HTTP errors
    # ---------------------------------------------

    except requests.exceptions.RequestException as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Security headers unavailable",
            "message": (
                "Security headers could not be retrieved. "
                "Other analysis modules can continue."
            ),
        })

        return result

    # ---------------------------------------------
    # Unexpected error
    # ---------------------------------------------

    except Exception as exc:

        result["status"] = "error"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Security header analysis failed",
            "message": (
                "The security header module encountered "
                "an unexpected error."
            ),
        })

        return result