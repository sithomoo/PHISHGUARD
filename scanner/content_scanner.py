"""
Content Analysis Scanner

Defensive webpage-content analysis.

Checks for:
- Password/login forms
- External forms
- Iframes
- Suspicious JavaScript patterns
- Obfuscated JavaScript indicators
- Phishing-related keywords

This module only analyzes the returned webpage content.
"""

import re
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup


PHISHING_KEYWORDS = [
    "verify your account",
    "verify your identity",
    "confirm your account",
    "account suspended",
    "account locked",
    "login required",
    "security alert",
    "urgent action",
    "reset your password",
    "update your payment",
]


def analyze_content(url: str) -> dict:
    """
    Analyze webpage content for defensive phishing indicators.
    """

    result = {
        "module": "Content Analysis",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "findings": [],
        "data": {
            "page_title": None,
            "forms": 0,
            "password_fields": 0,
            "external_forms": 0,
            "iframes": 0,
            "scripts": 0,
            "suspicious_scripts": 0,
            "phishing_keywords": [],
        },
        "error": None,
    }

    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = (
                "Only HTTP and HTTPS URLs are supported."
            )
            return result

        hostname = (
            parsed.hostname or ""
        ).lower()

        # -----------------------------------------
        # Fetch webpage
        # -----------------------------------------

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            stream=True,
            headers={
                "User-Agent":
                    "SmartPhishingDefensiveScanner/1.0"
            },
        )

        try:
            content_type = response.headers.get(
                "Content-Type",
                ""
            ).lower()

            if "text/html" not in content_type:
                result["status"] = "unavailable"
                result["severity"] = "unknown"
                result["error"] = (
                    "The response does not appear to be HTML."
                )

                result["findings"].append({
                    "type": "info",
                    "title": "HTML content unavailable",
                    "message": (
                        "Content analysis is intended for "
                        "HTML webpages."
                    ),
                })

                return result

            html = response.text

            # -------------------------------------
            # Parse HTML
            # -------------------------------------

            soup = BeautifulSoup(
                html,
                "html.parser"
            )

            # -------------------------------------
            # Page title
            # -------------------------------------

            title = soup.title

            if title:
                result["data"]["page_title"] = (
                    title.get_text(
                        " ",
                        strip=True
                    )[:200]
                )

            # -------------------------------------
            # Forms
            # -------------------------------------

            forms = soup.find_all("form")

            result["data"]["forms"] = len(forms)

            for form in forms:

                password_inputs = form.find_all(
                    "input",
                    attrs={
                        "type": re.compile(
                            r"^password$",
                            re.I
                        )
                    }
                )

                result["data"][
                    "password_fields"
                ] += len(password_inputs)

                action = form.get("action")

                if action:
                    action_parsed = urlparse(
                        action
                    )

                    if (
                        action_parsed.netloc
                        and action_parsed.netloc.lower()
                        != hostname
                    ):
                        result["data"][
                            "external_forms"
                        ] += 1

            # -------------------------------------
            # Password form indicator
            # -------------------------------------

            if result["data"]["password_fields"] > 0:

                result["score"] += 5

                result["findings"].append({
                    "type": "info",
                    "title": "Login/password form detected",
                    "message": (
                        "The webpage contains one or more "
                        "password input fields. This is not "
                        "malicious by itself."
                    ),
                })

            # -------------------------------------
            # External form destinations
            # -------------------------------------

            if result["data"]["external_forms"] > 0:

                result["score"] += 20

                result["findings"].append({
                    "type": "warning",
                    "title": "External form destination",
                    "message": (
                        "A form appears to submit data "
                        "to a different hostname. "
                        "Review the destination carefully."
                    ),
                    "recommendation": (
                        "Verify that form submissions go "
                        "only to an authorized backend."
                    ),
                })

            # -------------------------------------
            # Iframes
            # -------------------------------------

            iframes = soup.find_all("iframe")

            result["data"]["iframes"] = len(
                iframes
            )

            if len(iframes) >= 3:

                result["score"] += 10

                result["findings"].append({
                    "type": "info",
                    "title": "Multiple iframes detected",
                    "message": (
                        f"{len(iframes)} iframes were "
                        "detected. Iframes are not malicious "
                        "by themselves."
                    ),
                })

            # -------------------------------------
            # Scripts
            # -------------------------------------

            scripts = soup.find_all("script")

            result["data"]["scripts"] = len(
                scripts
            )

            suspicious_script_patterns = [
                r"eval\s*\(",
                r"atob\s*\(",
                r"document\.write\s*\(",
                r"fromCharCode\s*\(",
            ]

            suspicious_count = 0

            for script in scripts:

                script_text = (
                    script.get_text(
                        " ",
                        strip=True
                    )
                )

                for pattern in suspicious_script_patterns:

                    if re.search(
                        pattern,
                        script_text,
                        re.I
                    ):
                        suspicious_count += 1
                        break

            result["data"][
                "suspicious_scripts"
            ] = suspicious_count

            if suspicious_count > 0:

                result["score"] += min(
                    suspicious_count * 5,
                    20
                )

                result["findings"].append({
                    "type": "warning",
                    "title": "Potentially obfuscated JavaScript",
                    "message": (
                        f"{suspicious_count} script(s) "
                        "contain patterns that deserve "
                        "manual review."
                    ),
                    "recommendation": (
                        "Review the JavaScript source and "
                        "remove unnecessary obfuscation."
                    ),
                })

            # -------------------------------------
            # Phishing keywords
            # -------------------------------------

            visible_text = soup.get_text(
                " ",
                strip=True
            ).lower()

            detected_keywords = []

            for keyword in PHISHING_KEYWORDS:

                if keyword in visible_text:
                    detected_keywords.append(
                        keyword
                    )

            result["data"][
                "phishing_keywords"
            ] = detected_keywords

            if detected_keywords:

                result["score"] += min(
                    len(detected_keywords) * 5,
                    25
                )

                result["findings"].append({
                    "type": "warning",
                    "title": "Potential phishing language",
                    "message": (
                        "The page contains language "
                        "commonly associated with "
                        "credential or account-verification "
                        "requests."
                    ),
                    "recommendation": (
                        "Verify the site's identity and "
                        "legitimate purpose before entering "
                        "credentials."
                    ),
                })

            # -------------------------------------
            # No concerning indicators
            # -------------------------------------

            if not result["findings"]:

                result["findings"].append({
                    "type": "success",
                    "title": "No obvious content indicators",
                    "message": (
                        "No obvious suspicious content "
                        "patterns were detected."
                    ),
                })

            # -------------------------------------
            # Final severity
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
            "title": "Content analysis timed out",
            "message": (
                "The webpage did not respond within "
                "the configured timeout."
            ),
        })

        return result

    # ---------------------------------------------
    # Request error
    # ---------------------------------------------

    except requests.exceptions.RequestException as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Content analysis unavailable",
            "message": (
                "The webpage could not be retrieved. "
                "Other modules can continue."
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
            "title": "Content analysis failed",
            "message": (
                "The content scanner encountered "
                "an unexpected error."
            ),
        })

        return result