"""
Advanced ML & Visual AI Scanner

Defensive analysis layer for webpage visual/content signals.

Checks:
- Page title
- Login/account related language
- Brand impersonation indicators
- Forms and password fields
- Iframes
- External form actions
- Suspicious visual/content combinations

This is an explainable heuristic AI layer.
It does not declare a website malicious from
one signal alone.
"""

import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


# ============================================================
# SUSPICIOUS TERMS
# ============================================================

AUTH_TERMS = {
    "login",
    "signin",
    "sign in",
    "verify",
    "verification",
    "account",
    "password",
    "confirm",
    "security",
    "payment",
    "billing",
    "wallet",
}

URGENCY_TERMS = {
    "urgent",
    "immediately",
    "act now",
    "verify now",
    "account suspended",
    "account locked",
    "limited time",
}


# ============================================================
# BRAND / IMPERSONATION TERMS
# ============================================================

KNOWN_BRANDS = {
    "paypal",
    "microsoft",
    "google",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "linkedin",
    "github",
}


# ============================================================
# HELPER
# ============================================================

def _contains_terms(text, terms):
    """
    Return unique terms found in text.
    """

    text = text.lower()

    found = []

    for term in terms:
        if term in text:
            found.append(term)

    return sorted(set(found))


# ============================================================
# MAIN FUNCTION
# ============================================================

def analyze_advanced_ai(url: str) -> dict:
    """
    Perform advanced explainable AI-style webpage analysis.
    """

    result = {
        "module": "Advanced ML & Visual AI",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "prediction": "low_risk",
        "findings": [],
        "data": {
            "page_title": None,
            "headings": 0,
            "forms": 0,
            "password_fields": 0,
            "iframes": 0,
            "external_forms": 0,
            "auth_terms": [],
            "urgency_terms": [],
            "brand_terms": [],
            "visual_risk_signals": [],
        },
        "error": None,
    }

    try:

        # ----------------------------------------------------
        # Validate URL
        # ----------------------------------------------------

        if not isinstance(url, str) or not url.strip():

            result["status"] = "failed"
            result["severity"] = "unknown"
            result["prediction"] = "unknown"
            result["error"] = "URL is empty."

            return result

        url = url.strip()

        parsed = urlparse(url)

        if not parsed.hostname:

            result["status"] = "failed"
            result["severity"] = "unknown"
            result["prediction"] = "unknown"
            result["error"] = (
                "Hostname could not be detected."
            )

            return result

        hostname = parsed.hostname.lower()

        # ----------------------------------------------------
        # Request webpage
        # ----------------------------------------------------

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent":
                    "Smart-Phishing-Detection-System/1.0"
            },
        )

        # ----------------------------------------------------
        # Parse HTML
        # ----------------------------------------------------

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        page_title = ""

        if soup.title:
            page_title = soup.title.get_text(
                " ",
                strip=True
            )

        result["data"]["page_title"] = page_title

        # ----------------------------------------------------
        # Page text
        # ----------------------------------------------------

        page_text = soup.get_text(
            " ",
            strip=True
        )

        combined_text = (
            page_title
            + " "
            + page_text
        ).lower()

        # ----------------------------------------------------
        # Headings
        # ----------------------------------------------------

        headings = soup.find_all(
            ["h1", "h2", "h3"]
        )

        result["data"]["headings"] = len(
            headings
        )

        # ----------------------------------------------------
        # Forms
        # ----------------------------------------------------

        forms = soup.find_all("form")

        result["data"]["forms"] = len(
            forms
        )

        # ----------------------------------------------------
        # Password fields
        # ----------------------------------------------------

        password_fields = soup.find_all(
            "input",
            {
                "type": re.compile(
                    "^password$",
                    re.I
                )
            },
        )

        result["data"]["password_fields"] = len(
            password_fields
        )

        # ----------------------------------------------------
        # Iframes
        # ----------------------------------------------------

        iframes = soup.find_all("iframe")

        result["data"]["iframes"] = len(
            iframes
        )

        # ----------------------------------------------------
        # External form actions
        # ----------------------------------------------------

        external_forms = 0

        for form in forms:

            action = form.get(
                "action",
                ""
            ).strip()

            if not action:
                continue

            absolute_action = urljoin(
                url,
                action
            )

            action_host = urlparse(
                absolute_action
            ).hostname

            if (
                action_host
                and action_host.lower()
                != hostname
            ):
                external_forms += 1

        result["data"][
            "external_forms"
        ] = external_forms

        # ----------------------------------------------------
        # Authentication terms
        # ----------------------------------------------------

        auth_terms = _contains_terms(
            combined_text,
            AUTH_TERMS
        )

        result["data"]["auth_terms"] = auth_terms

        # ----------------------------------------------------
        # Urgency terms
        # ----------------------------------------------------

        urgency_terms = _contains_terms(
            combined_text,
            URGENCY_TERMS
        )

        result["data"][
            "urgency_terms"
        ] = urgency_terms

        # ----------------------------------------------------
        # Brand terms
        # ----------------------------------------------------

        brand_terms = _contains_terms(
            combined_text,
            KNOWN_BRANDS
        )

        result["data"][
            "brand_terms"
        ] = brand_terms

        # ====================================================
        # VISUAL / CONTENT RISK SIGNALS
        # ====================================================

        visual_signals = []

        # ----------------------------------------------------
        # Password + auth language
        # ----------------------------------------------------

        if (
            result["data"]["password_fields"] > 0
            and len(auth_terms) >= 2
        ):

            result["score"] += 15

            visual_signals.append(
                "credential_collection"
            )

            result["findings"].append({
                "type": "warning",
                "title": "Credential collection indicators",
                "message": (
                    "The webpage contains password "
                    "fields together with multiple "
                    "account or authentication terms."
                ),
            })

        # ----------------------------------------------------
        # External form
        # ----------------------------------------------------

        if external_forms > 0:

            result["score"] += 15

            visual_signals.append(
                "external_form_action"
            )

            result["findings"].append({
                "type": "warning",
                "title": "External form destination",
                "message": (
                    "At least one form submits data "
                    "to a different hostname."
                ),
            })

        # ----------------------------------------------------
        # Iframes
        # ----------------------------------------------------

        if len(iframes) >= 3:

            result["score"] += 5

            visual_signals.append(
                "multiple_iframes"
            )

            result["findings"].append({
                "type": "info",
                "title": "Multiple embedded frames",
                "message": (
                    "The webpage contains several "
                    "embedded frames."
                ),
            })

        # ----------------------------------------------------
        # Urgency + credential language
        # ----------------------------------------------------

        if (
            urgency_terms
            and auth_terms
        ):

            result["score"] += 15

            visual_signals.append(
                "urgency_authentication_combination"
            )

            result["findings"].append({
                "type": "warning",
                "title": "Urgency and authentication language",
                "message": (
                    "The webpage combines urgent messaging "
                    "with account or authentication terms."
                ),
            })

        # ----------------------------------------------------
        # Brand + credential language
        # ----------------------------------------------------

        if (
            brand_terms
            and auth_terms
        ):

            result["score"] += 10

            visual_signals.append(
                "brand_authentication_combination"
            )

            result["findings"].append({
                "type": "info",
                "title": "Brand and authentication indicators",
                "message": (
                    "Known brand-related terms appear "
                    "together with authentication language. "
                    "This requires contextual review."
                ),
            })

        # ----------------------------------------------------
        # Password form on HTTP
        # ----------------------------------------------------

        if (
            parsed.scheme.lower() != "https"
            and result["data"]["password_fields"] > 0
        ):

            result["score"] += 15

            visual_signals.append(
                "password_form_without_https"
            )

            result["findings"].append({
                "type": "warning",
                "title": "Password form without HTTPS",
                "message": (
                    "A password field was detected on "
                    "a page that is not using HTTPS."
                ),
            })

        # ----------------------------------------------------
        # Store signals
        # ----------------------------------------------------

        result["data"][
            "visual_risk_signals"
        ] = visual_signals

        # ----------------------------------------------------
        # Normalize score
        # ----------------------------------------------------

        result["score"] = min(
            max(result["score"], 0),
            100
        )

        # ====================================================
        # SEVERITY
        # ====================================================

        if result["score"] >= 70:

            result["severity"] = "critical"
            result["prediction"] = "high_risk"

        elif result["score"] >= 50:

            result["severity"] = "high"
            result["prediction"] = "high_risk"

        elif result["score"] >= 25:

            result["severity"] = "medium"
            result["prediction"] = "suspicious"

        elif result["score"] > 0:

            result["severity"] = "low"
            result["prediction"] = "low_risk"

        else:

            result["severity"] = "safe"
            result["prediction"] = "low_risk"

        # ----------------------------------------------------
        # No risk indicators
        # ----------------------------------------------------

        if not result["findings"]:

            result["findings"].append({
                "type": "success",
                "title": "No obvious visual AI indicators",
                "message": (
                    "No obvious suspicious visual or "
                    "content combinations were detected."
                ),
            })

        return result

    # ========================================================
    # TIMEOUT
    # ========================================================

    except requests.exceptions.Timeout:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["prediction"] = "unknown"
        result["error"] = (
            "Webpage request timed out."
        )

        result["findings"].append({
            "type": "warning",
            "title": "Visual analysis timed out",
            "message": (
                "The webpage did not respond within "
                "the allowed time."
            ),
        })

        return result

    # ========================================================
    # REQUEST ERROR
    # ========================================================

    except requests.exceptions.RequestException as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["prediction"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Visual analysis unavailable",
            "message": (
                "The webpage could not be retrieved "
                "for advanced analysis."
            ),
        })

        return result

    # ========================================================
    # GENERAL ERROR
    # ========================================================

    except Exception as exc:

        result["status"] = "error"
        result["severity"] = "unknown"
        result["prediction"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Advanced AI analysis failed",
            "message": (
                "The advanced ML and visual analysis "
                "encountered an unexpected error."
            ),
        })

        return result