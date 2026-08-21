"""
Redirect Analysis Scanner

Defensive checks for:
- HTTP redirect chain
- Redirect count
- Final destination
- Cross-domain redirects
- Excessive redirects

This module does not follow unsafe local/private
network targets and fails safely on connection errors.
"""

from urllib.parse import urlparse
import ipaddress

import requests


def _is_private_or_local(hostname):
    """Return True if hostname resolves to an obviously local target."""

    if not hostname:
        return True

    hostname = hostname.lower().strip(".")

    if hostname in {
        "localhost",
        "localhost.localdomain",
    }:
        return True

    try:
        ip = ipaddress.ip_address(hostname)

        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
        )

    except ValueError:
        return False


def analyze_redirects(url: str) -> dict:
    """
    Analyze the redirect behavior of a URL.

    Returns a structured result and never allows a
    redirect failure to crash the complete scan.
    """

    result = {
        "module": "Redirect Analysis",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "findings": [],
        "data": {
            "original_url": url,
            "final_url": None,
            "redirect_count": 0,
            "redirect_chain": [],
            "cross_domain_redirect": False,
        },
        "error": None,
    }

    try:
        # -----------------------------------------
        # Basic validation
        # -----------------------------------------

        if not isinstance(url, str) or not url.strip():
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = "URL is empty."

            return result

        url = url.strip()

        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = (
                "Only HTTP and HTTPS URLs are supported."
            )

            return result

        # -----------------------------------------
        # Don't follow obviously local targets
        # -----------------------------------------

        if _is_private_or_local(parsed.hostname):

            result["status"] = "unavailable"
            result["severity"] = "unknown"
            result["error"] = (
                "Local or private network target "
                "was not requested."
            )

            result["findings"].append({
                "type": "info",
                "title": "Redirect check skipped",
                "message": (
                    "Redirect analysis is not performed "
                    "against local or private targets."
                ),
            })

            return result

        # -----------------------------------------
        # HTTP request
        # -----------------------------------------

        response = requests.get(
            url,
            allow_redirects=True,
            timeout=10,
            stream=True,
            headers={
                "User-Agent": (
                    "SmartPhishingDefensiveScanner/1.0"
                )
            },
        )

        try:

            # -------------------------------------
            # Redirect history
            # -------------------------------------

            history = response.history

            result["data"]["redirect_count"] = len(
                history
            )

            chain = []

            for item in history:

                chain.append({
                    "status_code": item.status_code,
                    "url": item.url,
                    "location": item.headers.get(
                        "Location"
                    ),
                })

            result["data"]["redirect_chain"] = chain

            result["data"]["final_url"] = (
                response.url
            )

            # -------------------------------------
            # Excessive redirects
            # -------------------------------------

            if len(history) >= 5:

                result["score"] += 20

                result["severity"] = "medium"

                result["findings"].append({
                    "type": "warning",
                    "title": "Excessive redirects",
                    "message": (
                        f"The URL followed "
                        f"{len(history)} redirects."
                    ),
                })

            elif len(history) >= 3:

                result["score"] += 10

                result["severity"] = "low"

                result["findings"].append({
                    "type": "info",
                    "title": "Multiple redirects",
                    "message": (
                        f"The URL followed "
                        f"{len(history)} redirects."
                    ),
                })

            # -------------------------------------
            # Cross-domain redirect
            # -------------------------------------

            original_host = (
                parsed.hostname or ""
            ).lower()

            final_parsed = urlparse(
                response.url
            )

            final_host = (
                final_parsed.hostname or ""
            ).lower()

            if (
                original_host
                and final_host
                and original_host != final_host
            ):

                result["data"][
                    "cross_domain_redirect"
                ] = True

                result["score"] += 15

                if result["severity"] == "safe":
                    result["severity"] = "medium"

                result["findings"].append({
                    "type": "warning",
                    "title": "Cross-domain redirect",
                    "message": (
                        "The URL ultimately redirected "
                        "to a different hostname. "
                        "Review the destination carefully."
                    ),
                })

            # -------------------------------------
            # No suspicious redirect behavior
            # -------------------------------------

            if not result["findings"]:

                result["findings"].append({
                    "type": "success",
                    "title": "Redirect behavior normal",
                    "message": (
                        "No excessive or cross-domain "
                        "redirect behavior was detected."
                    ),
                })

            result["score"] = min(
                result["score"],
                100
            )

            return result

        finally:

            response.close()

    # ---------------------------------------------
    # Timeout
    # ---------------------------------------------

    except requests.exceptions.Timeout:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = (
            "Request timed out."
        )

        result["findings"].append({
            "type": "warning",
            "title": "Redirect analysis timed out",
            "message": (
                "The website did not respond within "
                "the configured timeout."
            ),
        })

        return result

    # ---------------------------------------------
    # Connection error
    # ---------------------------------------------

    except requests.exceptions.RequestException as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Redirect analysis unavailable",
            "message": (
                "The website could not be reached for "
                "redirect analysis. Other checks can "
                "continue normally."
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
            "title": "Redirect analysis failed",
            "message": (
                "The redirect module encountered an "
                "unexpected error."
            ),
        })

        return result