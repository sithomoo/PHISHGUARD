"""
DNS & IP Analysis Scanner

Defensive checks for:
- DNS resolution
- IPv4 addresses
- IPv6 addresses
- Host availability
"""

import socket
from urllib.parse import urlparse

from scanner.network_utils import resolve_host


def analyze_dns(url: str) -> dict:
    """
    Resolve the hostname and collect basic DNS/IP information.

    This module is fail-safe:
    DNS failure does not stop the overall scan.
    """

    result = {
        "module": "DNS & IP Analysis",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "findings": [],
        "data": {
            "hostname": None,
            "ipv4": [],
            "ipv6": [],
            "resolved": False,
        },
        "error": None,
    }

    try:
        # -----------------------------------------
        # Parse URL
        # -----------------------------------------

        parsed = urlparse(url)

        hostname = parsed.hostname

        if not hostname:
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = "Hostname could not be detected."

            result["findings"].append({
                "type": "error",
                "title": "Invalid hostname",
                "message": (
                    "The hostname could not be extracted "
                    "from the submitted URL."
                ),
            })

            return result

        hostname = hostname.lower()

        result["data"]["hostname"] = hostname

        # -----------------------------------------
        # DNS lookup
        # -----------------------------------------

        ipv4_values, ipv6_values = resolve_host(hostname)
        ipv4_addresses = set(ipv4_values)
        ipv6_addresses = set(ipv6_values)

        result["data"]["ipv4"] = sorted(
            ipv4_addresses
        )

        result["data"]["ipv6"] = sorted(
            ipv6_addresses
        )

        # -----------------------------------------
        # Resolution status
        # -----------------------------------------

        if ipv4_addresses or ipv6_addresses:

            result["data"]["resolved"] = True

            result["findings"].append({
                "type": "success",
                "title": "DNS resolution successful",
                "message": (
                    "The hostname successfully resolved "
                    "to one or more IP addresses."
                ),
            })

        else:

            result["status"] = "unavailable"
            result["severity"] = "unknown"

            result["findings"].append({
                "type": "warning",
                "title": "No IP address returned",
                "message": (
                    "The DNS lookup completed but no "
                    "IP address was returned."
                ),
            })

        return result

    # ---------------------------------------------
    # DNS resolution failure
    # ---------------------------------------------

    except socket.gaierror as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "DNS resolution failed",
            "message": (
                "The hostname could not be resolved. "
                "This check is marked unavailable and "
                "will not stop the overall analysis."
            ),
        })

        return result

    # ---------------------------------------------
    # Timeout
    # ---------------------------------------------

    except socket.timeout:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = "DNS lookup timed out."

        result["findings"].append({
            "type": "warning",
            "title": "DNS lookup timed out",
            "message": (
                "The DNS lookup did not complete "
                "within the allowed time."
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
            "title": "DNS analysis failed",
            "message": (
                "The DNS module encountered an unexpected "
                "error. Other analysis modules can continue."
            ),
        })

        return result