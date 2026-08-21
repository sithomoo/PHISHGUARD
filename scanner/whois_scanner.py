"""
Domain & WHOIS Analysis Scanner

Defensive domain intelligence checks:
- Registrar
- Creation date
- Expiration date
- Domain age
- Updated date
- Nameservers

Fail-safe:
WHOIS failure does not stop the complete scan.
"""

from datetime import datetime, timezone
from urllib.parse import urlparse

from scanner.network_utils import cached_whois


def _first_value(value):
    """Return the first value if WHOIS returns a list."""

    if isinstance(value, (list, tuple)):
        if not value:
            return None
        return value[0]

    return value


def _format_date(value):
    """Convert WHOIS datetime into a readable string."""

    if isinstance(value, datetime):
        return value.isoformat()

    if value:
        return str(value)

    return None


def _calculate_domain_age(created):
    """Calculate domain age in days."""

    if not isinstance(created, datetime):
        return None

    try:
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)

        return max((now - created).days, 0)

    except Exception:
        return None


def analyze_whois(url: str) -> dict:
    """Analyze basic WHOIS information for a URL."""

    result = {
        "module": "Domain & WHOIS Analysis",
        "status": "unavailable",
        "score": 0,
        "severity": "unknown",
        "findings": [],
        "data": {
            "domain": None,
            "registrar": None,
            "created": None,
            "expires": None,
            "updated": None,
            "domain_age_days": None,
            "nameservers": [],
        },
        "error": None,
    }

    try:
        # -----------------------------------------
        # Parse URL
        # -----------------------------------------

        parsed = urlparse(url.strip())

        hostname = parsed.hostname

        if not hostname:
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = "Hostname could not be detected."

            result["findings"].append({
                "type": "error",
                "title": "Invalid URL",
                "message": (
                    "The hostname could not be extracted "
                    "from the submitted URL."
                ),
            })

            return result

        hostname = hostname.lower()

        result["data"]["domain"] = hostname

        # -----------------------------------------
        # WHOIS lookup
        # -----------------------------------------

        information = cached_whois(hostname)

        # -----------------------------------------
        # Extract WHOIS values
        # -----------------------------------------

        registrar = _first_value(
            getattr(information, "registrar", None)
        )

        created = _first_value(
            getattr(information, "creation_date", None)
        )

        expires = _first_value(
            getattr(information, "expiration_date", None)
        )

        updated = _first_value(
            getattr(information, "updated_date", None)
        )

        nameservers = getattr(
            information,
            "name_servers",
            None
        )

        # -----------------------------------------
        # Normalize nameservers
        # -----------------------------------------

        if nameservers is None:
            nameservers = []

        elif isinstance(nameservers, str):
            nameservers = [nameservers]

        else:
            nameservers = list(nameservers)

        # -----------------------------------------
        # Save data
        # -----------------------------------------

        result["data"]["registrar"] = (
            str(registrar)
            if registrar
            else None
        )

        result["data"]["created"] = _format_date(created)

        result["data"]["expires"] = _format_date(expires)

        result["data"]["updated"] = _format_date(updated)

        result["data"]["nameservers"] = [
            str(server).lower()
            for server in nameservers
            if server
        ]

        # -----------------------------------------
        # Domain age
        # -----------------------------------------

        age_days = _calculate_domain_age(created)

        result["data"]["domain_age_days"] = age_days

        # -----------------------------------------
        # Successful lookup
        # -----------------------------------------

        result["status"] = "success"
        result["severity"] = "safe"

        result["findings"].append({
            "type": "success",
            "title": "WHOIS lookup successful",
            "message": (
                "Domain registration information "
                "was successfully retrieved."
            ),
        })

        # -----------------------------------------
        # Registrar
        # -----------------------------------------

        if registrar:
            result["findings"].append({
                "type": "success",
                "title": "Registrar identified",
                "message": (
                    f"Registrar information is available "
                    f"for {hostname}."
                ),
            })

        else:
            result["findings"].append({
                "type": "info",
                "title": "Registrar unavailable",
                "message": (
                    "WHOIS did not provide registrar "
                    "information."
                ),
            })

        # -----------------------------------------
        # Domain age analysis
        # -----------------------------------------

        if age_days is not None:

            if age_days < 30:

                result["score"] += 20
                result["severity"] = "medium"

                result["findings"].append({
                    "type": "warning",
                    "title": "Very new domain",
                    "message": (
                        "The domain appears to be less than "
                        "30 days old. Domain age alone does "
                        "not prove malicious activity."
                    ),
                })

            elif age_days < 180:

                result["score"] += 10
                result["severity"] = "low"

                result["findings"].append({
                    "type": "info",
                    "title": "Relatively new domain",
                    "message": (
                        "The domain appears relatively new. "
                        "This is only one risk signal."
                    ),
                })

            else:

                years = age_days / 365

                result["findings"].append({
                    "type": "success",
                    "title": "Established domain",
                    "message": (
                        f"The domain is approximately "
                        f"{years:.1f} years old."
                    ),
                })

        else:

            result["findings"].append({
                "type": "info",
                "title": "Domain age unavailable",
                "message": (
                    "A usable domain creation date was "
                    "not provided by WHOIS."
                ),
            })

        # -----------------------------------------
        # Nameservers
        # -----------------------------------------

        if result["data"]["nameservers"]:

            result["findings"].append({
                "type": "success",
                "title": "Nameservers available",
                "message": (
                    "Nameserver information was successfully "
                    "retrieved."
                ),
            })

        # -----------------------------------------
        # Normalize score
        # -----------------------------------------

        result["score"] = min(
            max(result["score"], 0),
            100
        )

        # -----------------------------------------
        # Final severity
        # -----------------------------------------

        if result["score"] >= 50:
            result["severity"] = "high"

        elif result["score"] >= 25:
            result["severity"] = "medium"

        elif result["score"] > 0:
            result["severity"] = "low"

        else:
            result["severity"] = "safe"

        return result

    # -----------------------------------------
    # WHOIS failure
    # -----------------------------------------

    except Exception as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "WHOIS information unavailable",
            "message": (
                "The WHOIS lookup could not be completed. "
                "This does not automatically mean the "
                "domain is malicious."
            ),
        })

        return result