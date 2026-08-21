"""
SSL / HTTPS Security Scanner

Defensive checks for:
- HTTPS availability
- TLS connection
- SSL certificate validity
- Certificate hostname
- Certificate expiry
"""

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse


def analyze_ssl(url: str) -> dict:
    """
    Analyze HTTPS and SSL/TLS certificate information.

    Returns a fail-safe structured result.
    """

    result = {
        "module": "SSL / HTTPS Verification",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "findings": [],
        "data": {
            "https": False,
            "tls_version": None,
            "certificate_valid": None,
            "certificate_expires": None,
            "hostname": None,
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
            result["error"] = "Hostname could not be detected."
            return result

        hostname = hostname.lower()

        result["data"]["hostname"] = hostname

        # -----------------------------------------
        # HTTPS check
        # -----------------------------------------

        if parsed.scheme.lower() != "https":

            result["data"]["https"] = False
            result["score"] = 30
            result["severity"] = "medium"

            result["findings"].append({
                "type": "warning",
                "title": "HTTPS is not enabled",
                "message": (
                    "The submitted URL does not use HTTPS. "
                    "HTTPS protects data while it is transmitted "
                    "between the browser and the website."
                ),
            })

            return result

        result["data"]["https"] = True

        # -----------------------------------------
        # Create secure TLS context
        # -----------------------------------------

        context = ssl.create_default_context()

        # -----------------------------------------
        # Connect to HTTPS server
        # -----------------------------------------

        with socket.create_connection(
            (hostname, 443),
            timeout=10
        ) as raw_socket:

            with context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            ) as tls_socket:

                # TLS version
                result["data"]["tls_version"] = (
                    tls_socket.version()
                )

                # Certificate
                certificate = tls_socket.getpeercert()

        # -----------------------------------------
        # Certificate availability
        # -----------------------------------------

        if not certificate:

            result["status"] = "failed"
            result["score"] = 40
            result["severity"] = "high"

            result["findings"].append({
                "type": "error",
                "title": "Certificate information unavailable",
                "message": (
                    "The TLS connection was established, "
                    "but certificate information could not "
                    "be read."
                ),
            })

            return result

        # -----------------------------------------
        # Certificate expiry
        # -----------------------------------------

        not_after = certificate.get("notAfter")

        if not_after:

            certificate_expiry = datetime.strptime(
                not_after,
                "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)

            result["data"]["certificate_expires"] = (
                certificate_expiry.isoformat()
            )

            now = datetime.now(timezone.utc)

            remaining_days = (
                certificate_expiry - now
            ).days

            # Expired
            if remaining_days < 0:

                result["score"] += 50
                result["severity"] = "critical"
                result["data"]["certificate_valid"] = False

                result["findings"].append({
                    "type": "error",
                    "title": "SSL certificate expired",
                    "message": (
                        "The website's SSL certificate "
                        "has expired."
                    ),
                })

            # Expiring soon
            elif remaining_days <= 30:

                result["score"] += 10
                result["severity"] = "low"
                result["data"]["certificate_valid"] = True

                result["findings"].append({
                    "type": "warning",
                    "title": "Certificate expires soon",
                    "message": (
                        f"The certificate expires in "
                        f"{remaining_days} days."
                    ),
                })

            else:

                result["data"]["certificate_valid"] = True

        # -----------------------------------------
        # Successful HTTPS result
        # -----------------------------------------

        if not result["findings"]:

            result["findings"].append({
                "type": "success",
                "title": "HTTPS and SSL certificate valid",
                "message": (
                    "A secure TLS connection was established "
                    "and the certificate is currently valid."
                ),
            })

        result["score"] = min(
            result["score"],
            100
        )

        return result

    # ---------------------------------------------
    # SSL / TLS errors
    # ---------------------------------------------

    except ssl.SSLCertVerificationError as exc:

        result["status"] = "failed"
        result["score"] = 60
        result["severity"] = "high"

        result["data"]["certificate_valid"] = False

        result["error"] = str(exc)

        result["findings"].append({
            "type": "error",
            "title": "SSL certificate verification failed",
            "message": (
                "The TLS certificate could not be "
                "verified by the local certificate store."
            ),
        })

        return result

    except ssl.SSLError as exc:

        result["status"] = "failed"
        result["score"] = 50
        result["severity"] = "high"

        result["error"] = str(exc)

        result["findings"].append({
            "type": "error",
            "title": "TLS connection error",
            "message": (
                "A secure TLS connection could not "
                "be established."
            ),
        })

        return result

    except socket.timeout:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = "Connection timed out."

        result["findings"].append({
            "type": "warning",
            "title": "SSL check timed out",
            "message": (
                "The website did not respond within "
                "the configured timeout."
            ),
        })

        return result

    except (socket.gaierror, ConnectionError, OSError) as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "SSL check unavailable",
            "message": (
                "The SSL service could not be reached. "
                "This check will not stop the overall analysis."
            ),
        })

        return result

    except Exception as exc:

        result["status"] = "error"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "SSL analysis failed",
            "message": (
                "The SSL module encountered an unexpected "
                "error. Other security checks can continue."
            ),
        })

        return result