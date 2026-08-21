import os
import base64
import requests
from urllib.parse import urlparse


VT_URL = "https://www.virustotal.com/api/v3/urls"


def analyze_reputation(url: str) -> dict:

    result = {
        "module": "Threat Reputation",
        "status": "unavailable",
        "score": 0,
        "severity": "unknown",
        "findings": [],
        "data": {
            "url": url,
            "domain": None,
            "provider": "VirusTotal",
            "blacklisted": None,
            "reputation": "unavailable",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
        },
        "error": None,
    }

    try:
        # -------------------------------
        # Parse URL
        # -------------------------------

        parsed = urlparse(url.strip())
        domain = parsed.hostname

        if not domain:
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = "Invalid URL."

            result["findings"].append({
                "type": "error",
                "title": "Invalid URL",
                "message": "Could not extract a domain from the URL.",
            })

            return result

        domain = domain.lower()
        result["data"]["domain"] = domain

        # -------------------------------
        # API key
        # -------------------------------

        api_key = os.getenv("THREAT_INTEL_API_KEY")

        if not api_key:
            result["status"] = "unavailable"
            result["data"]["provider"] = "Not configured"

            result["findings"].append({
                "type": "info",
                "title": "Threat reputation unavailable",
                "message": (
                    "No VirusTotal API key is configured."
                ),
            })

            return result

        # -------------------------------
        # Create VirusTotal URL ID
        # -------------------------------

        url_id = base64.urlsafe_b64encode(
            url.strip().encode()
        ).decode().rstrip("=")

        report_url = f"{VT_URL}/{url_id}"

        headers = {
            "x-apikey": api_key,
            "Accept": "application/json",
        }

        # -------------------------------
        # Request report
        # -------------------------------

        response = requests.get(
            report_url,
            headers=headers,
            timeout=15,
        )

        # -------------------------------
        # API errors
        # -------------------------------

        if response.status_code == 404:

            result["status"] = "success"
            result["severity"] = "unknown"
            result["data"]["reputation"] = "not_found"

            result["findings"].append({
                "type": "info",
                "title": "No VirusTotal report found",
                "message": (
                    "VirusTotal does not currently have "
                    "a report for this URL."
                ),
            })

            return result

        if response.status_code == 401:

            result["status"] = "failed"
            result["severity"] = "unknown"
            result["error"] = "Invalid VirusTotal API key."

            result["findings"].append({
                "type": "error",
                "title": "Invalid API key",
                "message": (
                    "The VirusTotal API key was rejected."
                ),
            })

            return result

        if response.status_code == 429:

            result["status"] = "unavailable"
            result["severity"] = "unknown"
            result["error"] = "API rate limit reached."

            result["findings"].append({
                "type": "warning",
                "title": "API rate limit reached",
                "message": (
                    "VirusTotal temporarily limited the request. "
                    "Other modules can continue."
                ),
            })

            return result

        response.raise_for_status()

        # -------------------------------
        # Parse response
        # -------------------------------

        payload = response.json()

        attributes = (
            payload
            .get("data", {})
            .get("attributes", {})
        )

        stats = attributes.get(
            "last_analysis_stats",
            {}
        )

        malicious = int(
            stats.get("malicious", 0)
        )

        suspicious = int(
            stats.get("suspicious", 0)
        )

        harmless = int(
            stats.get("harmless", 0)
        )

        undetected = int(
            stats.get("undetected", 0)
        )

        # -------------------------------
        # Save statistics
        # -------------------------------

        result["status"] = "success"

        result["data"]["malicious"] = malicious
        result["data"]["suspicious"] = suspicious
        result["data"]["harmless"] = harmless
        result["data"]["undetected"] = undetected

        # -------------------------------
        # Calculate reputation score
        # -------------------------------

        if malicious >= 5:

            score = 70
            severity = "critical"
            reputation = "malicious"

            result["data"]["blacklisted"] = True

            result["findings"].append({
                "type": "danger",
                "title": "Malicious detections reported",
                "message": (
                    f"{malicious} security engines "
                    "reported malicious activity."
                ),
            })

        elif malicious >= 2:

            score = 50
            severity = "high"
            reputation = "suspicious"

            result["data"]["blacklisted"] = True

            result["findings"].append({
                "type": "warning",
                "title": "Multiple malicious detections",
                "message": (
                    f"{malicious} security engines "
                    "reported this URL as malicious."
                ),
            })

        elif suspicious > 0:

            score = 30
            severity = "medium"
            reputation = "suspicious"

            result["data"]["blacklisted"] = False

            result["findings"].append({
                "type": "warning",
                "title": "Suspicious reputation signal",
                "message": (
                    f"{suspicious} security engines "
                    "reported suspicious activity."
                ),
            })

        else:

            score = 0
            severity = "safe"
            reputation = "clean"

            result["data"]["blacklisted"] = False

            result["findings"].append({
                "type": "success",
                "title": "No malicious detections reported",
                "message": (
                    "No malicious or suspicious detections "
                    "were reported by the available engines."
                ),
            })

        result["score"] = score
        result["severity"] = severity
        result["data"]["reputation"] = reputation

        return result

    # -------------------------------
    # Network/API failure
    # -------------------------------

    except requests.RequestException as exc:

        result["status"] = "unavailable"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Threat intelligence unavailable",
            "message": (
                "The VirusTotal request could not be completed. "
                "Other security modules can continue."
            ),
        })

        return result

    # -------------------------------
    # Unexpected failure
    # -------------------------------

    except Exception as exc:

        result["status"] = "error"
        result["severity"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "Reputation analysis failed",
            "message": (
                "The reputation module encountered "
                "an unexpected error."
            ),
        })

        return result