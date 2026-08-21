"""
ML Risk Detection Module

Explainable risk scoring for suspicious URL characteristics.

This is a defensive scoring layer. It does NOT declare a
website malicious from one signal alone.
"""

import re
import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_WORDS = {
    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "password",
    "signin",
    "banking",
    "wallet",
    "payment",
}


def _is_ip_address(hostname):
    """Check whether hostname is an IPv4/IPv6 address."""

    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_features(url):
    """Extract explainable features from a URL."""

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    full_url = url.lower()

    subdomain_count = max(
        len(hostname.split(".")) - 2,
        0
    )

    suspicious_words = [
        word
        for word in SUSPICIOUS_WORDS
        if word in full_url
    ]

    special_character_count = sum(
        full_url.count(character)
        for character in ["@", "%", "="]
    )

    hyphen_count = hostname.count("-")

    digit_count = sum(
        character.isdigit()
        for character in hostname
    )

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "is_https": parsed.scheme.lower() == "https",
        "is_ip_address": _is_ip_address(hostname),
        "subdomain_count": subdomain_count,
        "path_length": len(path),
        "query_length": len(query),
        "suspicious_word_count": len(suspicious_words),
        "special_character_count": special_character_count,
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "suspicious_words": suspicious_words,
    }


def predict_risk(url):
    """
    Calculate an explainable ML-style risk score.

    Returns a normalized 0-100 score.
    """

    result = {
        "module": "ML Risk Detection",
        "status": "success",
        "score": 0,
        "severity": "safe",
        "prediction": "low_risk",
        "findings": [],
        "features": {},
        "error": None,
    }

    try:
        if not isinstance(url, str) or not url.strip():
            result["status"] = "failed"
            result["severity"] = "unknown"
            result["prediction"] = "unknown"
            result["error"] = "URL is empty."

            return result

        url = url.strip()

        features = extract_features(url)

        result["features"] = features

        score = 0

        # -----------------------------------------
        # IP address instead of domain
        # -----------------------------------------

        if features["is_ip_address"]:
            score += 25

            result["findings"].append({
                "type": "warning",
                "title": "IP address used as hostname",
                "message": (
                    "The URL uses an IP address instead "
                    "of a conventional domain name."
                ),
            })

        # -----------------------------------------
        # HTTPS
        # -----------------------------------------

        if not features["is_https"]:
            score += 15

            result["findings"].append({
                "type": "warning",
                "title": "HTTPS not detected",
                "message": (
                    "The URL does not use HTTPS."
                ),
            })

        # -----------------------------------------
        # Long URL
        # -----------------------------------------

        if features["url_length"] > 150:
            score += 10

            result["findings"].append({
                "type": "warning",
                "title": "Long URL",
                "message": (
                    "The URL is unusually long and "
                    "deserves additional review."
                ),
            })

        elif features["url_length"] > 100:
            score += 5

        # -----------------------------------------
        # Many subdomains
        # -----------------------------------------

        if features["subdomain_count"] >= 4:
            score += 15

            result["findings"].append({
                "type": "warning",
                "title": "Multiple subdomains",
                "message": (
                    "The URL contains several nested "
                    "subdomains."
                ),
            })

        elif features["subdomain_count"] >= 2:
            score += 5

        # -----------------------------------------
        # Suspicious words
        # -----------------------------------------

        if features["suspicious_word_count"] >= 3:
            score += 20

            result["findings"].append({
                "type": "warning",
                "title": "Multiple suspicious URL terms",
                "message": (
                    "Several terms commonly associated "
                    "with credential or account requests "
                    "were detected."
                ),
            })

        elif features["suspicious_word_count"] > 0:
            score += 5

        # -----------------------------------------
        # Special characters
        # -----------------------------------------

        if features["special_character_count"] >= 5:
            score += 10

            result["findings"].append({
                "type": "warning",
                "title": "Unusual URL characters",
                "message": (
                    "The URL contains a relatively high "
                    "number of special characters."
                ),
            })

        # -----------------------------------------
        # Excessive hyphens
        # -----------------------------------------

        if features["hyphen_count"] >= 4:
            score += 10

            result["findings"].append({
                "type": "info",
                "title": "Multiple domain hyphens",
                "message": (
                    "The hostname contains multiple "
                    "hyphens."
                ),
            })

        # -----------------------------------------
        # Encoded URL indicator
        # -----------------------------------------

        if re.search(
            r"%[0-9a-fA-F]{2}",
            url
        ):
            score += 5

            result["findings"].append({
                "type": "info",
                "title": "Encoded URL characters",
                "message": (
                    "URL encoding was detected. "
                    "Encoding itself is not malicious."
                ),
            })

        # -----------------------------------------
        # Normalize score
        # -----------------------------------------

        score = min(
            max(score, 0),
            100
        )

        result["score"] = score

        # -----------------------------------------
        # Classification
        # -----------------------------------------

        if score >= 70:
            result["severity"] = "critical"
            result["prediction"] = "high_risk"

        elif score >= 50:
            result["severity"] = "high"
            result["prediction"] = "high_risk"

        elif score >= 25:
            result["severity"] = "medium"
            result["prediction"] = "suspicious"

        elif score > 0:
            result["severity"] = "low"
            result["prediction"] = "low_risk"

        else:
            result["severity"] = "safe"
            result["prediction"] = "low_risk"

        # -----------------------------------------
        # Clean result
        # -----------------------------------------

        if not result["findings"]:
            result["findings"].append({
                "type": "success",
                "title": "Low URL risk indicators",
                "message": (
                    "The URL did not show obvious "
                    "suspicious characteristics in "
                    "this ML feature layer."
                ),
            })

        return result

    except Exception as exc:
        result["status"] = "error"
        result["severity"] = "unknown"
        result["prediction"] = "unknown"
        result["error"] = str(exc)

        result["findings"].append({
            "type": "warning",
            "title": "ML analysis failed",
            "message": (
                "The ML feature analysis failed, "
                "but other security modules can continue."
            ),
        })

        return result


# Compatibility alias
analyze_ml = predict_risk
