"""
Main Scan Engine

Runs all available security scanners and sends
their results to the Decision Engine.

Modules:
1. URL Intelligence
2. SSL / HTTPS Verification
3. DNS & IP Analysis
4. Redirect Analysis
5. Content Analysis
6. Threat Reputation
7. Domain & WHOIS Analysis
8. Technical Infrastructure
9. ML Risk Detection
10. Advanced ML & Visual AI

Each module is fail-safe.
If one scanner fails, the remaining scanners continue.
"""

# ============================================================
# SECURITY SCANNERS
# ============================================================

from scanner.url_scanner import analyze_url
from scanner.ssl_scanner import analyze_ssl
from scanner.dns_scanner import analyze_dns
from scanner.redirect_scanner import analyze_redirects
from scanner.content_scanner import analyze_content
from scanner.reputation_scanner import analyze_reputation
from scanner.whois_scanner import analyze_whois
from scanner.infrastructure_scanner import analyze_infrastructure
from scanner.advanced_ai_scanner import analyze_advanced_ai


# ============================================================
# MACHINE LEARNING
# ============================================================

from ml.model import predict_risk


# ============================================================
# DECISION ENGINE
# ============================================================

from engine.decision_engine import analyze_results


# ============================================================
# SAFE SCANNER RUNNER
# ============================================================

def _safe_run(scanner_function, url):
    """
    Run one scanner safely.

    If a scanner crashes, return a structured error
    instead of stopping the complete scan.
    """

    try:

        result = scanner_function(url)

        # ----------------------------------------------------
        # Validate scanner response
        # ----------------------------------------------------

        if isinstance(result, dict):
            return result

        return {
            "module": scanner_function.__name__,
            "status": "error",
            "score": 0,
            "severity": "unknown",
            "findings": [
                {
                    "type": "warning",
                    "title": "Invalid scanner response",
                    "message": (
                        "The security module returned "
                        "an invalid response."
                    ),
                }
            ],
            "data": {},
            "error": (
                "Scanner returned an invalid result."
            ),
        }

    except Exception as exc:

        return {
            "module": scanner_function.__name__,
            "status": "error",
            "score": 0,
            "severity": "unknown",
            "findings": [
                {
                    "type": "warning",
                    "title": "Scanner unavailable",
                    "message": (
                        "This security check could not "
                        "be completed. Other checks "
                        "continued normally."
                    ),
                }
            ],
            "data": {},
            "error": str(exc),
        }


# ============================================================
# MAIN SCAN FUNCTION
# ============================================================

def run_scan(url):
    """
    Run the complete Smart Phishing Detection analysis.

    Returns:

    {
        "status": "...",
        "url": "...",
        "modules": {...},
        "decision": {...},
        "error": None
    }
    """

    # ========================================================
    # URL VALIDATION
    # ========================================================

    if not isinstance(url, str) or not url.strip():

        return {
            "status": "failed",
            "url": url,
            "modules": {},
            "decision": {
                "status": "failed",
                "score": 0,
                "severity": "unknown",
                "verdict": "Unable to Determine",
                "modules": {},
                "findings": [],
                "recommendations": [],
                "stats": {
                    "total_modules": 0,
                    "successful_modules": 0,
                    "unavailable_modules": 0,
                    "failed_modules": 0,
                    "risk_modules": 0,
                },
                "error": "URL is empty.",
            },
            "error": "URL is empty.",
        }

    url = url.strip()

    # ========================================================
    # RESULTS CONTAINER
    # ========================================================

    results = {}

    # ========================================================
    # 01 - URL INTELLIGENCE
    # ========================================================

    results["url"] = _safe_run(
        analyze_url,
        url
    )

    # ========================================================
    # 02 - SSL / HTTPS VERIFICATION
    # ========================================================

    results["ssl"] = _safe_run(
        analyze_ssl,
        url
    )

    # ========================================================
    # 03 - DNS & IP ANALYSIS
    # ========================================================

    results["dns"] = _safe_run(
        analyze_dns,
        url
    )

    # ========================================================
    # 04 - REDIRECT ANALYSIS
    # ========================================================

    results["redirect"] = _safe_run(
        analyze_redirects,
        url
    )

    # ========================================================
    # 05 - CONTENT ANALYSIS
    # ========================================================

    results["content"] = _safe_run(
        analyze_content,
        url
    )

    # ========================================================
    # 06 - THREAT REPUTATION
    # ========================================================

    results["reputation"] = _safe_run(
        analyze_reputation,
        url
    )

    # ========================================================
    # 07 - DOMAIN & WHOIS ANALYSIS
    # ========================================================

    results["whois"] = _safe_run(
        analyze_whois,
        url
    )

    # ========================================================
    # 08 - TECHNICAL INFRASTRUCTURE
    # ========================================================

    results["infrastructure"] = _safe_run(
        analyze_infrastructure,
        url
    )

    # ========================================================
    # 09 - ML RISK DETECTION
    # ========================================================

    results["ml"] = _safe_run(
        predict_risk,
        url
    )

    # ========================================================
    # 10 - ADVANCED ML & VISUAL AI
    # ========================================================

    results["advanced_ai"] = _safe_run(
        analyze_advanced_ai,
        url
    )

    # ========================================================
    # DECISION ENGINE
    # ========================================================

    decision = analyze_results(
        results
    )

    # ========================================================
    # FINAL RESPONSE
    # ========================================================

    return {
        "status": "success",
        "url": url,
        "modules": results,
        "decision": decision,
        "error": None,
    }