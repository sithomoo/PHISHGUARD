"""
Smart Phishing Detection System
Decision Engine

Responsibilities:
- Combine scanner results
- Calculate final risk score
- Calculate security score
- Determine severity
- Generate simple recommendations
- Generate findings
- Provide module status
- Fail safely
"""

# ============================================================
# SCORE LIMITS
# ============================================================

MIN_SCORE = 0
MAX_SCORE = 100


# ============================================================
# MODULE WEIGHTS
# ============================================================

MODULE_WEIGHTS = {
    "url": 1.00,
    "ssl": 0.90,
    "dns": 0.80,
    "redirect": 1.00,
    "content": 1.10,
    "reputation": 1.40,
    "whois": 0.90,
    "infrastructure": 0.90,
    "ml": 1.30,
    "advanced_ai": 1.20,
    "security_headers": 1.00,
}


# ============================================================
# FRIENDLY MODULE NAMES
# ============================================================

MODULE_NAMES = {
    "url": "URL Intelligence",
    "ssl": "SSL / HTTPS Verification",
    "dns": "DNS Analysis",
    "redirect": "Redirect Analysis",
    "content": "Website Content Analysis",
    "reputation": "Threat Reputation",
    "whois": "Domain Information",
    "infrastructure": "Technical Infrastructure",
    "ml": "ML Risk Detection",
    "advanced_ai": "Advanced AI Analysis",
    "security_headers": "Security Headers",
}


# ============================================================
# SCORE HELPER
# ============================================================

def _clamp(value, minimum=MIN_SCORE, maximum=MAX_SCORE):

    try:
        value = float(value)
    except (TypeError, ValueError):
        value = 0

    return max(
        minimum,
        min(value, maximum)
    )


# ============================================================
# STATUS HELPER
# ============================================================

def _is_available(status):

    if not status:
        return False

    status = str(status).lower().strip()

    return status in {
        "success",
        "successful",
        "ok",
        "completed",
        "complete",
        "safe",
        "analyzed",
        "available",
    }


# ============================================================
# SEVERITY
# ============================================================

def _severity_from_score(score):

    score = _clamp(score)

    if score >= 80:
        return "critical"

    if score >= 60:
        return "high"

    if score >= 35:
        return "medium"

    if score > 0:
        return "low"

    return "safe"


# ============================================================
# VERDICT
# ============================================================

def _verdict_from_severity(severity):

    verdicts = {
        "safe": "Likely Safe",
        "low": "Low Risk",
        "medium": "Suspicious",
        "high": "High Risk",
        "critical": "Critical Risk",
        "unknown": "Unable to Determine",
    }

    return verdicts.get(
        severity,
        "Unable to Determine"
    )


# ============================================================
# SIMPLE USER SUMMARY
# ============================================================

def _summary_from_severity(severity):

    summaries = {

        "safe": (
            "No major security problems were found. "
            "The website appears safe based on the completed checks."
        ),

        "low": (
            "A small warning was found. "
            "The website looks mostly safe, but stay careful."
        ),

        "medium": (
            "Some suspicious signs were found. "
            "Be careful and avoid sharing sensitive information."
        ),

        "high": (
            "Important security problems were found. "
            "Avoid entering passwords, payment details or personal information."
        ),

        "critical": (
            "Strong signs of a dangerous or phishing website were found. "
            "Do not use this website."
        ),

        "unknown": (
            "The system could not complete enough checks "
            "to decide whether the website is safe."
        ),
    }

    return summaries.get(
        severity,
        summaries["unknown"]
    )


# ============================================================
# UI STATUS
# ============================================================

def _ui_status(score, status):

    if status == "unavailable":
        return "unavailable"

    if status == "error":
        return "error"

    score = _clamp(score)

    if score <= 10:
        return "good"

    if score <= 34:
        return "info"

    if score <= 59:
        return "warning"

    if score <= 79:
        return "danger"

    return "critical"


# ============================================================
# MODULE MESSAGE
# ============================================================

def _module_message(score, status):

    if status == "unavailable":
        return "This check was not available."

    if status == "error":
        return "This check could not be completed."

    if score <= 10:
        return "No major problem found."

    if score <= 34:
        return "A small warning was found."

    if score <= 59:
        return "Some suspicious signs were found."

    if score <= 79:
        return "Important security problems were found."

    return "Serious security problems were found."


# ============================================================
# RECOMMENDATION HELPER
# ============================================================

def _add_recommendation(
    recommendations,
    title,
    message,
    priority="medium",
    category="general"
):

    item = {
        "title": title,
        "message": message,
        "priority": priority,
        "category": category,
    }

    if item not in recommendations:
        recommendations.append(item)


# ============================================================
# FINDING HELPER
# ============================================================

def _add_finding(
    findings,
    module_name,
    finding
):

    if not isinstance(finding, dict):
        return

    item = dict(finding)

    item["module"] = module_name

    if "type" not in item:
        item["type"] = "info"

    if "title" not in item:
        item["title"] = "Security Finding"

    if "message" not in item:
        item["message"] = "Security information detected."

    if item not in findings:
        findings.append(item)


# ============================================================
# ANALYZE RESULTS
# ============================================================

def analyze_results(results):

    final = {

        "status": "success",

        "score": 0,
        "risk_score": 0,
        "risk_percentage": 0,

        "secure_score": 100,
        "secure_percentage": 100,

        "severity": "safe",
        "verdict": "Likely Safe",

        "summary": (
            "No major security problems were found."
        ),

        "modules": {},

        "findings": [],

        "recommendations": [],

        "stats": {
            "total_modules": 0,
            "successful_modules": 0,
            "unavailable_modules": 0,
            "failed_modules": 0,
            "risk_modules": 0,
            "healthy_modules": 0,
        },

        "score_details": {},

        "error": None,
    }

    try:

        # ====================================================
        # VALIDATION
        # ====================================================

        if not isinstance(results, dict):

            final["status"] = "failed"
            final["severity"] = "unknown"
            final["verdict"] = "Unable to Determine"

            final["summary"] = (
                "Scanner results were not provided correctly."
            )

            final["error"] = (
                "Scanner results must be a dictionary."
            )

            return final

        # ====================================================
        # SAVE MODULE RESULTS
        # ====================================================

        final["modules"] = results

        final["stats"]["total_modules"] = len(results)

        weighted_total = 0.0
        total_weight = 0.0

        successful_scores = []

        # ====================================================
        # PROCESS MODULES
        # ====================================================

        for module_name, result in results.items():

            if not isinstance(result, dict):

                final["stats"]["failed_modules"] += 1

                final["score_details"][module_name] = {
                    "name": MODULE_NAMES.get(
                        module_name,
                        module_name.replace("_", " ").title()
                    ),
                    "score": 0,
                    "weight": MODULE_WEIGHTS.get(
                        module_name,
                        1.0
                    ),
                    "weighted_score": 0,
                    "status": "error",
                    "severity": "unknown",
                    "ui_status": "error",
                    "message": "Invalid scanner response.",
                }

                continue

            # ------------------------------------------------
            # STATUS
            # ------------------------------------------------

            status = str(
                result.get(
                    "status",
                    "unknown"
                )
            ).lower().strip()

            # ------------------------------------------------
            # SCORE
            # ------------------------------------------------

            raw_score = result.get(
                "score",
                result.get(
                    "risk_score",
                    result.get(
                        "risk_percentage",
                        0
                    )
                )
            )

            try:
                score = float(raw_score)
            except (
                TypeError,
                ValueError
            ):
                score = 0

            score = _clamp(score)

            # ------------------------------------------------
            # SEVERITY
            # ------------------------------------------------

            severity = str(
                result.get(
                    "severity",
                    ""
                )
            ).lower().strip()

            if severity in {
                "",
                "unknown",
                "none",
                "null",
            }:

                severity = _severity_from_score(score)

            # ------------------------------------------------
            # STATISTICS
            # ------------------------------------------------

            if _is_available(status):

                final["stats"][
                    "successful_modules"
                ] += 1

            elif status == "unavailable":

                final["stats"][
                    "unavailable_modules"
                ] += 1

            else:

                final["stats"][
                    "failed_modules"
                ] += 1

            # ------------------------------------------------
            # HEALTHY / RISK MODULE
            # ------------------------------------------------

            if _is_available(status):

                if score <= 10:

                    final["stats"][
                        "healthy_modules"
                    ] += 1

                else:

                    final["stats"][
                        "risk_modules"
                    ] += 1

            # ------------------------------------------------
            # WEIGHT
            # ------------------------------------------------

            weight = MODULE_WEIGHTS.get(
                module_name,
                1.0
            )

            # ------------------------------------------------
            # UI
            # ------------------------------------------------

            ui_status = _ui_status(
                score,
                status
            )

            module_message = _module_message(
                score,
                status
            )

            # ------------------------------------------------
            # SCORE PARTICIPATION
            # ------------------------------------------------

            if _is_available(status):

                weighted_total += (
                    score * weight
                )

                total_weight += weight

                successful_scores.append(
                    score
                )

            # ------------------------------------------------
            # SCORE DETAILS
            # ------------------------------------------------

            final["score_details"][
                module_name
            ] = {

                "name": MODULE_NAMES.get(
                    module_name,
                    module_name.replace(
                        "_",
                        " "
                    ).title()
                ),

                "score": round(
                    score,
                    1
                ),

                "weight": weight,

                "weighted_score": round(
                    score * weight,
                    2
                ),

                "status": status,

                "severity": severity,

                "ui_status": ui_status,

                "message": module_message,
            }

            # ------------------------------------------------
            # FINDINGS
            # ------------------------------------------------

            findings = result.get(
                "findings",
                []
            )

            if isinstance(
                findings,
                list
            ):

                for finding in findings:

                    _add_finding(
                        final["findings"],
                        module_name,
                        finding
                    )

            # ------------------------------------------------
            # DATA
            # ------------------------------------------------

            data = result.get(
                "data",
                {}
            )

            if not isinstance(
                data,
                dict
            ):

                data = {}

            # =================================================
            # SSL
            # =================================================

            if module_name == "ssl":

                https = data.get(
                    "https",
                    data.get(
                        "valid",
                        None
                    )
                )

                if https is False:

                    _add_finding(
                        final["findings"],
                        module_name,
                        {
                            "type": "danger",
                            "title": "HTTPS is not secure",
                            "message": (
                                "The website does not have valid "
                                "HTTPS protection."
                            )
                        }
                    )

                    _add_recommendation(
                        final["recommendations"],
                        "Do not enter private information",
                        (
                            "Do not enter your password, card details "
                            "or other private information until HTTPS "
                            "is working correctly."
                        ),
                        "high",
                        "ssl"
                    )

            # =================================================
            # DNS
            # =================================================

            if module_name == "dns":

                resolved = data.get(
                    "resolved",
                    None
                )

                if resolved is False:

                    _add_finding(
                        final["findings"],
                        module_name,
                        {
                            "type": "warning",
                            "title": "Website address problem",
                            "message": (
                                "The domain could not be properly found."
                            )
                        }
                    )

                    _add_recommendation(
                        final["recommendations"],
                        "Be careful with this website",
                        (
                            "The website address could not be checked "
                            "properly. Avoid entering private information."
                        ),
                        "medium",
                        "dns"
                    )

            # =================================================
            # URL
            # =================================================

            if module_name == "url" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Check the website address",
                    (
                        "Make sure the website name is correct. "
                        "Fake websites often use strange or misleading addresses."
                    ),
                    "medium",
                    "url"
                )

            # =================================================
            # REDIRECT
            # =================================================

            if module_name == "redirect" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Check where the link takes you",
                    (
                        "Make sure the link opens the website "
                        "you expected."
                    ),
                    "medium",
                    "redirect"
                )

            # =================================================
            # CONTENT
            # =================================================

            if module_name == "content" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Be careful with login forms",
                    (
                        "Do not enter your password or personal "
                        "information if the page looks unusual."
                    ),
                    "medium",
                    "content"
                )

            # =================================================
            # REPUTATION
            # =================================================

            if module_name == "reputation" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Avoid this website for now",
                    (
                        "Security sources found warning signs "
                        "linked to this website."
                    ),
                    "high",
                    "reputation"
                )

            # =================================================
            # WHOIS
            # =================================================

            if module_name == "whois" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Check the website age",
                    (
                        "Be extra careful if the website "
                        "was created recently."
                    ),
                    "medium",
                    "whois"
                )

            # =================================================
            # INFRASTRUCTURE
            # =================================================

            if module_name == "infrastructure" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Review the website setup",
                    (
                        "Some technical settings need attention. "
                        "Avoid sharing private information until verified."
                    ),
                    "medium",
                    "infrastructure"
                )

            # =================================================
            # ML
            # =================================================

            if module_name == "ml" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Be careful with this website",
                    (
                        "The system found website patterns "
                        "that may be linked to phishing."
                    ),
                    "medium",
                    "ml"
                )

            # =================================================
            # ADVANCED AI
            # =================================================

            if module_name == "advanced_ai" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Review the warning signs",
                    (
                        "The advanced security check found "
                        "some unusual website characteristics."
                    ),
                    "medium",
                    "advanced_ai"
                )

            # =================================================
            # SECURITY HEADERS
            # =================================================

            if module_name == "security_headers" and score > 10:

                _add_recommendation(
                    final["recommendations"],
                    "Website security settings need attention",
                    (
                        "Some browser security protections "
                        "may be missing."
                    ),
                    "low",
                    "security_headers"
                )

        # ====================================================
        # FINAL SCORE
        # ====================================================

        if total_weight > 0:

            weighted_average = (
                weighted_total
                / total_weight
            )

        else:

            weighted_average = 0

        highest_score = (
            max(successful_scores)
            if successful_scores
            else 0
        )

        if successful_scores:

            final_score = (
                weighted_average * 0.65
                +
                highest_score * 0.35
            )

        else:

            final_score = 0

        final_score = round(
            _clamp(final_score),
            1
        )

        # ====================================================
        # PERCENTAGES
        # ====================================================

        final["score"] = final_score

        final["risk_score"] = final_score

        final["risk_percentage"] = final_score

        final["secure_score"] = round(
            100 - final_score,
            1
        )

        final["secure_percentage"] = round(
            100 - final_score,
            1
        )

        # ====================================================
        # FINAL SEVERITY
        # ====================================================

        final["severity"] = (
            _severity_from_score(
                final_score
            )
        )

        final["verdict"] = (
            _verdict_from_severity(
                final["severity"]
            )
        )

        final["summary"] = (
            _summary_from_severity(
                final["severity"]
            )
        )

        # ====================================================
        # STRONG REPUTATION OVERRIDE
        # ====================================================

        reputation = results.get(
            "reputation",
            {}
        )

        if isinstance(
            reputation,
            dict
        ):

            try:

                reputation_score = float(
                    reputation.get(
                        "score",
                        0
                    )
                )

            except (
                TypeError,
                ValueError
            ):

                reputation_score = 0

            reputation_status = reputation.get(
                "status",
                ""
            )

            if (
                _is_available(
                    reputation_status
                )
                and reputation_score >= 90
            ):

                final["severity"] = "critical"

                final["verdict"] = "Critical Risk"

                final["summary"] = (
                    "Strong security warning signs were found. "
                    "Do not trust this website."
                )

            elif (
                _is_available(
                    reputation_status
                )
                and reputation_score >= 70
            ):

                final["severity"] = "high"

                final["verdict"] = "High Risk"

                final["summary"] = (
                    "Important security warning signs were found. "
                    "Avoid sharing sensitive information."
                )

        # ====================================================
        # ONLY FEW GENERAL RECOMMENDATIONS
        # ====================================================

        if final["severity"] == "safe":

            _add_recommendation(
                final["recommendations"],
                "Verify the website address",
                (
                    "Before entering a password or payment information, "
                    "make sure the website address is correct."
                ),
                "low",
                "general"
            )

        elif final["severity"] == "low":

            _add_recommendation(
                final["recommendations"],
                "Be a little careful",
                (
                    "A small warning was found. "
                    "Check the website address before entering private information."
                ),
                "medium",
                "general"
            )

        elif final["severity"] == "medium":

            _add_recommendation(
                final["recommendations"],
                "Do not share private information",
                (
                    "Avoid entering passwords, card details "
                    "or personal information until the warning is checked."
                ),
                "high",
                "privacy"
            )

        elif final["severity"] in {
            "high",
            "critical"
        }:

            _add_recommendation(
                final["recommendations"],
                "Do not use this website",
                (
                    "The scan found serious warning signs. "
                    "Use the official website instead."
                ),
                "critical",
                "general"
            )

            _add_recommendation(
                final["recommendations"],
                "Do not enter your information",
                (
                    "Do not enter passwords, card details "
                    "or other private information."
                ),
                "critical",
                "privacy"
            )

        # ====================================================
        # LIMIT RECOMMENDATIONS
        # ====================================================

        # Maximum 3 recommendations on the result page.
        final["recommendations"] = (
            final["recommendations"][:3]
        )

        # ====================================================
        # NO SUCCESSFUL MODULE
        # ====================================================

        if (
            final["stats"]["successful_modules"] == 0
            and final["stats"]["total_modules"] > 0
        ):

            final["status"] = "unavailable"

            final["score"] = 0
            final["risk_score"] = 0
            final["risk_percentage"] = 0

            final["secure_score"] = 0
            final["secure_percentage"] = 0

            final["severity"] = "unknown"

            final["verdict"] = (
                "Unable to Determine"
            )

            final["summary"] = (
                "The system could not complete enough checks "
                "to decide whether the website is safe."
            )

            final["recommendations"] = [
                {
                    "title": "Try the scan again",
                    "message": (
                        "Some security checks could not be completed."
                    ),
                    "priority": "medium",
                    "category": "general",
                }
            ]

        return final

    except Exception as exc:

        # ====================================================
        # FAIL SAFE
        # ====================================================

        final["status"] = "error"

        final["score"] = 0
        final["risk_score"] = 0
        final["risk_percentage"] = 0

        final["secure_score"] = 0
        final["secure_percentage"] = 0

        final["severity"] = "unknown"

        final["verdict"] = (
            "Unable to Determine"
        )

        final["summary"] = (
            "The security analysis could not be completed."
        )

        final["error"] = str(exc)

        final["recommendations"] = [
            {
                "title": "Try the scan again",
                "message": (
                    "Something went wrong during the security check."
                ),
                "priority": "medium",
                "category": "system",
            }
        ]

        return final