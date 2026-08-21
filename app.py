import io
import json
import os
import time
import socket
import datetime as datetime_module
from datetime import datetime, timezone
from urllib.parse import urlsplit

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_file,
    session,
)

from flask_login import (
    LoginManager,
    login_user,
    logout_user,
    login_required,
    current_user,
)

from dotenv import load_dotenv
from flask_wtf import CSRFProtect

from sqlalchemy import func

from extensions import db
from database.models import User

# Existing scanner backend
from scanner.scan_engine import run_scan


# =========================================================
# LOAD ENVIRONMENT
# =========================================================

load_dotenv()


# =========================================================
# CREATE FLASK APP
# =========================================================

app = Flask(__name__)


# =========================================================
# CONFIGURATION
# =========================================================

app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY",
    "development-secret-key-change-this"
)

app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URL",
    "sqlite:///smart_phishing.db"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_SECURE"] = False

# Protect all state-changing requests, including logout.
csrf = CSRFProtect(app)


# =========================================================
# DATABASE
# =========================================================

db.init_app(app)


# =========================================================
# FLASK LOGIN
# =========================================================

login_manager = LoginManager()

login_manager.init_app(app)

login_manager.login_view = "login"

login_manager.login_message = (
    "Please login to continue."
)

login_manager.login_message_category = "warning"


# =========================================================
# USER LOADER
# =========================================================

@login_manager.user_loader
def load_user(user_id):

    try:
        return db.session.get(
            User,
            int(user_id)
        )

    except (TypeError, ValueError):

        return None


# =========================================================
# CREATE DATABASE TABLES
# =========================================================

with app.app_context():

    db.create_all()


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():

    if current_user.is_authenticated:

        return redirect(
            url_for("dashboard")
        )

    return redirect(
        url_for("login")
    )


# =========================================================
# LOGIN
# =========================================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "GET":
        return render_template("login.html")

    identifier = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    remember = request.form.get("remember") == "on"

    if not identifier or not password:
        flash(
            "Please enter your username/email and password.",
            "error"
        )
        return redirect(url_for("login"))

    identifier_lower = identifier.lower()

    user = db.session.scalar(
        db.select(User).where(
            (func.lower(User.username) == identifier_lower)
            |
            (func.lower(User.email) == identifier_lower)
        )
    )

    if user is None:
        flash(
            "No account was found with that username/email.",
            "error"
        )
        return redirect(url_for("login"))

    if not user.check_password(password):
        flash(
            "Incorrect password. Please try again.",
            "error"
        )
        return redirect(url_for("login"))

    if not user.is_active:
        flash(
            "This account is inactive.",
            "error"
        )
        return redirect(url_for("login"))

    login_user(
        user,
        remember=remember
    )

    flash(
        f"Welcome back, {user.username}!",
        "success"
    )

    return redirect(url_for("dashboard"))


# =========================================================
# REGISTER
# =========================================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "GET":
        return render_template("register.html")

    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not username or not email or not password or not confirm_password:
        flash("Please fill in all fields.", "error")
        return redirect(url_for("register"))

    if len(username) < 3 or len(username) > 50:
        flash(
            "Username must be between 3 and 50 characters.",
            "error"
        )
        return redirect(url_for("register"))

    if len(password) < 8:
        flash(
            "Password must be at least 8 characters long.",
            "error"
        )
        return redirect(url_for("register"))

    if password != confirm_password:
        flash(
            "Passwords do not match.",
            "error"
        )
        return redirect(url_for("register"))

    existing_username = db.session.scalar(
        db.select(User).where(
            func.lower(User.username) == username.lower()
        )
    )

    if existing_username is not None:
        flash(
            "That username is already registered.",
            "error"
        )
        return redirect(url_for("register"))

    existing_email = db.session.scalar(
        db.select(User).where(
            func.lower(User.email) == email
        )
    )

    if existing_email is not None:
        flash(
            "That email address is already registered.",
            "error"
        )
        return redirect(url_for("register"))

    new_user = User(
        username=username,
        email=email,
        is_active=True
    )

    new_user.set_password(password)

    try:
        db.session.add(new_user)
        db.session.commit()

    except Exception:
        db.session.rollback()

        app.logger.exception(
            "Registration failed for username=%s",
            username
        )

        flash(
            "The account could not be created. Please try again.",
            "error"
        )
        return redirect(url_for("register"))

    flash(
        "Account created successfully. You can now sign in.",
        "success"
    )

    return redirect(url_for("login"))


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    logout_user()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(
        url_for("login")
    )


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html"
    )


# =========================================================
# PREPARE SCAN RESULT
# =========================================================

def _extract_hostname(value):
    """Return a hostname from a bare domain, URL, IPv4, or IPv6 input."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"//{raw}"
    try:
        hostname = urlsplit(candidate).hostname
    except ValueError:
        hostname = None
    return (hostname or raw.split("/", 1)[0].split(":", 1)[0]).strip("[]").lower()


def _first_record(value):
    if isinstance(value, (list, tuple)):
        return str(value[0]).strip() if value and str(value[0]).strip() else ""
    return str(value).strip() if value else ""


def _resolve_target_ip(hostname, ipv4, ipv6):
    """Prefer scanner records, then perform one safe standard DNS lookup."""
    record = _first_record(ipv4) or _first_record(ipv6)
    if record:
        return record
    if not hostname:
        return "IP resolution unavailable"
    try:
        return socket.gethostbyname(hostname)
    except (OSError, ValueError):
        return "IP resolution unavailable"


def prepare_scan_result(
    scan_result,
    scanned_url,
    duration
):
    """
    Scanner result ko result.html ke liye
    ek consistent format mein convert karta hai.
    """

    if not isinstance(scan_result, dict):

        scan_result = {}


    # =====================================================
    # DECISION
    # =====================================================

    decision = scan_result.get(
        "decision",
        {}
    )

    if not isinstance(decision, dict):

        decision = {}


    # =====================================================
    # MODULES
    # =====================================================

    modules = scan_result.get(
        "modules",
        {}
    )

    if not isinstance(modules, dict):

        modules = {}


    # =====================================================
    # RISK SCORE
    # =====================================================

    risk_value = decision.get(
        "risk_score",
        decision.get(
            "risk_percentage",
            decision.get(
                "score",
                scan_result.get(
                    "risk_score",
                    scan_result.get(
                        "risk_percentage",
                        scan_result.get(
                            "score",
                            0
                        )
                    )
                )
            )
        )
    )

    try:

        risk_score = float(
            risk_value
        )

    except (
        TypeError,
        ValueError
    ):

        risk_score = 0


    risk_score = max(
        0,
        min(
            risk_score,
            100
        )
    )


    risk_score = round(
        risk_score,
        1
    )


    # =====================================================
    # SECURITY SCORE
    # =====================================================

    security_score = round(
        100 - risk_score,
        1
    )

    # Explicit safe percentage for the SOC verdict panel.
    safety_score = security_score


    # =====================================================
    # SEVERITY
    # =====================================================

    severity = str(
        decision.get(
            "severity",
            scan_result.get(
                "severity",
                ""
            )
        )
    ).lower().strip()


    # If scanner didn't provide severity,
    # calculate it from risk score.

    if severity in {
        "",
        "unknown",
        "none",
        "null"
    }:

        if risk_score >= 80:

            severity = "critical"

        elif risk_score >= 60:

            severity = "high"

        elif risk_score >= 35:

            severity = "medium"

        elif risk_score > 0:

            severity = "low"

        else:

            severity = "safe"


    # =====================================================
    # VERDICT
    # =====================================================

    verdict = decision.get(
        "verdict",
        scan_result.get(
            "verdict"
        )
    )


    if not verdict:

        verdict_map = {

            "safe": "Likely Safe",

            "low": "Low Risk",

            "medium": "Suspicious",

            "high": "High Risk",

            "critical": "Critical Risk",

        }

        verdict = verdict_map.get(
            severity,
            "Unable to Determine"
        )


    # =====================================================
    # SUMMARY
    # =====================================================

    summary = decision.get(
        "summary",
        scan_result.get(
            "summary"
        )
    )


    if not summary:

        summary_map = {

            "safe":
                "No major security problems were detected.",

            "low":
                "A few small warning signs were detected.",

            "medium":
                "Some suspicious signs were detected. Be careful.",

            "high":
                "Important security risks were detected. Avoid sharing sensitive information.",

            "critical":
                "Strong signs of malicious activity were detected. Do not trust this website.",

        }

        summary = summary_map.get(
            severity,
            "The system could not determine the website's security."
        )


    # =====================================================
    # DNS / IP
    # =====================================================

    target_url = str(scan_result.get("url") or scanned_url or "").strip()
    hostname = _extract_hostname(target_url)
    dns_module = modules.get("dns", {})
    if not isinstance(dns_module, dict):
        dns_module = {}
    dns_data = dns_module.get("data", {})
    if not isinstance(dns_data, dict):
        dns_data = {}

    ipv4 = dns_data.get("ipv4", [])
    ipv6 = dns_data.get("ipv6", [])
    if not isinstance(ipv4, list):
        ipv4 = [ipv4] if ipv4 else []
    if not isinstance(ipv6, list):
        ipv6 = [ipv6] if ipv6 else []

    whois_module = modules.get("whois", {})
    if not isinstance(whois_module, dict):
        whois_module = {}
    whois_data = whois_module.get("data", {})
    if not isinstance(whois_data, dict):
        whois_data = {}

    target_ip = _resolve_target_ip(hostname, ipv4, ipv6)

    # =====================================================
    # SSL
    # =====================================================

    ssl_module = modules.get(
        "ssl",
        {}
    )

    if not isinstance(
        ssl_module,
        dict
    ):

        ssl_module = {}


    ssl_data = ssl_module.get(
        "data",
        {}
    )

    if not isinstance(
        ssl_data,
        dict
    ):

        ssl_data = {}


    https_enabled = ssl_data.get(
        "https"
    )

    certificate_valid = ssl_data.get(
        "certificate_valid"
    )


    if https_enabled is True:

        if certificate_valid is False:

            ssl_status = "Invalid Certificate"

        else:

            ssl_status = "success"


    elif https_enabled is False:

        ssl_status = "Not Secure"


    else:

        ssl_status = "N/A"


    # =====================================================
    # INFRASTRUCTURE
    # =====================================================

    infrastructure = modules.get(
        "infrastructure",
        {}
    )

    if not isinstance(
        infrastructure,
        dict
    ):

        infrastructure = {}


    infrastructure_data = infrastructure.get(
        "data",
        {}
    )

    if not isinstance(
        infrastructure_data,
        dict
    ):

        infrastructure_data = {}


    hosting_provider = (
        infrastructure_data.get("hosting_provider")
        or infrastructure_data.get("provider")
        or infrastructure_data.get("host")
        or infrastructure_data.get("server")
        or whois_data.get("registrar")
        or dns_data.get("provider")
        or "Hosting provider not identified"
    )

    geo_location = (
        infrastructure_data.get("geo_location")
        or infrastructure_data.get("location")
        or infrastructure_data.get("country")
        or dns_data.get("country")
        or whois_data.get("country")
        or "Location signal unavailable"
    )

    country_code = (
        infrastructure_data.get("country_code")
        or dns_data.get("country_code")
        or whois_data.get("country_code")
        or "--"
    )


    # =====================================================
    # FINDINGS
    # =====================================================

    findings = decision.get(
        "findings",
        scan_result.get(
            "findings",
            []
        )
    )

    if not isinstance(
        findings,
        list
    ):

        findings = []


    # =====================================================
    # RECOMMENDATIONS
    # =====================================================

    recommendations = decision.get(
        "recommendations",
        scan_result.get(
            "recommendations",
            []
        )
    )

    if not isinstance(
        recommendations,
        list
    ):

        recommendations = []


    # -----------------------------------------------------
    # KEEP RECOMMENDATIONS SHORT
    # -----------------------------------------------------

    cleaned_recommendations = []


    for item in recommendations:

        if not isinstance(
            item,
            dict
        ):
            continue


        title = str(
            item.get(
                "title",
                ""
            )
        ).strip()


        message = str(
            item.get(
                "message",
                ""
            )
        ).strip()


        if not title or not message:

            continue


        # Easy wording for normal users.

        title_replacements = {

            "Review the URL structure":
                "Check the website address",

            "Review threat reputation":
                "Check the website reputation",

            "Review domain registration":
                "Check the domain information",

            "Review technical infrastructure":
                "Check the website technology",

            "Review ML risk indicators":
                "Check the detected warning signs",

            "Review AI-detected indicators":
                "Check the detected warning signs",

            "Review webpage content":
                "Check the page carefully",

            "Check the redirect destination":
                "Check where the link goes",

            "Use a secure HTTPS connection":
                "Use a secure connection",

            "Verify the domain before sharing sensitive information":
                "Check the website address",

        }


        title = title_replacements.get(
            title,
            title
        )


        if title == "Check the website address":

            message = (
                "Make sure the website address is correct "
                "before entering your password or payment details."
            )


        elif title == "Check the website reputation":

            message = (
                "The website has a reputation signal that "
                "should be checked before you trust it."
            )


        elif title == "Check the detected warning signs":

            message = (
                "Some warning signs were detected. "
                "Be careful before sharing personal information."
            )


        elif title == "Use a secure connection":

            message = (
                "Make sure the website uses HTTPS before "
                "entering private information."
            )


        # Remove duplicate recommendations.

        recommendation = {
            "title": title,
            "message": message,
            "priority": item.get(
                "priority",
                "medium"
            ),
            "category": item.get(
                "category",
                "general"
            ),
        }


        if recommendation not in cleaned_recommendations:

            cleaned_recommendations.append(
                recommendation
            )


    # =====================================================
    # DEFAULT USER-FRIENDLY RECOMMENDATION
    # =====================================================

    if not cleaned_recommendations:

        if severity == "safe":

            cleaned_recommendations = [

                {
                    "title":
                        "Check the website address",

                    "message":
                        "The scan found no major problems. "
                        "Still, make sure the website address "
                        "is correct before entering private information.",

                    "priority":
                        "low",

                    "category":
                        "general",
                }

            ]

        elif severity == "low":

            cleaned_recommendations = [

                {
                    "title":
                        "Be a little careful",

                    "message":
                        "A small warning was found. "
                        "Check the website address before "
                        "entering private information.",

                    "priority":
                        "medium",

                    "category":
                        "general",
                }

            ]

        elif severity == "medium":

            cleaned_recommendations = [

                {
                    "title":
                        "Do not share private information",

                    "message":
                        "The website looks suspicious. "
                        "Avoid passwords, payment details "
                        "and other personal information.",

                    "priority":
                        "high",

                    "category":
                        "privacy",
                }

            ]

        elif severity in {
            "high",
            "critical"
        }:

            cleaned_recommendations = [

                {
                    "title":
                        "Do not trust this website",

                    "message":
                        "Strong warning signs were detected. "
                        "Do not enter passwords, payment details "
                        "or other private information.",

                    "priority":
                        "critical",

                    "category":
                        "general",
                }

            ]


    # Keep maximum 3 recommendations.

    cleaned_recommendations = (
        cleaned_recommendations[:3]
    )


    # =====================================================
    # MODULE STATISTICS
    # =====================================================

    total_modules = len(
        modules
    )

    successful_modules = 0

    failed_modules = 0

    unavailable_modules = 0

    risk_modules = 0


    available_statuses = {
        "success",
        "successful",
        "ok",
        "completed",
        "complete",
        "safe",
        "analyzed",
        "available",
    }


    for module_name, module_result in modules.items():

        if not isinstance(
            module_result,
            dict
        ):

            failed_modules += 1

            continue


        status = str(
            module_result.get(
                "status",
                ""
            )
        ).lower().strip()


        if status in available_statuses:

            successful_modules += 1

        elif status == "unavailable":

            unavailable_modules += 1

        else:

            failed_modules += 1


        module_score = module_result.get(
            "score",
            module_result.get(
                "risk_score",
                0
            )
        )


        try:

            module_score = float(
                module_score
            )

        except (
            TypeError,
            ValueError
        ):

            module_score = 0


        if module_score > 10:

            risk_modules += 1


    # =====================================================
    # FINAL RESULT
    # =====================================================

    scan_time = datetime_module.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )


    scan_result["url"] = scanned_url

    scan_result["decision"] = decision

    scan_result["modules"] = modules

    scan_result["findings"] = findings

    scan_result["recommendations"] = (
        cleaned_recommendations
    )

    scan_result["risk_score"] = risk_score

    scan_result["risk_percentage"] = risk_score

    scan_result["security_score"] = (
        security_score
    )

    scan_result["secure_score"] = (
        security_score
    )

    scan_result["security_percentage"] = (
        security_score
    )

    scan_result["secure_percentage"] = (
        security_score
    )

    scan_result["score"] = risk_score

    scan_result["severity"] = severity

    scan_result["verdict"] = verdict

    scan_result["summary"] = summary

    scan_result["target_ip"] = target_ip

    scan_result["ip"] = target_ip

    scan_result["duration"] = (
        f"{duration:.2f} seconds"
    )

    scan_result["ssl_status"] = ssl_status

    scan_result["hosting_provider"] = (
        hosting_provider
    )

    scan_result["geo_location"] = (
        geo_location
    )

    scan_result["scan_time"] = scan_time

    scan_result["timestamp"] = scan_time


    scan_result["stats"] = {

        "total_modules":
            total_modules,

        "successful_modules":
            successful_modules,

        "unavailable_modules":
            unavailable_modules,

        "failed_modules":
            failed_modules,

        "risk_modules":
            risk_modules,

        "healthy_modules":
            max(
                0,
                successful_modules - risk_modules
            ),

    }


    # =====================================================
    # SOC PRESENTATION DATA
    # =====================================================
    def _as_dict(value):
        return value if isinstance(value, dict) else {}

    def _number(value, default=0.0):
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    def _module(*names):
        lowered = {str(k).lower(): v for k, v in modules.items()}
        for name in names:
            candidate = modules.get(name) or lowered.get(name.lower())
            if isinstance(candidate, dict):
                return candidate
        return {}

    def _list(value):
        if isinstance(value, list):
            return [str(v) for v in value if v not in (None, '')]
        if value in (None, ''):
            return []
        return [str(value)]

    def _badge(module):
        status = str(module.get('status', '')).lower()
        sev = str(module.get('severity', '')).lower()
        score = max(0.0, min(100.0, _number(module.get('score', module.get('risk_score', 0)))))
        if status in {'disabled', 'unavailable', 'skipped'}:
            # These checks are optional for some scan types; avoid implying
            # that the website itself is unsafe or that the scan failed.
            return 'OPTIONAL CHECK', 'disabled'
        if sev in {'critical', 'high'} or score >= 70:
            return 'CRITICAL', 'critical'
        if sev in {'medium', 'warning', 'suspicious'} or score >= 30:
            return 'SUSPICIOUS', 'suspicious'
        return 'CLEAN', 'clean'

    # Build a stable ten-signal detection fabric, even when a provider is
    # unavailable or a scanner returns an alternate module key.
    canonical_specs = [
        ("url", "URL Intelligence", ("url", "url_intelligence", "url_scanner")),
        ("ssl", "SSL / TLS", ("ssl", "ssl_scanner", "ssl_analysis")),
        ("dns", "DNS Resolution", ("dns", "dns_scanner", "dns_analysis")),
        ("redirect", "Redirect Analysis", ("redirect", "redirect_scanner", "redirect_analysis")),
        ("content", "Content Analysis", ("content", "content_scanner", "content_analysis")),
        ("reputation", "Threat Reputation", ("reputation", "threat_reputation", "reputation_scanner")),
        ("whois", "WHOIS Intelligence", ("whois", "domain", "whois_scanner", "domain_info")),
        ("infrastructure", "Infrastructure", ("infrastructure", "infra", "infrastructure_scanner")),
        ("ml", "ML Risk Model", ("ml", "machine_learning", "ml_scanner", "model")),
        ("visual_ai", "Visual AI", ("visual_ai", "visual", "ai", "screenshot")),
    ]

    def _module_description(key, module, data, score, badge):
        if badge == 'OPTIONAL CHECK':
            return 'This advanced check was skipped for this scan type and did not affect your overall safety score.'
        status = str(module.get('status', '')).lower()
        if key == 'ssl':
            tls = data.get('tls_version') or data.get('protocol')
            expiry = data.get('expiry_days')
            issuer = data.get('issuer') or data.get('certificate_issuer')
            if tls or expiry is not None or issuer:
                return f"TLS {tls or 'validated'} · certificate expires in {expiry if expiry is not None else 'an undetermined number of'} days · issuer {issuer or 'not reported'}."
            return 'SSL Certificate Valid' if score < 30 else 'SSL certificate requires review.'
        if key == 'dns':
            records = _list(data.get('ipv4')) + _list(data.get('ipv6'))
            return f"DNS resolved {len(records)} address record(s) with response status {data.get('status') or status or 'observed'}." if records else 'DNS resolution returned no address records.'
        if key == 'whois':
            age = data.get('domain_age_days', data.get('age_days'))
            created = data.get('creation_date') or data.get('created')
            registrar = data.get('registrar')
            if age is not None or created or registrar:
                return f"Domain age: {age if age is not None else 'unavailable'} days · created {created or 'unavailable'} · registrar {registrar or 'unavailable'}."
            return 'Clean Domain Age' if score < 30 else 'Domain age or registration data requires review.'
        if key == 'infrastructure':
            provider = data.get('hosting_provider') or data.get('provider') or hosting_provider
            ip_value = data.get('ip') or target_ip
            return f"Hosting provider: {provider or 'unidentified'} · server IP: {ip_value or 'unresolved'}."
        if key == 'url':
            return 'URL structure is consistent with a low-risk target.' if score < 30 else 'URL contains indicators requiring analyst review.'
        if key == 'redirect':
            return 'Redirect chain completed without a high-risk transition.' if score < 30 else 'Redirect chain contains suspicious or unresolved transitions.'
        if key == 'content':
            return 'Page content did not expose high-risk phishing signals.' if score < 30 else 'Page content contains suspicious credential, urgency, or impersonation signals.'
        if key == 'reputation':
            return 'Threat reputation providers reported no active malicious listing.' if score < 30 else 'Threat reputation returned a suspicious or malicious signal.'
        if key == 'ml':
            return 'ML classifier assessed the target as low risk.' if score < 30 else 'ML classifier identified elevated phishing likelihood.'
        if key == 'visual_ai':
            return 'Visual analysis found no high-risk impersonation or credential-harvesting pattern.' if score < 30 else 'Visual analysis identified suspicious brand or credential-harvesting patterns.'
        return str(module.get('summary') or module.get('message') or 'Telemetry processed successfully.')

    module_cards, chart_labels, chart_scores = [], [], []
    for key, label, aliases in canonical_specs:
        module = _module(*aliases)
        data = _as_dict(module.get('data'))
        score = round(max(0.0, min(100.0, _number(module.get('score', module.get('risk_score', 0))))), 1)
        badge, badge_class = _badge(module)
        if not module:
            module = {'status': 'disabled', 'message': 'Optional advanced check was skipped for this scan type.'}
            badge, badge_class = 'OPTIONAL CHECK', 'disabled'
        findings_list = module.get('findings', []) if isinstance(module.get('findings', []), list) else []
        if badge == 'OPTIONAL CHECK':
            plain_summary = 'This optional check was not needed for this scan and did not change your safety score.'
            display_status = 'OPTIONAL CHECK'
            progress_class = 'progress-optional'
        elif score <= 0.0:
            plain_summary = 'No threats found — everything looks clean.'
            display_status = 'CHECKED'
            progress_class = 'progress-clean'
        elif score < 30.0:
            plain_summary = 'Only minor warning signs were found. The website appears mostly safe.'
            display_status = 'REVIEW ADVISED'
            progress_class = 'progress-warning'
        elif score < 70.0:
            plain_summary = 'Some warning signs were found. Be careful with personal information.'
            display_status = 'REVIEW NEEDED'
            progress_class = 'progress-warning'
        else:
            plain_summary = 'Serious warning signs were found. Avoid this website.'
            display_status = 'HIGH RISK'
            progress_class = 'progress-danger'
        module_cards.append({
            'key': key,
            'label': label,
            'status': str(module.get('status', 'unknown')).upper(),
            'display_status': display_status,
            'badge': badge,
            'badge_class': badge_class,
            'progress_class': progress_class,
            'score': score,
            'risk_percentage': score,
            'is_safe': score <= 0.0,
            'findings_count': len(findings_list),
            'summary': _module_description(key, module, data, score, badge),
            'plain_summary': plain_summary,
            'metrics': data,
        })
        chart_labels.append(label)
        chart_scores.append(score)

    ssl_result, dns_result = _module('ssl', 'ssl_scanner', 'ssl_analysis'), _module('dns', 'dns_scanner', 'dns_analysis')
    whois_result = _module('whois', 'domain', 'whois_scanner', 'domain_info')
    infra_result = _module('infrastructure', 'infra', 'infrastructure_scanner')
    ssl_data, dns_data = _as_dict(ssl_result.get('data')), _as_dict(dns_result.get('data'))
    whois_data, infra_data = _as_dict(whois_result.get('data')), _as_dict(infra_result.get('data'))
    ipv4, ipv6 = _list(dns_data.get('ipv4')), _list(dns_data.get('ipv6'))
    ssl_expiry = ssl_data.get('certificate_expires') or ssl_data.get('certificate_expiry') or ssl_data.get('expires') or 'Unavailable'
    expiry_days = ssl_data.get('expiry_days')
    if expiry_days is None and ssl_expiry not in ('Unavailable', None):
        try:
            expiry_days = max(0, (datetime.fromisoformat(str(ssl_expiry).replace('Z', '+00:00')) - datetime.now(timezone.utc)).days)
        except (TypeError, ValueError):
            expiry_days = 'Unavailable'
    dns_status = dns_data.get('status') or dns_result.get('status') or ('resolved' if ipv4 or ipv6 else 'unavailable')

    # Human-readable status copy for the non-technical dashboard.
    if https_enabled is True and certificate_valid is not False:
        ssl_user_status = 'Active HTTPS'
        ssl_user_description = 'Your connection is encrypted.'
    elif https_enabled is True:
        ssl_user_status = 'HTTPS Certificate Review'
        ssl_user_description = 'HTTPS is active, but certificate details need review.'
    else:
        ssl_user_status = 'HTTPS Inactive'
        ssl_user_description = 'The connection is not confirmed as secure.'

    dns_is_resolved = bool(ipv4 or ipv6 or dns_data.get('resolved'))
    dns_user_status = 'DNS Resolved' if dns_is_resolved else 'DNS Unconfirmed'
    dns_user_description = 'Website address matched to a server.' if dns_is_resolved else 'No server match was confirmed.'

    creation_date = whois_data.get('creation_date') or whois_data.get('created') or whois_data.get('domain_created') or 'Unavailable'
    domain_age = whois_data.get('domain_age_days', whois_data.get('age_days', 'Unavailable'))
    if isinstance(domain_age, (int, float)):
        domain_age = f'{int(domain_age):,} days'

    whois_user_status = 'History Available' if str(domain_age) not in {'Unavailable', 'N/A', ''} else 'History Unavailable'
    whois_user_description = 'Domain registration history found.' if whois_user_status == 'History Available' else 'Domain registration history was unavailable.'

    server_ip = infra_data.get('ip') or target_ip
    hosting = infra_data.get('hosting_provider') or infra_data.get('host') or hosting_provider
    location = infra_data.get('geo_location') or infra_data.get('country') or geo_location

    # Prefer a meaningful provider or country in the large infrastructure header.
    unavailable_locations = {
        '',
        'N/A',
        'Unavailable',
        'Location signal unavailable',
    }
    location_display = str(location or '').strip()
    if location_display in unavailable_locations:
        location_display = str(
            hosting
            or country_code
            or 'Infrastructure location unavailable'
        ).strip()

    # If the infrastructure module resolved an IP but the DNS module returned
    # no explicit A records, expose that resolved address as the A record.
    resolved_ipv4 = list(ipv4) if isinstance(ipv4, list) else []
    if not resolved_ipv4 and server_ip:
        candidate_ip = str(server_ip).strip()
        if candidate_ip and candidate_ip not in {
            'N/A',
            'Unavailable',
            'IP resolution unavailable',
            'IP unresolved',
        } and ':' not in candidate_ip:
            resolved_ipv4 = [candidate_ip]

    scan_result['module_cards'] = module_cards
    scan_result['chart_data'] = {
        'labels': chart_labels,
        'scores': [float(score) for score in chart_scores],
    }
    scan_result['module_scores'] = [float(score) for score in chart_scores]
    bounded_risk_score = round(max(0.0, min(100.0, float(risk_score or 0.0))), 1)
    scan_result['risk_score'] = bounded_risk_score
    scan_result['safety_score'] = round(100.0 - bounded_risk_score, 1)
    scan_result['safe_percentage'] = scan_result['safety_score']
    scan_result['zero_threats'] = bounded_risk_score <= 0.0 and not findings
    scan_result['security_details'] = {
        'tls_version': str(ssl_data.get('tls_version') or 'Unavailable'),
        'ssl_user_status': ssl_user_status,
        'ssl_user_description': ssl_user_description,
        'ssl_expiry': str(ssl_expiry), 'expiry_days': expiry_days if expiry_days is not None else 'Unavailable',
        'ssl_issuer': str(ssl_data.get('issuer') or ssl_data.get('certificate_issuer') or 'Unavailable'),
        'target_ip': str(target_ip), 'server_ip': str(server_ip), 'ipv4': resolved_ipv4, 'ipv6': ipv6,
        'dns_status': str(dns_status), 'dns_resolved': dns_is_resolved,
        'dns_user_status': dns_user_status,
        'dns_user_description': dns_user_description,
        'domain_age': str(domain_age), 'creation_date': str(creation_date),
        'whois_user_status': whois_user_status,
        'whois_user_description': whois_user_description,
        'registrar': str(whois_data.get('registrar') or 'Unavailable'), 'whois_domain': str(whois_data.get('domain') or scanned_url),
        'geo_location': str(location_display), 'hosting_provider': str(hosting),
        'country_code': str(infra_data.get('country_code') or country_code),
    }
    # Keep IoC IP indicators consistent with the infrastructure and DNS cards.
    # When DNS returns no A records, use the validated server_ip fallback.
    ioc_ips = list(resolved_ipv4)
    if isinstance(ipv6, list):
        ioc_ips.extend(ipv6)

    scan_result['iocs'] = {
        'urls': [scanned_url],
        'ips': ioc_ips,
        'domains': [str(whois_data.get('domain') or '')]
        if whois_data.get('domain')
        else [],
    }
    return scan_result


# =========================================================
# SCAN
# =========================================================

@app.route(
    "/scan",
    methods=["POST"]
)
@login_required
def scan():

    scanned_url = request.form.get(
        "url",
        ""
    ).strip()


    # =====================================================
    # EMPTY URL
    # =====================================================

    if not scanned_url:

        flash(
            "Please enter a URL to scan.",
            "error"
        )

        return redirect(
            url_for("dashboard")
        )


    # =====================================================
    # URL LENGTH
    # =====================================================

    try:

        max_url_length = int(
            os.getenv(
                "MAX_URL_LENGTH",
                "2048"
            )
        )

    except ValueError:

        max_url_length = 2048


    if len(scanned_url) > max_url_length:

        flash(
            "The URL is too long.",
            "error"
        )

        return redirect(
            url_for("dashboard")
        )


    # =====================================================
    # ADD HTTPS
    # =====================================================

    if not scanned_url.startswith(
        (
            "http://",
            "https://"
        )
    ):

        scanned_url = (
            "https://"
            + scanned_url
        )


    # =====================================================
    # RUN SCANNER
    # =====================================================

    start_time = time.perf_counter()


    try:

        scan_result = run_scan(
            scanned_url
        )


    except Exception as exc:

        duration = (
            time.perf_counter()
            - start_time
        )


        app.logger.exception(
            "Scan failed for %s",
            scanned_url
        )


        scan_result = {

            "status":
                "error",

            "url":
                scanned_url,

            "modules":
                {},

            "decision": {

                "score":
                    0,

                "severity":
                    "unknown",

                "verdict":
                    "Unable to Determine",

                "findings":
                    [],

                "recommendations": [

                    {
                        "title":
                            "Scan could not be completed",

                        "message":
                            "Please check the website address "
                            "and try the scan again.",

                        "priority":
                            "medium",

                        "category":
                            "system",
                    }

                ],

            },

            "error":
                str(exc),
        }


        scan_result = prepare_scan_result(
            scan_result,
            scanned_url,
            duration
        )


        session["last_scan_result"] = scan_result
        session["last_scan_url"] = scanned_url

        return render_template(
            "result.html",
            result=scan_result,
            url=scanned_url
        )


    # =====================================================
    # DURATION
    # =====================================================

    duration = (
        time.perf_counter()
        - start_time
    )


    # =====================================================
    # INVALID SCANNER OUTPUT
    # =====================================================

    if not isinstance(
        scan_result,
        dict
    ):

        app.logger.error(
            "Scanner returned invalid data: %r",
            scan_result
        )


        scan_result = {

            "status":
                "error",

            "url":
                scanned_url,

            "modules":
                {},

            "decision": {

                "score":
                    0,

                "severity":
                    "unknown",

                "verdict":
                    "Unable to Determine",

                "findings":
                    [],

                "recommendations": [

                    {
                        "title":
                            "Scan could not be completed",

                        "message":
                            "The scanner returned an invalid result. "
                            "Please try again.",

                        "priority":
                            "medium",

                        "category":
                            "system",
                    }

                ],

            },

        }


    # =====================================================
    # NORMALIZE
    # =====================================================

    scan_result = prepare_scan_result(
        scan_result,
        scanned_url,
        duration
    )


    # =====================================================
    # RESULT PAGE
    # =====================================================

    session["last_scan_result"] = scan_result
    session["last_scan_url"] = scanned_url

    return render_template(
        "result.html",
        result=scan_result,
        url=scanned_url
    )



# =========================================================
# DOWNLOAD PDF SECURITY REPORT
# =========================================================

@app.route("/download-report", methods=["POST"])
@login_required
def download_report():
    stored_url = str(session.get("last_scan_url", "")).strip()
    scanned_url = (
        request.form.get("url", "").strip()
        or request.args.get("url", "").strip()
        or stored_url
    )
    stored_result = session.get("last_scan_result")

    if not scanned_url and not isinstance(stored_result, dict):
        flash("Run a scan before downloading the incident report.", "error")
        return redirect(url_for("dashboard"))

    if scanned_url and not scanned_url.startswith(("http://", "https://")):
        scanned_url = "https://" + scanned_url

    if isinstance(stored_result, dict) and stored_url == scanned_url:
        normalized = stored_result
    else:
        started = time.perf_counter()
        try:
            raw_result = run_scan(scanned_url)
            normalized = prepare_scan_result(raw_result, scanned_url, time.perf_counter() - started)
        except Exception:
            app.logger.exception("PDF report generation scan failed for %s", scanned_url)
            normalized = prepare_scan_result({"url": scanned_url, "modules": {}, "decision": {"score": 0, "severity": "unknown"}}, scanned_url, time.perf_counter() - started)

    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from reportlab.lib import colors

    buffer = io.BytesIO()
    pdf = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=0.55 * inch, leftMargin=0.55 * inch, topMargin=0.5 * inch, bottomMargin=0.5 * inch)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("SMART PHISHING DETECTION | SOC INCIDENT REPORT", styles["Title"]),
        Paragraph(f"<b>Target:</b> {normalized.get('url', scanned_url)}", styles["BodyText"]),
        Paragraph(f"<b>Verdict:</b> {normalized.get('verdict', 'Unable to Determine')} &nbsp; <b>Risk:</b> {normalized.get('risk_score', 0)}/100 &nbsp; <b>Severity:</b> {normalized.get('severity', 'unknown').upper()}", styles["BodyText"]),
        Paragraph(f"<b>Generated:</b> {normalized.get('scan_time', '')} &nbsp; <b>Duration:</b> {normalized.get('duration', '')}", styles["BodyText"]),
        Spacer(1, 0.16 * inch),
        Paragraph(str(normalized.get("summary", "No summary available.")), styles["BodyText"]),
        Spacer(1, 0.16 * inch),
    ]
    details = normalized.get("security_details", {})
    detail_rows = [
        ["TLS / expiry", f"{details.get('tls_version', 'Unavailable')} / {details.get('expiry_days', 'Unavailable')} days"],
        ["Certificate issuer", details.get("ssl_issuer", "Unavailable")],
        ["DNS A records", ", ".join(details.get("ipv4", [])) or "None"],
        ["DNS AAAA records", ", ".join(details.get("ipv6", [])) or "None"],
        ["DNS response", details.get("dns_status", "Unavailable")],
        ["Server IP / provider", f"{details.get('server_ip', 'N/A')} / {details.get('hosting_provider', 'Unavailable')}"],
        ["WHOIS age / created", f"{details.get('domain_age', 'Unavailable')} / {details.get('creation_date', 'Unavailable')}"],
        ["Registrar / location", f"{details.get('registrar', 'Unavailable')} / {details.get('geo_location', 'Unavailable')}"],
    ]
    table = Table(detail_rows, colWidths=[1.65 * inch, 5.0 * inch])
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eaf2f8")), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c7d3dd")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.extend([table, Spacer(1, 0.18 * inch), Paragraph("Module results", styles["Heading2"])])
    module_rows = [["Module", "Status", "Risk", "Findings"]]
    for module in normalized.get("module_cards", []):
        module_rows.append([module.get("label"), module.get("badge"), f"{module.get('score', 0)}/100", str(module.get("findings_count", 0))])
    module_table = Table(module_rows, colWidths=[3.0 * inch, 1.2 * inch, 1.0 * inch, 1.0 * inch], repeatRows=1)
    module_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c7d3dd")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(module_table)
    story.extend([Spacer(1, 0.18 * inch), Paragraph("Indicators of Compromise (IOCs)", styles["Heading2"])])
    iocs = normalized.get("iocs", {})
    for label, values in (("URLs", iocs.get("urls", [])), ("IP addresses", iocs.get("ips", [])), ("Domains", iocs.get("domains", []))):
        story.append(Paragraph(f"<b>{label}:</b> {', '.join(map(str, values)) or 'None observed'}", styles["BodyText"]))
    story.extend([Spacer(1, 0.18 * inch), Paragraph("Remediation steps", styles["Heading2"])])
    for recommendation in normalized.get("recommendations", []):
        story.append(Paragraph(f"• <b>{recommendation.get('title', 'Action')}:</b> {recommendation.get('message', '')}", styles["BodyText"]))
    pdf.build(story)
    buffer.seek(0)
    return send_file(buffer, mimetype="application/pdf", as_attachment=True, download_name="smart-phishing-security-report.pdf")


# =========================================================
# 404
# =========================================================

@app.errorhandler(404)
def page_not_found(error):

    return render_template(
        "404.html"
    ), 404


# =========================================================
# 500
# =========================================================

@app.errorhandler(500)
def internal_server_error(error):

    app.logger.exception(
        "Internal server error"
    )

    return render_template(
        "500.html"
    ), 500


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":
    app.run(
        debug=os.environ.get("FLASK_DEBUG", "0").lower() in {"1", "true", "yes", "on"},
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
    )