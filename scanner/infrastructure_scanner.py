"""
Technical Infrastructure Scanner

Checks:
- HTTP response
- Final URL after redirects
- Server
- X-Powered-By
- Content-Type
- HTTPS
- Security headers
- Hosting/provider hints
- IP address
- Basic geo-location
- Infrastructure findings
- User-friendly recommendations

Fail-safe:
If one infrastructure check fails, the complete scan continues.
"""

import socket
import requests

from urllib.parse import urlparse

from scanner.network_utils import resolve_first_ipv4


# ============================================================
# SECURITY HEADERS
# ============================================================

SECURITY_HEADERS = {
    "Strict-Transport-Security":
        "HSTS is not present.",

    "Content-Security-Policy":
        "Content Security Policy is not present.",

    "X-Content-Type-Options":
        "X-Content-Type-Options is not present.",

    "X-Frame-Options":
        "X-Frame-Options is not present.",

    "Referrer-Policy":
        "Referrer-Policy is not present.",
}


# ============================================================
# REQUEST SETTINGS
# ============================================================

REQUEST_TIMEOUT = 5

USER_AGENT = (
    "Smart-Phishing-Detection-System/1.0"
)


# ============================================================
# SCORE HELPER
# ============================================================

def _clamp(value, minimum=0, maximum=100):
    """
    Keep score between 0 and 100.
    """

    try:
        value = float(value)
    except (TypeError, ValueError):
        value = 0

    return max(
        minimum,
        min(value, maximum)
    )


# ============================================================
# HOSTNAME HELPER
# ============================================================

def _get_hostname(url):
    """
    Safely extract hostname from URL.
    """

    try:
        parsed = urlparse(url)
        return parsed.hostname

    except Exception:
        return None


# ============================================================
# IP RESOLUTION
# ============================================================

def _resolve_ip(hostname):
    """
    Resolve hostname to IPv4 address.

    Returns:
        IP address or None
    """

    if not hostname:
        return None

    try:

        return resolve_first_ipv4(hostname)

    except (
        socket.gaierror,
        socket.timeout,
        OSError,
    ):

        return None


# ============================================================
# HOSTING PROVIDER DETECTION
# ============================================================

def _detect_hosting_provider(
    hostname,
    headers,
    server
):
    """
    Detect common hosting/CDN/provider hints.

    This is heuristic detection.
    It does not guarantee the actual provider.
    """

    if not hostname:
        return "Unknown"

    hostname_lower = (
        hostname.lower()
    )

    server_lower = (
        str(server or "").lower()
    )

    headers_text = " ".join(
        f"{key}:{value}"
        for key, value in headers.items()
    ).lower()

    combined = (
        hostname_lower
        + " "
        + server_lower
        + " "
        + headers_text
    )

    # Cloudflare
    if (
        "cloudflare" in combined
        or "cf-ray" in headers_text
    ):
        return "Cloudflare"

    # Vercel
    if (
        "vercel" in combined
        or "x-vercel-id" in headers_text
    ):
        return "Vercel"

    # Netlify
    if (
        "netlify" in combined
        or "x-nf-request-id" in headers_text
    ):
        return "Netlify"

    # GitHub Pages
    if (
        "github.io" in hostname_lower
        or "github pages" in combined
    ):
        return "GitHub Pages"

    # AWS
    if any(
        value in combined
        for value in [
            "amazonaws.com",
            "cloudfront",
            "awselb",
        ]
    ):
        return "Amazon Web Services"

    # Google Cloud
    if any(
        value in combined
        for value in [
            "googleusercontent",
            "google cloud",
            "appspot.com",
        ]
    ):
        return "Google Cloud"

    # Azure
    if any(
        value in combined
        for value in [
            "azure",
            "azurewebsites.net",
        ]
    ):
        return "Microsoft Azure"

    # Render
    if "render.com" in hostname_lower:
        return "Render"

    # Railway
    if "railway.app" in hostname_lower:
        return "Railway"

    # Heroku
    if "herokuapp.com" in hostname_lower:
        return "Heroku"

    # DigitalOcean
    if any(
        value in combined
        for value in [
            "digitalocean",
            "ondigitalocean",
        ]
    ):
        return "DigitalOcean"

    # Hostinger
    if "hostinger" in combined:
        return "Hostinger"

    # Nginx
    if "nginx" in server_lower:
        return "Nginx Server"

    # Apache
    if "apache" in server_lower:
        return "Apache Server"

    # IIS
    if (
        "microsoft-iis" in server_lower
        or "iis" in server_lower
    ):
        return "Microsoft IIS"

    # PHP
    if "php" in combined:
        return "PHP Web Server"

    return "Unknown"


# ============================================================
# GEO LOCATION
# ============================================================

def _get_geo_location(ip):
    """
    Try to obtain basic public IP geolocation.

    This is optional and fail-safe.
    If the service is unavailable,
    return Unknown.
    """

    if not ip:
        return "Unknown"

    try:

        response = requests.get(
            f"https://ipapi.co/{ip}/json/",
            timeout=5,
            headers={
                "User-Agent": USER_AGENT
            }
        )

        if response.status_code != 200:
            return "Unknown"

        data = response.json()

        city = data.get(
            "city"
        )

        region = data.get(
            "region"
        )

        country = data.get(
            "country_name"
        )

        parts = []

        if city:
            parts.append(
                str(city)
            )

        if region:
            parts.append(
                str(region)
            )

        if country:
            parts.append(
                str(country)
            )

        if parts:
            return ", ".join(parts)

    except Exception:
        pass

    return "Unknown"


# ============================================================
# MAIN FUNCTION
# ============================================================

def analyze_infrastructure(
    url: str
) -> dict:
    """
    Analyze technical infrastructure.

    Returns a consistent dictionary
    for the Decision Engine.
    """

    result = {

        "module":
            "Technical Infrastructure",

        "status":
            "success",

        "score":
            0,

        "severity":
            "safe",

        "findings":
            [],

        "recommendations":
            [],

        "data": {

            "url":
                url,

            "final_url":
                None,

            "hostname":
                None,

            "ip":
                None,

            "http_status":
                None,

            "server":
                None,

            "content_type":
                None,

            "powered_by":
                None,

            "hosting_provider":
                "Unknown",

            "geo_location":
                "Unknown",

            "https":
                False,

            "security_headers":
                {},

            "missing_security_headers":
                [],

        },

        "error":
            None,
    }


    # ========================================================
    # VALIDATE URL
    # ========================================================

    if (
        not isinstance(url, str)
        or not url.strip()
    ):

        result["status"] = "failed"

        result["severity"] = "unknown"

        result["error"] = (
            "URL is empty."
        )

        result["findings"].append({

            "type":
                "error",

            "title":
                "Invalid URL",

            "message":
                "A valid URL is required."
        })

        result["recommendations"].append({

            "title":
                "Enter a valid URL",

            "message":
                "Enter a complete website URL and try the scan again."
        })

        return result


    url = url.strip()


    # ========================================================
    # ADD HTTPS IF SCHEME IS MISSING
    # ========================================================

    if not url.startswith(
        (
            "http://",
            "https://"
        )
    ):

        url = (
            "https://"
            + url
        )

        result["data"]["url"] = url


    # ========================================================
    # PARSE URL
    # ========================================================

    parsed = urlparse(url)

    hostname = parsed.hostname

    if not hostname:

        result["status"] = "failed"

        result["severity"] = "unknown"

        result["error"] = (
            "Hostname could not be detected."
        )

        result["findings"].append({

            "type":
                "error",

            "title":
                "Invalid hostname",

            "message":
                "The website hostname could not be identified."
        })

        return result


    result["data"]["hostname"] = hostname


    # ========================================================
    # HTTPS CHECK
    # ========================================================

    result["data"]["https"] = (
        parsed.scheme.lower()
        == "https"
    )


    if result["data"]["https"]:

        result["findings"].append({

            "type":
                "success",

            "title":
                "HTTPS detected",

            "message":
                "The submitted URL uses HTTPS."
        })

    else:

        result["score"] += 10

        result["findings"].append({

            "type":
                "warning",

            "title":
                "HTTPS not detected",

            "message":
                "The submitted URL does not use HTTPS."
        })

        result["recommendations"].append({

            "title":
                "Use HTTPS",

            "message":
                "Prefer the HTTPS version of the website before entering sensitive information."
        })


    # ========================================================
    # RESOLVE IP
    # ========================================================

    ip_address = _resolve_ip(
        hostname
    )

    result["data"]["ip"] = (
        ip_address
        or "Unknown"
    )


    if ip_address:

        result["findings"].append({

            "type":
                "success",

            "title":
                "Domain resolved",

            "message":
                f"The hostname resolved to {ip_address}."
        })

    else:

        result["findings"].append({

            "type":
                "warning",

            "title":
                "IP address unavailable",

            "message":
                "The hostname could not be resolved to an IPv4 address."
        })


    # ========================================================
    # HTTP REQUEST
    # ========================================================

    try:

        response = requests.get(

            url,

            timeout=REQUEST_TIMEOUT,

            allow_redirects=True,

            headers={
                "User-Agent":
                    USER_AGENT
            },

        )


    except requests.exceptions.Timeout:

        result["status"] = "unavailable"

        result["severity"] = "unknown"

        result["error"] = (
            "HTTP request timed out."
        )

        result["findings"].append({

            "type":
                "warning",

            "title":
                "Infrastructure check timed out",

            "message":
                "The website did not respond within the allowed time."
        })

        result["recommendations"].append({

            "title":
                "Retry the scan",

            "message":
                "The website may be slow or temporarily unavailable. Try scanning again."
        })

        return result


    except requests.exceptions.RequestException as exc:

        result["status"] = "unavailable"

        result["severity"] = "unknown"

        result["error"] = str(exc)

        result["findings"].append({

            "type":
                "warning",

            "title":
                "Infrastructure check unavailable",

            "message":
                "Technical information could not be retrieved from the website."
        })

        result["recommendations"].append({

            "title":
                "Retry later",

            "message":
                "The website did not respond normally. Try the scan again later."
        })

        return result


    except Exception as exc:

        result["status"] = "error"

        result["severity"] = "unknown"

        result["error"] = str(exc)

        result["findings"].append({

            "type":
                "warning",

            "title":
                "Infrastructure analysis failed",

            "message":
                "An unexpected infrastructure error occurred."
        })

        return result


    # ========================================================
    # FINAL URL AFTER REDIRECT
    # ========================================================

    result["data"]["final_url"] = (
        response.url
    )


    # ========================================================
    # BASIC HTTP INFORMATION
    # ========================================================

    result["data"]["http_status"] = (
        response.status_code
    )

    result["data"]["content_type"] = (
        response.headers.get(
            "Content-Type"
        )
    )

    result["data"]["server"] = (
        response.headers.get(
            "Server"
        )
    )

    result["data"]["powered_by"] = (
        response.headers.get(
            "X-Powered-By"
        )
    )


    # ========================================================
    # HTTP STATUS CHECK
    # ========================================================

    if 200 <= response.status_code < 300:

        result["findings"].append({

            "type":
                "success",

            "title":
                "HTTP response successful",

            "message":
                f"The server returned HTTP {response.status_code}."
        })

    elif 300 <= response.status_code < 400:

        result["findings"].append({

            "type":
                "info",

            "title":
                "HTTP redirect response",

            "message":
                f"The server returned HTTP {response.status_code}."
        })

    else:

        result["score"] += 10

        result["findings"].append({

            "type":
                "warning",

            "title":
                "HTTP error response",

            "message":
                f"The server returned HTTP {response.status_code}."
        })

        result["recommendations"].append({

            "title":
                "Review the website response",

            "message":
                "The server returned an error response. Verify that the final destination is expected."
        })


    # ========================================================
    # RESPONSE HEADERS
    # ========================================================

    response_headers = {
        key.lower(): value
        for key, value
        in response.headers.items()
    }


    # ========================================================
    # SECURITY HEADERS
    # ========================================================

    missing_headers = []

    for header_name in SECURITY_HEADERS:

        header_key = (
            header_name.lower()
        )

        if header_key in response_headers:

            result["data"][
                "security_headers"
            ][header_name] = True

        else:

            result["data"][
                "security_headers"
            ][header_name] = False

            missing_headers.append(
                header_name
            )


    result["data"][
        "missing_security_headers"
    ] = missing_headers


    # ========================================================
    # SECURITY HEADER SCORE
    # ========================================================

    if len(missing_headers) == 0:

        result["findings"].append({

            "type":
                "success",

            "title":
                "Security headers detected",

            "message":
                "All checked security headers were detected."
        })

    elif len(missing_headers) <= 2:

        result["score"] += 3

        result["findings"].append({

            "type":
                "info",

            "title":
                "Some security headers missing",

            "message":
                f"{len(missing_headers)} recommended security header(s) were not detected."
        })

        result["recommendations"].append({

            "title":
                "Improve security headers",

            "message":
                "Consider adding the missing HTTP security headers to strengthen browser-side protection."
        })

    else:

        result["score"] += 7

        result["findings"].append({

            "type":
                "warning",

            "title":
                "Several security headers missing",

            "message":
                f"{len(missing_headers)} recommended security headers were not detected."
        })

        result["recommendations"].append({

            "title":
                "Strengthen HTTP security",

            "message":
                "The website should configure recommended security headers such as CSP, HSTS and clickjacking protection."
        })


    # ========================================================
    # SERVER INFORMATION
    # ========================================================

    if result["data"]["server"]:

        result["findings"].append({

            "type":
                "info",

            "title":
                "Server information detected",

            "message":
                "The website exposes a Server response header."
        })


    # ========================================================
    # X-POWERED-BY
    # ========================================================

    if result["data"]["powered_by"]:

        result["findings"].append({

            "type":
                "info",

            "title":
                "Technology information exposed",

            "message":
                "The website exposes an X-Powered-By header."
        })

        result["recommendations"].append({

            "title":
                "Reduce unnecessary server disclosure",

            "message":
                "Consider removing unnecessary technology-identifying response headers."
        })


    # ========================================================
    # HOSTING PROVIDER
    # ========================================================

    provider = _detect_hosting_provider(

        hostname,

        response.headers,

        result["data"]["server"]

    )

    result["data"][
        "hosting_provider"
    ] = provider


    if provider != "Unknown":

        result["findings"].append({

            "type":
                "info",

            "title":
                "Hosting provider identified",

            "message":
                f"Infrastructure hints suggest {provider}."
        })

    else:

        result["findings"].append({

            "type":
                "info",

            "title":
                "Hosting provider not identified",

            "message":
                "No reliable hosting-provider fingerprint was detected."
        })


    # ========================================================
    # GEO LOCATION
    # ========================================================

    geo_location = _get_geo_location(
        ip_address
    )

    result["data"][
        "geo_location"
    ] = geo_location


    if geo_location != "Unknown":

        result["findings"].append({

            "type":
                "info",

            "title":
                "Approximate location identified",

            "message":
                f"The resolved IP is associated with {geo_location}."
        })

    else:

        result["findings"].append({

            "type":
                "info",

            "title":
                "Geo location unavailable",

            "message":
                "An approximate location could not be determined."
        })


    # ========================================================
    # CONTENT TYPE
    # ========================================================

    content_type = (
        result["data"]["content_type"]
    )

    if content_type:

        result["findings"].append({

            "type":
                "success",

            "title":
                "Content type detected",

            "message":
                f"The server returned {content_type}."
        })


    # ========================================================
    # FINAL SCORE
    # ========================================================

    result["score"] = int(
        _clamp(
            result["score"]
        )
    )


    # ========================================================
    # SEVERITY
    # ========================================================

    if result["score"] >= 70:

        result["severity"] = "critical"

    elif result["score"] >= 50:

        result["severity"] = "high"

    elif result["score"] >= 25:

        result["severity"] = "medium"

    elif result["score"] > 0:

        result["severity"] = "low"

    else:

        result["severity"] = "safe"


    # ========================================================
    # REMOVE DUPLICATE RECOMMENDATIONS
    # ========================================================

    unique_recommendations = []

    for item in result["recommendations"]:

        if item not in unique_recommendations:

            unique_recommendations.append(
                item
            )

    result["recommendations"] = (
        unique_recommendations
    )


    # ========================================================
    # RETURN RESULT
    # ========================================================

    return result