"""
Additional scan metadata.

Collects:
- Scan timestamp
- Scan duration
- Target IP
- Server location
- Hosting/provider information
- Optional website screenshot
"""

import base64
import io
import os
import socket
import time
from datetime import datetime, timezone

import requests
from urllib.parse import urlparse

from scanner.network_utils import resolve_first_ipv4


def collect_metadata(url, duration=0):
    """
    Collect additional information for the scan result.
    """

    metadata = {
        "scan_time": datetime.now(timezone.utc).astimezone().strftime(
            "%d %b %Y, %I:%M:%S %p"
        ),
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "scan_duration": round(float(duration), 2),
        "target_ip": None,
        "country": None,
        "country_code": None,
        "flag": "🌐",
        "hosting_provider": None,
        "screenshot": None,
        "screenshot_available": False,
    }

    # ---------------------------------------------------------
    # Extract hostname
    # ---------------------------------------------------------

    try:
        parsed = urlparse(url)

        hostname = parsed.hostname

        if not hostname:
            return metadata

    except Exception:
        return metadata

    # ---------------------------------------------------------
    # Resolve IP
    # ---------------------------------------------------------

    try:
        metadata["target_ip"] = resolve_first_ipv4(hostname)

    except Exception:
        metadata["target_ip"] = None

    # ---------------------------------------------------------
    # IP Geo / Hosting information
    # ---------------------------------------------------------

    if metadata["target_ip"]:

        try:
            ip = metadata["target_ip"]

            response = requests.get(
                f"https://ipwho.is/{ip}",
                timeout=5,
                headers={
                    "User-Agent": "Smart-Phishing-Detection-System"
                },
            )

            if response.ok:

                data = response.json()

                if data.get("success", True):

                    metadata["country"] = data.get(
                        "country"
                    )

                    metadata["country_code"] = data.get(
                        "country_code"
                    )

                    metadata["hosting_provider"] = (
                        data.get("connection", {}).get("org")
                        or data.get("connection", {}).get("isp")
                    )

                    code = data.get("country_code")

                    if code and len(code) == 2:
                        metadata["flag"] = "".join(
                            chr(127397 + ord(char))
                            for char in code.upper()
                        )

        except Exception:
            pass

    # ---------------------------------------------------------
    # Screenshot
    # ---------------------------------------------------------

    metadata["screenshot"] = capture_screenshot(url)

    if metadata["screenshot"]:
        metadata["screenshot_available"] = True

    return metadata


def capture_screenshot(url):
    """
    Capture a website screenshot using Playwright if available.

    If Playwright/browser is unavailable, return None.
    This never breaks the security scan.
    """

    try:

        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:

            browser = playwright.chromium.launch(
                headless=True
            )

            page = browser.new_page(
                viewport={
                    "width": 1280,
                    "height": 720,
                }
            )

            page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=5000,
            )

            page.wait_for_timeout(1500)

            image_bytes = page.screenshot(
                type="jpeg",
                quality=75,
                full_page=False,
            )

            browser.close()

            return base64.b64encode(
                image_bytes
            ).decode("utf-8")

    except Exception:
        return None