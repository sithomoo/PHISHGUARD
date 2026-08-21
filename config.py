import os

from dotenv import load_dotenv


# Load environment variables from .env
load_dotenv()


class Config:
    """
    Central application configuration.
    Sensitive values should be stored in .env,
    not directly inside the source code.
    """

    # -------------------------------------------------
    # Flask
    # -------------------------------------------------

    SECRET_KEY = os.getenv(
        "SECRET_KEY",
        "development-only-change-this-key"
    )

    # -------------------------------------------------
    # Database
    # -------------------------------------------------

    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        "sqlite:///smart_phishing.db"
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # -------------------------------------------------
    # Session Security
    # -------------------------------------------------

    SESSION_COOKIE_HTTPONLY = True

    SESSION_COOKIE_SAMESITE = "Lax"

    # Enable this when the application is deployed
    # behind HTTPS.
    SESSION_COOKIE_SECURE = os.getenv(
        "SESSION_COOKIE_SECURE",
        "False"
    ).lower() == "true"

    # -------------------------------------------------
    # Scanner Settings
    # -------------------------------------------------

    REQUEST_TIMEOUT = int(
        os.getenv("REQUEST_TIMEOUT", "10")
    )

    MAX_URL_LENGTH = int(
        os.getenv("MAX_URL_LENGTH", "2048")
    )

    # -------------------------------------------------
    # Security / Rate Limiting
    # -------------------------------------------------

    MAX_SCAN_REQUESTS = int(
        os.getenv("MAX_SCAN_REQUESTS", "10")
    )