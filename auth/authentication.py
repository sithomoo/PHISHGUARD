from flask import Blueprint, current_app, flash, redirect, request, url_for
from flask_login import login_user, logout_user
from sqlalchemy import or_

from extensions import db
from database.models import User


auth_bp = Blueprint("auth", __name__)


# =========================================================
# REGISTER
# =========================================================

@auth_bp.route("/register", methods=["POST"])
def register_user():
    """
    Create a new user account.
    """

    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm_password = request.form.get(
        "confirm_password",
        ""
    )

    # -----------------------------
    # Basic validation
    # -----------------------------

    if not username or not email or not password:
        flash(
            "Please fill in all required fields.",
            "error"
        )

        return redirect(url_for("register"))

    if len(username) < 3 or len(username) > 50:
        flash(
            "Username must be between 3 and 50 characters.",
            "error"
        )

        return redirect(url_for("register"))

    if len(password) < 8:
        flash(
            "Password must contain at least 8 characters.",
            "error"
        )

        return redirect(url_for("register"))

    if password != confirm_password:
        flash(
            "Passwords do not match.",
            "error"
        )

        return redirect(url_for("register"))

    # -----------------------------
    # Check existing user
    # -----------------------------

    existing_user = db.session.scalar(
        db.select(User).where(
            or_(
                User.username == username,
                User.email == email
            )
        )
    )

    if existing_user:
        flash(
            "Username or email is already registered.",
            "error"
        )

        return redirect(url_for("register"))

    # -----------------------------
    # Create user
    # -----------------------------

    user = User(
        username=username,
        email=email
    )

    # Password is hashed inside User model.
    user.set_password(password)

    db.session.add(user)
    db.session.commit()

    flash(
        "Account created successfully. Please login.",
        "success"
    )

    return redirect(url_for("login"))


# =========================================================
# LOGIN
# =========================================================

@auth_bp.route("/login", methods=["POST"])
def login_user_account():
    """
    Authenticate an existing user.
    """

    email = request.form.get(
        "email",
        ""
    ).strip().lower()

    password = request.form.get(
        "password",
        ""
    )

    remember = request.form.get(
        "remember"
    ) == "on"

    # -----------------------------
    # Basic validation
    # -----------------------------

    if not email or not password:

        flash(
            "Please enter your email and password.",
            "error"
        )

        return redirect(url_for("login"))

    # -----------------------------
    # Find user
    # -----------------------------

    user = db.session.scalar(
        db.select(User).where(
            User.email == email
        )
    )

    # -----------------------------
    # Verify credentials
    # -----------------------------

    if user is None or not user.check_password(password):

        flash(
            "Invalid email or password.",
            "error"
        )

        return redirect(url_for("login"))

    # -----------------------------
    # Check account status
    # -----------------------------

    if not user.is_active:

        flash(
            "This account is currently disabled.",
            "error"
        )

        return redirect(url_for("login"))

    # -----------------------------
    # Create login session
    # -----------------------------

    login_user(
        user,
        remember=remember
    )

    return redirect(
        url_for("dashboard")
    )


# =========================================================
# LOGOUT
# =========================================================

@auth_bp.route("/logout", methods=["POST"])
def logout_user_account():
    """
    End the current user session.
    """

    logout_user()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(
        url_for("login")
    )
