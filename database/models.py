from datetime import datetime

from flask_login import UserMixin

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from extensions import db


class User(UserMixin, db.Model):
    """
    Database model for application users.
    Passwords are stored only as secure hashes.
    """

    __tablename__ = "users"

    # =====================================================
    # Primary Key
    # =====================================================

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    # =====================================================
    # Username
    # =====================================================

    username = db.Column(
        db.String(50),
        unique=True,
        nullable=False,
        index=True
    )

    # =====================================================
    # Email
    # =====================================================

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False,
        index=True
    )

    # =====================================================
    # Password Hash
    # =====================================================

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    # =====================================================
    # Account Creation Time
    # =====================================================

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    # =====================================================
    # Account Status
    # =====================================================

    is_active = db.Column(
        db.Boolean,
        default=True,
        nullable=False
    )

    # =====================================================
    # Set Password
    # =====================================================

    def set_password(self, password):
        """
        Hash the user's password before storing it.
        """

        self.password_hash = generate_password_hash(
            password
        )

    # =====================================================
    # Check Password
    # =====================================================

    def check_password(self, password):
        """
        Verify a submitted password against
        the stored password hash.
        """

        return check_password_hash(
            self.password_hash,
            password
        )

    # =====================================================
    # Representation
    # =====================================================

    def __repr__(self):
        return f"<User {self.username}>"