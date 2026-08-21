"""Database compatibility exports.

The SQLAlchemy instance is created exactly once in `extensions.py`. Existing
imports such as `from database import db` remain compatible during migration.
"""

from extensions import db

__all__ = ["db"]
