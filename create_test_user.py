from app import app
from extensions import db

from database.models import User


USERNAME = "zaha"
EMAIL = "zaha@test.com"
PASSWORD = "Zaha@12345"


with app.app_context():

    user = db.session.scalar(
        db.select(User).where(
            (User.username == USERNAME) |
            (User.email == EMAIL)
        )
    )

    if user:
        user.username = USERNAME
        user.email = EMAIL
        user.set_password(PASSWORD)
        user.is_active = True

        db.session.commit()

        print("===================================")
        print("Existing user updated successfully")
        print("Username:", USERNAME)
        print("Email:", EMAIL)
        print("Password:", PASSWORD)
        print("===================================")

    else:
        user = User(
            username=USERNAME,
            email=EMAIL,
            is_active=True
        )

        user.set_password(PASSWORD)

        db.session.add(user)
        db.session.commit()

        print("===================================")
        print("Test user created successfully")
        print("Username:", USERNAME)
        print("Email:", EMAIL)
        print("Password:", PASSWORD)
        print("===================================")