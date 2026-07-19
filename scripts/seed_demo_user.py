"""
Crée ou réinitialise le compte démo.
Usage: python scripts/seed_demo_user.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.database import SessionLocal, create_tables
from app.core.security import hash_password
from app.models.user import User

DEMO_EMAIL = "demo@evapi.com"
DEMO_PASSWORD = "Demo1234"
DEMO_NAME = "Utilisateur Demo"


def main() -> None:
    create_tables()
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == DEMO_EMAIL).first()
        hashed = hash_password(DEMO_PASSWORD)
        if user:
            user.hashed_password = hashed
            user.full_name = DEMO_NAME
            user.is_active = True
            print(f"Compte mis a jour: {DEMO_EMAIL}")
        else:
            db.add(
                User(
                    email=DEMO_EMAIL,
                    full_name=DEMO_NAME,
                    hashed_password=hashed,
                    is_active=True,
                )
            )
            print(f"Compte cree: {DEMO_EMAIL}")
        db.commit()
        print(f"Mot de passe: {DEMO_PASSWORD}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
