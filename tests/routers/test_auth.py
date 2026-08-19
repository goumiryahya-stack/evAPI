"""
Tests du router auth.py — connexion (bcrypt et chemin legacy).

Le chemin legacy (hashed_password qui n'est pas un hash bcrypt, donc ne
commence pas par "$2") est inatteignable par un compte réel du projet
actuel : tous les chemins d'écriture existants (register(), seed_demo_user.py)
hachent systématiquement avec bcrypt. Il est testé ici directement en base
pour garantir que la comparaison en temps constant (hmac.compare_digest)
reste correcte si un tel compte venait à exister (migration de données,
compte très ancien, etc.).
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.user import User


@pytest.fixture
def db_session_factory(tmp_path):
    db_path = tmp_path / "test_auth.db"
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)


@pytest.fixture
def client(db_session_factory):
    def override_get_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _create_user(db_session_factory, *, email, hashed_password, is_active=True):
    db = db_session_factory()
    user = User(email=email, hashed_password=hashed_password, full_name="Test", is_active=is_active)
    db.add(user)
    db.commit()
    db.refresh(user)
    db.close()
    return user


# ── Chemin bcrypt (normal, tous les comptes réels) ─────────────────────────────

def test_verify_password_correct(client, db_session_factory):
    _create_user(db_session_factory, email="bcrypt@example.com", hashed_password=hash_password("Test1234!"))

    response = client.post(
        "/api/v1/auth/login", json={"email": "bcrypt@example.com", "password": "Test1234!"}
    )

    assert response.status_code == 200
    assert "access_token" in response.json()


def test_verify_password_incorrect(client, db_session_factory):
    _create_user(db_session_factory, email="bcrypt2@example.com", hashed_password=hash_password("Test1234!"))

    response = client.post(
        "/api/v1/auth/login", json={"email": "bcrypt2@example.com", "password": "WrongPassword"}
    )

    assert response.status_code == 401


# ── Chemin legacy — sécurisé par hmac.compare_digest (temps constant) ─────────

def test_verify_password_timing_safe_legacy_correct_upgrades_to_bcrypt(client, db_session_factory):
    """
    Compte legacy (hashed_password non-bcrypt, ex: mot de passe en clair d'un
    très ancien schéma) : bon mot de passe -> connexion OK ET re-hachage
    immédiat en bcrypt (le compte ne repasse plus jamais par la branche
    hmac.compare_digest ensuite).
    """
    user = _create_user(db_session_factory, email="legacy@example.com", hashed_password="PlainPassword1")

    response = client.post(
        "/api/v1/auth/login", json={"email": "legacy@example.com", "password": "PlainPassword1"}
    )

    assert response.status_code == 200
    assert "access_token" in response.json()

    db = db_session_factory()
    refreshed = db.query(User).filter(User.id == user.id).first()
    db.close()
    assert refreshed.hashed_password.startswith("$2")


def test_verify_password_timing_safe_legacy_incorrect_rejected(client, db_session_factory):
    _create_user(db_session_factory, email="legacy2@example.com", hashed_password="PlainPassword1")

    response = client.post(
        "/api/v1/auth/login", json={"email": "legacy2@example.com", "password": "WrongOne"}
    )

    assert response.status_code == 401


def test_login_unknown_email_rejected(client):
    response = client.post(
        "/api/v1/auth/login", json={"email": "nobody@example.com", "password": "whatever"}
    )

    assert response.status_code == 401
