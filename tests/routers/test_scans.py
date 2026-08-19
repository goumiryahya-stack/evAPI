"""
Tests du router scans.py — guard anti-doublon (409 Conflict).

Le moteur de scan réel (`run_scan_in_background`) est mocké : il ferait de
vrais appels réseau et prendrait plusieurs secondes (pipeline OWASP complet,
y compris le check rate-limit qui envoie 20 requêtes), ce qui n'a rien à
voir avec ce qu'on teste ici (le comportement du endpoint POST /scans lui-même).
"""

import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.scan import ScanStatus
from app.models.user import User


@pytest.fixture
def db_session_factory(tmp_path):
    # Fichier réel (pas ":memory:") : chaque thread ouvre sa propre connexion
    # sqlite3 vers le même fichier, ce qu'une connexion ":memory:" partagée
    # (via StaticPool) ne supporte pas de façon fiable sous accès concurrent
    # réel — cause "bad parameter or other API misuse" côté driver.
    db_path = tmp_path / "test_scans.db"
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)


@pytest.fixture
def client(db_session_factory, monkeypatch):
    def override_get_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    # Le moteur réel ne doit pas tourner pendant ces tests (réseau, lenteur).
    monkeypatch.setattr("app.routers.scans.run_scan_in_background", lambda **kwargs: None)

    db = db_session_factory()
    user = User(
        email="scans-test@example.com",
        hashed_password=hash_password("Test1234!"),
        full_name="Test Scans",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token = create_access_token(data={"sub": user.email})
    db.close()

    test_client = TestClient(app)
    test_client.headers.update({"Authorization": f"Bearer {token}"})

    yield test_client

    app.dependency_overrides.clear()


def _scan_payload(target_url: str) -> dict:
    return {"target_url": target_url, "scan_type": "quick", "selected_checks": []}


def test_duplicate_scan_returns_409(client):
    payload = _scan_payload("https://api.example.com")

    first = client.post("/api/v1/scans", json=payload)
    assert first.status_code == 202
    first_id = first.json()["id"]

    second = client.post("/api/v1/scans", json=payload)

    assert second.status_code == 409
    assert first_id in second.json()["detail"]


def test_different_url_not_blocked(client):
    client.post("/api/v1/scans", json=_scan_payload("https://a.example.com"))
    second = client.post("/api/v1/scans", json=_scan_payload("https://b.example.com"))

    assert second.status_code == 202


def test_completed_scan_does_not_block_new_scan(client, db_session_factory):
    payload = _scan_payload("https://completed.example.com")

    first = client.post("/api/v1/scans", json=payload)
    assert first.status_code == 202
    scan_id = first.json()["id"]

    # Simule la fin du scan (le moteur réel est mocké dans ces tests).
    db = db_session_factory()
    from app.models.scan import Scan
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    scan.status = ScanStatus.COMPLETED
    db.commit()
    db.close()

    second = client.post("/api/v1/scans", json=payload)

    assert second.status_code == 202


def test_cancelled_scan_does_not_block_new_scan(client, db_session_factory):
    payload = _scan_payload("https://cancelled.example.com")

    first = client.post("/api/v1/scans", json=payload)
    scan_id = first.json()["id"]

    db = db_session_factory()
    from app.models.scan import Scan
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    scan.status = ScanStatus.CANCELLED
    db.commit()
    db.close()

    second = client.post("/api/v1/scans", json=payload)

    assert second.status_code == 202


def test_concurrent_duplicate_requests_only_one_accepted(client):
    """
    Test d'intégration : deux requêtes envoyées quasi simultanément sur la
    même URL. L'unicité est désormais garantie au niveau base par l'index
    UNIQUE partiel uq_active_scan_per_target_owner (voir app/models/scan.py) :
    même si les deux requêtes passent le SELECT applicatif avant qu'aucune
    ne commite, une seule INSERT peut réussir — l'autre lève IntegrityError,
    traduite en 409 par le router.
    """
    payload = _scan_payload("https://concurrent.example.com")
    results = []

    def _post():
        results.append(client.post("/api/v1/scans", json=payload).status_code)

    threads = [threading.Thread(target=_post) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(results) == [202, 409], (
        f"Attendu un seul 202 et un seul 409, obtenu : {results}. "
        "Si les deux passent en 202, le check-then-act n'est pas race-safe "
        "sous charge réelle (nécessiterait un verrou DB ou une contrainte "
        "unique côté base)."
    )


# ── GET /scans/{id}/executed-checks ────────────────────────────────────────────

def test_executed_checks_empty_when_scan_never_reached_check_phase(client):
    payload = _scan_payload("https://pending-checks.example.com")
    scan_id = client.post("/api/v1/scans", json=payload).json()["id"]

    response = client.get(f"/api/v1/scans/{scan_id}/executed-checks")

    assert response.status_code == 200
    assert response.json() == {"requested": [], "executed": [], "unavailable": []}


def test_executed_checks_reflects_partial_selection_and_unavailable(client, db_session_factory):
    payload = _scan_payload("https://checks-report.example.com")
    scan_id = client.post("/api/v1/scans", json=payload).json()["id"]

    # Simule ce que scan_engine.py écrirait réellement pour un scan qui a
    # demandé un mélange de checks valides et d'un libellé sans implémentation.
    import json as jsonlib
    db = db_session_factory()
    from app.models.scan import Scan
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    scan.checks_report = jsonlib.dumps({
        "requested": ["HTTPS obligatoire", "CORS", "JWT mal configuré"],
        "executed": ["HTTPS obligatoire", "CORS"],
        "unavailable": ["JWT mal configuré"],
    })
    db.commit()
    db.close()

    response = client.get(f"/api/v1/scans/{scan_id}/executed-checks")

    assert response.status_code == 200
    body = response.json()
    assert body["requested"] == ["HTTPS obligatoire", "CORS", "JWT mal configuré"]
    assert body["executed"] == ["HTTPS obligatoire", "CORS"]
    assert body["unavailable"] == ["JWT mal configuré"]


def test_executed_checks_404_for_other_users_scan(client, db_session_factory):
    """BOLA : un scan d'un autre utilisateur ne doit pas être accessible."""
    payload = _scan_payload("https://owned-by-someone-else.example.com")
    scan_id = client.post("/api/v1/scans", json=payload).json()["id"]

    db = db_session_factory()
    from app.models.scan import Scan
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    scan.owner_id = "someone-else-entirely"
    db.commit()
    db.close()

    response = client.get(f"/api/v1/scans/{scan_id}/executed-checks")

    assert response.status_code == 404


# ── GET /scans/{id} — pdf_available (pas de fuite de chemin serveur) ──────────

def test_get_scan_hides_pdf_path_when_no_pdf_generated(client):
    payload = _scan_payload("https://no-pdf.example.com")
    scan_id = client.post("/api/v1/scans", json=payload).json()["id"]

    response = client.get(f"/api/v1/scans/{scan_id}")

    assert response.status_code == 200
    body = response.json()
    assert "pdf_report_path" not in body
    assert body["pdf_available"] is False


def test_get_scan_exposes_pdf_available_true_without_leaking_path(client, db_session_factory):
    payload = _scan_payload("https://has-pdf.example.com")
    scan_id = client.post("/api/v1/scans", json=payload).json()["id"]

    db = db_session_factory()
    from app.models.scan import Scan
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    scan.pdf_report_path = "some-user-id/rapport_abcd1234_20260730.pdf"
    db.commit()
    db.close()

    response = client.get(f"/api/v1/scans/{scan_id}")

    assert response.status_code == 200
    body = response.json()
    assert "pdf_report_path" not in body
    assert body["pdf_available"] is True
