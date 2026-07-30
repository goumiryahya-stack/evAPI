"""
Tests de app/services/reports/pdf_service.py.

Régression : multi_cell(w=0, ...) laisse le curseur au bord droit de la
page en fin d'appel (new_x=XPos.RIGHT par défaut dans fpdf2). Sans reset
explicite à la marge gauche avant l'appel suivant, la largeur disponible
calculée est nulle et fpdf2 lève "Not enough horizontal space to render a
single character" — y compris pour un texte très court. C'est ce qui
cassait la génération PDF dès qu'un titre de vulnérabilité était suivi
d'un endpoint sur la ligne suivante (title -> endpoint -> description ->
recommendation, sans saut de ligne entre chaque multi_cell).
"""

import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.scan import Report, Scan, ScanStatus, ScanType, SeverityLevel, Vulnerability
from app.models.user import User
from app.services.reports import pdf_service


@pytest.fixture
def db_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _make_scan(db, *, endpoint: str, description: str) -> Scan:
    user = User(email="test@example.com", hashed_password="x", full_name="Test")
    db.add(user)
    db.flush()

    scan = Scan(
        target_url="https://api.example.com",
        scan_type=ScanType.QUICK,
        status=ScanStatus.COMPLETED,
        progress=100,
        score=62.0,
        owner_id=user.id,
    )
    db.add(scan)
    db.flush()

    db.add(Vulnerability(
        scan_id=scan.id,
        owasp_category="API7:2023",
        title="En-têtes de sécurité HTTP manquants",
        description=description,
        recommendation="Ajouter ces en-têtes dans la config du serveur.",
        endpoint=endpoint,
        severity=SeverityLevel.HIGH,
        remediation_status="open",
    ))
    db.add(Report(
        scan_id=scan.id,
        critical_count=0,
        high_count=1,
        medium_count=0,
        low_count=0,
        info_count=0,
        security_score=62.0,
    ))
    db.commit()
    db.refresh(scan)
    return scan, user.id


def test_pdf_generation_with_normal_endpoint_does_not_raise(db_session, tmp_path, monkeypatch):
    monkeypatch.setattr(
        pdf_service.storage_service, "_get_user_directory",
        lambda user_id, subfolder="uploads": tmp_path,
    )
    scan, owner_id = _make_scan(
        db_session,
        endpoint="https://api.example.com",
        description="En-têtes absents : X-Frame-Options, CSP, HSTS.",
    )

    path = pdf_service.generate_scan_pdf(db_session, scan, owner_id)

    assert path is not None


def test_pdf_generation_with_long_url_does_not_raise(db_session, tmp_path, monkeypatch):
    """L'endpoint le plus long réaliste (500 caractères, sans espace) ne doit pas planter."""
    monkeypatch.setattr(
        pdf_service.storage_service, "_get_user_directory",
        lambda user_id, subfolder="uploads": tmp_path,
    )
    long_endpoint = "https://api.example.com/" + "a" * 480
    scan, owner_id = _make_scan(
        db_session,
        endpoint=long_endpoint,
        description="Description normale.",
    )

    path = pdf_service.generate_scan_pdf(db_session, scan, owner_id)

    assert path is not None


def test_break_long_tokens_inserts_break_points():
    text = "x" * 100
    broken = pdf_service._break_long_tokens(text, max_token_len=40)
    assert " " in broken
    assert all(len(part) <= 40 for part in broken.split(" "))


def test_truncate_line_adds_ellipsis_beyond_max_len():
    text = "y" * 200
    truncated = pdf_service._truncate_line(text, max_len=120)
    assert len(truncated) == 120
    assert truncated.endswith("...")
