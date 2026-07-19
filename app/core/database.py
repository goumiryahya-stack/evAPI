"""
core/database.py
────────────────
Configure la connexion SQLAlchemy et expose :
  - engine   : le moteur de base de données
  - SessionLocal : fabrique de sessions (une par requête HTTP)
  - Base     : classe de base pour tous les modèles ORM
  - get_db() : dépendance FastAPI qui fournit et ferme une session proprement
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from app.core.config import settings


# ── Moteur SQLAlchemy ────────────────────────────────────────────────────────
# check_same_thread=False est OBLIGATOIRE pour SQLite avec FastAPI
# (plusieurs threads peuvent utiliser la même connexion).
# Pour PostgreSQL, cette option n'existe pas et n'est pas nécessaire.
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    # echo=True affiche les requêtes SQL dans la console (utile en dev)
    echo=settings.DEBUG,
)

# ── Fabrique de sessions ─────────────────────────────────────────────────────
# autocommit=False : on gère les transactions manuellement (commit/rollback)
# autoflush=False  : les objets en attente ne sont pas flushés automatiquement
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


# ── Classe de base ORM ───────────────────────────────────────────────────────
class Base(DeclarativeBase):
    """
    Tous les modèles SQLAlchemy doivent hériter de cette classe.
    Exemple : class User(Base): ...
    """
    pass


# ── Dépendance FastAPI ────────────────────────────────────────────────────────
def get_db():
    """
    Générateur de session de base de données.

    Usage dans un router FastAPI :
        @router.get("/")
        def my_endpoint(db: Session = Depends(get_db)):
            ...

    Le bloc `finally` garantit que la session est TOUJOURS fermée,
    même en cas d'exception, évitant ainsi les fuites de connexions.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _migrate_sqlite_columns():
    """Ajoute les colonnes manquantes sur SQLite (dev sans Alembic)."""
    if not settings.DATABASE_URL.startswith("sqlite"):
        return
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    if "scans" not in insp.get_table_names():
        return
    cols = {c["name"] for c in insp.get_columns("scans")}
    if "pdf_report_path" not in cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE scans ADD COLUMN pdf_report_path VARCHAR(512)"))


def create_tables():
    """
    Crée toutes les tables définies dans les modèles ORM.
    Appelé au démarrage de l'application via l'événement `lifespan`.
    En production, préférer Alembic pour les migrations.
    """
    from app.models import user, scan  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _migrate_sqlite_columns()
