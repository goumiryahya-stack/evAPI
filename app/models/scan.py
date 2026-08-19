"""
models/scan.py
──────────────
Modèles SQLAlchemy pour les entités centrales du SaaS :
  - Scan          : représente un audit lancé sur une API cible
  - Vulnerability : une faille détectée pendant un scan
  - Report        : rapport de synthèse généré à la fin d'un scan

Architecture de données :
  User ──< Scan ──< Vulnerability
                └── Report
"""

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime, Enum, Float, ForeignKey,
    Index, Integer, String, Text, func, text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


# ── Énumérations ──────────────────────────────────────────────────────────────

class ScanStatus(str, enum.Enum):
    """
    Cycle de vie d'un scan — utilisé pour le polling côté React.

    PENDING   → Créé, en attente d'exécution (tâche en file d'attente)
    RUNNING   → En cours d'exécution dans le thread de fond
    COMPLETED → Terminé avec succès, rapport disponible
    CANCELLED → Annulé par l'utilisateur
    ERROR     → Erreur inattendue pendant le scan
    """
    PENDING   = "pending"
    RUNNING   = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    ERROR     = "error"


class ScanType(str, enum.Enum):
    """Type d'analyse demandé par l'utilisateur."""
    QUICK    = "quick"     # ~2 min  — vérifications essentielles
    STANDARD = "standard"  # ~10 min — OWASP Top 10 complet
    DEEP     = "deep"      # ~30 min — fuzzing + injection + replay


class SeverityLevel(str, enum.Enum):
    """Niveau de criticité d'une vulnérabilité (OWASP API)."""
    CRITICAL = "critical"  # Faille exploitable immédiatement
    HIGH     = "high"      # Risque élevé
    MEDIUM   = "medium"    # Risque modéré
    LOW      = "low"       # Risque faible / informatif
    INFO     = "info"      # Bonne pratique non respectée


# ── Modèle Scan ───────────────────────────────────────────────────────────────

class Scan(Base):
    """
    Représente un audit de sécurité lancé sur une URL d'API.

    Colonnes clés :
      target_url   : l'API auditée (ex: https://api.monsite.com)
      scan_type    : quick / standard / deep
      status       : cycle de vie (voir ScanStatus)
      progress     : pourcentage d'avancement (0-100)
      score        : score de sécurité final (0-100)
      started_at   : timestamp de début de scan réel
      completed_at : timestamp de fin

    Relations :
      owner         : l'utilisateur qui a lancé le scan
      vulnerabilities : liste des failles détectées
      report        : rapport de synthèse (1-to-1)
    """

    __tablename__ = "scans"

    # Empêche PHYSIQUEMENT deux scans actifs (PENDING/RUNNING) sur la même
    # cible pour le même utilisateur — filet de sécurité au niveau base pour
    # le guard anti-doublon applicatif (check-then-insert) du router, qui
    # seul n'est pas à l'abri d'une race condition entre deux requêtes
    # simultanées. Un scan terminé (COMPLETED/CANCELLED/ERROR) ne bloque
    # jamais un nouveau scan : l'index ne porte que sur les statuts actifs.
    # sqlite_where est nécessaire en plus de postgresql_where : sans lui,
    # sous SQLite (utilisé par les tests), l'index devient un unique NON
    # filtré (aucune valeur par défaut), ce qui bloquerait à tort deux scans
    # terminés sur la même URL.
    __table_args__ = (
        Index(
            "uq_active_scan_per_target_owner",
            "target_url",
            "owner_id",
            unique=True,
            postgresql_where=text("status IN ('PENDING', 'RUNNING')"),
            sqlite_where=text("status IN ('PENDING', 'RUNNING')"),
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
        index=True,
    )

    # ── Cible ────────────────────────────────────────────────────────────────
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    scan_type: Mapped[ScanType] = mapped_column(
        Enum(ScanType),
        nullable=False,
        default=ScanType.STANDARD,
    )

    # ── État & progression (pour le polling React) ───────────────────────────
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus),
        nullable=False,
        default=ScanStatus.PENDING,
        index=True,  # Indexé car souvent filtré
    )
    progress: Mapped[int] = mapped_column(Integer, default=0)  # 0-100

    # ── Résultats ─────────────────────────────────────────────────────────────
    score: Mapped[float] = mapped_column(Float, nullable=True)  # NULL avant complétion
    error_message: Mapped[str] = mapped_column(Text, nullable=True)

    # Logs de scan (format JSON stocké en texte pour la simplicité)
    scan_logs: Mapped[str] = mapped_column(Text, nullable=True, default="[]")

    # Chemin relatif du PDF généré (dossier storage/reports/{user_id}/)
    pdf_report_path: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # Traçabilité des checks (JSON en texte) : {"requested": [...], "executed": [...],
    # "unavailable": [...]} — "unavailable" = demandé mais aucun check backend
    # ne correspond (ex: libellés UI sans implémentation réelle).
    checks_report: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ── Timestamps ────────────────────────────────────────────────────────────
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ── Clé étrangère ─────────────────────────────────────────────────────────
    owner_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # ── Relations ─────────────────────────────────────────────────────────────
    owner: Mapped["User"] = relationship(  # noqa: F821
        "User", back_populates="scans"
    )
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        "Vulnerability",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    report: Mapped["Report"] = relationship(
        "Report",
        back_populates="scan",
        uselist=False,  # Relation 1-to-1
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Scan id={self.id!r} url={self.target_url!r} status={self.status}>"


# ── Modèle Vulnerability ──────────────────────────────────────────────────────

class Vulnerability(Base):
    """
    Une faille de sécurité détectée sur un endpoint de l'API auditée.

    Chaque vulnérabilité est liée à un Scan et référence la classification OWASP.

    Exemples de failles ciblées :
      - BOLA (API1:2023) — Broken Object Level Authorization
      - Broken Authentication (API2:2023)
      - Excessive Data Exposure (API3:2023)
      - Rate Limiting absent (API4:2023)
      - Injection SQL/NoSQL (API8:2023)
    """

    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )

    # Classification OWASP API Security Top 10
    owasp_category: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # ex: "API1:2023", "API2:2023"

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    recommendation: Mapped[str] = mapped_column(Text, nullable=True)

    # Endpoint concerné (ex: "GET /admin/users")
    endpoint: Mapped[str] = mapped_column(String(512), nullable=True)

    # Preuve — snippet HTTP de la requête/réponse qui révèle la faille
    http_snippet: Mapped[str] = mapped_column(Text, nullable=True)

    severity: Mapped[SeverityLevel] = mapped_column(
        Enum(SeverityLevel),
        nullable=False,
        index=True,
    )

    # Statut de remédiation (ouverte → résolue → ignorée)
    remediation_status: Mapped[str] = mapped_column(
        String(20), default="open"
    )  # open | resolved | ignored

    # Recommandation IA générée par Ollama (NULL si non encore générée)
    ai_recommendation: Mapped[str] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # ── Clé étrangère ─────────────────────────────────────────────────────────
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    scan: Mapped["Scan"] = relationship("Scan", back_populates="vulnerabilities")

    def __repr__(self) -> str:
        return f"<Vulnerability {self.severity}:{self.title!r} on {self.endpoint!r}>"


# ── Modèle Report ─────────────────────────────────────────────────────────────

class Report(Base):
    """
    Rapport de synthèse généré à la fin d'un scan.
    Relation 1-to-1 avec Scan.

    Contient les compteurs agrégés (critique, élevé, moyen, faible)
    et un résumé exécutif optionnel généré par l'IA.
    """

    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )

    # ── Compteurs de vulnérabilités par sévérité ──────────────────────────────
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int]     = mapped_column(Integer, default=0)
    medium_count: Mapped[int]   = mapped_column(Integer, default=0)
    low_count: Mapped[int]      = mapped_column(Integer, default=0)
    info_count: Mapped[int]     = mapped_column(Integer, default=0)

    # Score global de sécurité (calculé en fin de scan)
    security_score: Mapped[float] = mapped_column(Float, default=0.0)

    # Résumé exécutif généré par Ollama (optionnel)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=True)

    # Durée totale du scan en secondes
    duration_seconds: Mapped[int] = mapped_column(Integer, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # ── Clé étrangère ─────────────────────────────────────────────────────────
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        unique=True,  # 1 rapport max par scan
        nullable=False,
    )

    scan: Mapped["Scan"] = relationship("Scan", back_populates="report")

    def __repr__(self) -> str:
        return f"<Report scan_id={self.scan_id!r} score={self.security_score}>"
