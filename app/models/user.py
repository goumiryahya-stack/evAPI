"""
models/user.py
──────────────
Modèle SQLAlchemy pour la table `users`.

Bonnes pratiques appliquées :
  - UUID comme clé primaire (non-devinable, sécurisé)
  - Mot de passe JAMAIS stocké en clair (hashed_password)
  - Timestamps automatiques (created_at, updated_at)
  - Relation One-to-Many vers les scans
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


class User(Base):
    """
    Représente un utilisateur enregistré dans l'application.

    Colonnes :
      id              : UUID unique, clé primaire
      email           : email unique (identifiant de connexion)
      hashed_password : hash bcrypt du mot de passe
      full_name       : nom affiché
      is_active       : compte actif ou désactivé (soft delete)
      is_superuser    : droits administrateur
      created_at      : date de création (auto)
      updated_at      : date de dernière modification (auto)
    """

    __tablename__ = "users"

    # Clé primaire UUID (évite les attaques par énumération)
    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
        index=True,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False,
    )

    # On ne stocke JAMAIS le mot de passe en clair
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)

    full_name: Mapped[str] = mapped_column(String(100), nullable=False, default="")

    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False)

    # Timestamps — server_default utilise la fonction SQL NOW()
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # ── Relations ────────────────────────────────────────────────────────────
    # Un utilisateur peut avoir plusieurs scans
    # back_populates lie bidirectionnellement avec Scan.owner
    scans: Mapped[list["Scan"]] = relationship(  # noqa: F821
        "Scan",
        back_populates="owner",
        cascade="all, delete-orphan",  # Supprimer les scans si l'user est supprimé
        lazy="select",
    )

    def __repr__(self) -> str:
        return f"<User id={self.id!r} email={self.email!r}>"
