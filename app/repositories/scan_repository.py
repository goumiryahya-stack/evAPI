"""
repositories/scan_repository.py
────────────────────────────────
Accès base de données pour l'entité Scan.

Centralise en particulier le filtre `owner_id` (protection BOLA — API1:2023
Broken Object Level Authorization) : un utilisateur ne doit jamais pouvoir
lire ou modifier le scan d'un autre utilisateur. En passant par ce repository,
ce filtre ne peut plus être oublié dans un nouvel endpoint.
"""

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.scan import Scan, ScanStatus


class ScanRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, **fields) -> Scan:
        scan = Scan(**fields)
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        return scan

    def get_by_id_for_owner(self, scan_id: str, owner_id: str) -> Scan | None:
        return (
            self.db.query(Scan)
            .filter(Scan.id == scan_id, Scan.owner_id == owner_id)
            .first()
        )

    def get_completed_by_id_for_owner(self, scan_id: str, owner_id: str) -> Scan | None:
        return (
            self.db.query(Scan)
            .filter(
                Scan.id == scan_id,
                Scan.owner_id == owner_id,
                Scan.status == ScanStatus.COMPLETED,
            )
            .first()
        )

    def get_active_by_owner_and_url(self, owner_id: str, target_url: str) -> Scan | None:
        """
        Scan PENDING ou RUNNING existant pour cette URL et cet utilisateur,
        sinon None — utilisé pour bloquer les scans dupliqués (409 Conflict).

        Un scan COMPLETED/CANCELLED/ERROR ne compte pas comme actif : seul
        un scan qui tourne encore doit bloquer un nouveau lancement.
        """
        return (
            self.db.query(Scan)
            .filter(
                Scan.owner_id == owner_id,
                Scan.target_url == target_url,
                Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]),
            )
            .first()
        )

    def list_by_owner(
        self,
        owner_id: str,
        *,
        status: ScanStatus | None = None,
        skip: int = 0,
        limit: int = 20,
    ) -> list[Scan]:
        query = self.db.query(Scan).filter(Scan.owner_id == owner_id)
        if status is not None:
            query = query.filter(Scan.status == status)
        order_col = Scan.completed_at if status == ScanStatus.COMPLETED else Scan.created_at
        return query.order_by(order_col.desc()).offset(skip).limit(limit).all()

    def list_completed_by_owner(self, owner_id: str) -> list[Scan]:
        """Tous les scans terminés d'un utilisateur (utilisé par l'export groupé)."""
        return (
            self.db.query(Scan)
            .filter(Scan.owner_id == owner_id, Scan.status == ScanStatus.COMPLETED)
            .order_by(Scan.completed_at.desc())
            .all()
        )

    def cancel(self, scan: Scan) -> Scan:
        scan.status = ScanStatus.CANCELLED
        self.db.commit()
        self.db.refresh(scan)
        return scan

    # ── Statistiques (tableau de bord) ───────────────────────────────────────

    def count_by_owner(self, owner_id: str, *, status: ScanStatus | None = None) -> int:
        query = self.db.query(Scan).filter(Scan.owner_id == owner_id)
        if status is not None:
            query = query.filter(Scan.status == status)
        return query.count()

    def count_running_by_owner(self, owner_id: str) -> int:
        return (
            self.db.query(Scan)
            .filter(
                Scan.owner_id == owner_id,
                Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]),
            )
            .count()
        )

    def average_score_for_owner(self, owner_id: str) -> float:
        row = (
            self.db.query(func.avg(Scan.score))
            .filter(
                Scan.owner_id == owner_id,
                Scan.status == ScanStatus.COMPLETED,
                Scan.score.isnot(None),
            )
            .scalar()
        )
        return round(float(row or 0), 1)

    def recent_by_owner(self, owner_id: str, limit: int = 5) -> list[Scan]:
        return (
            self.db.query(Scan)
            .filter(Scan.owner_id == owner_id)
            .order_by(Scan.created_at.desc())
            .limit(limit)
            .all()
        )

    def unique_targets_count_for_owner(self, owner_id: str) -> int:
        return (
            self.db.query(func.count(func.distinct(Scan.target_url)))
            .filter(Scan.owner_id == owner_id)
            .scalar()
        ) or 0
