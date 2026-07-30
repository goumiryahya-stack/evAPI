"""
routers/dashboard.py
────────────────────
Statistiques agrégées pour le tableau de bord React.
  GET /api/v1/dashboard/stats
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.deps import get_current_active_user
from app.models.scan import ScanStatus
from app.models.user import User
from app.repositories.scan_repository import ScanRepository
from app.repositories.vulnerability_repository import VulnerabilityRepository
from app.schemas.scan import DashboardStatsResponse, ScanListItem

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse, summary="Statistiques du tableau de bord")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Métriques, scans récents et répartition des vulnérabilités pour l'utilisateur connecté."""
    scans = ScanRepository(db)
    vulns = VulnerabilityRepository(db)
    owner_id = current_user.id

    total_scans = scans.count_by_owner(owner_id)
    completed_scans = scans.count_by_owner(owner_id, status=ScanStatus.COMPLETED)
    running_scans = scans.count_running_by_owner(owner_id)
    avg_score = scans.average_score_for_owner(owner_id)
    recent = scans.recent_by_owner(owner_id, limit=5)
    unique_targets = scans.unique_targets_count_for_owner(owner_id)

    vuln_by_severity = vulns.count_by_severity_for_owner(owner_id)
    vuln_by_owasp = vulns.count_by_owasp_for_owner(owner_id, limit=8)
    open_vulns = vulns.count_open_for_owner(owner_id)

    return DashboardStatsResponse(
        total_scans=total_scans,
        completed_scans=completed_scans,
        running_scans=running_scans,
        open_vulnerabilities=open_vulns,
        average_score=avg_score,
        unique_apis=unique_targets,
        vulnerabilities_by_severity=vuln_by_severity,
        vulnerabilities_by_owasp=vuln_by_owasp,
        recent_scans=[ScanListItem.model_validate(s) for s in recent],
    )
