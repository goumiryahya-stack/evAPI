"""
routers/dashboard.py
────────────────────
Statistiques agrégées pour le tableau de bord React.
  GET /api/v1/dashboard/stats
"""

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.deps import get_current_active_user
from app.models.scan import Scan, ScanStatus, Vulnerability, SeverityLevel
from app.models.user import User
from app.schemas.scan import DashboardStatsResponse, ScanListItem

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse, summary="Statistiques du tableau de bord")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Métriques, scans récents et répartition des vulnérabilités pour l'utilisateur connecté."""
    base = db.query(Scan).filter(Scan.owner_id == current_user.id)

    total_scans = base.count()
    completed_scans = base.filter(Scan.status == ScanStatus.COMPLETED).count()
    running_scans = base.filter(Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])).count()

    avg_score_row = (
        base.filter(Scan.status == ScanStatus.COMPLETED, Scan.score.isnot(None))
        .with_entities(func.avg(Scan.score))
        .scalar()
    )
    avg_score = round(float(avg_score_row or 0), 1)

    vuln_query = (
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .join(Scan, Scan.id == Vulnerability.scan_id)
        .filter(Scan.owner_id == current_user.id)
        .group_by(Vulnerability.severity)
    )
    vuln_by_severity = {row[0].value: row[1] for row in vuln_query}

    owasp_query = (
        db.query(Vulnerability.owasp_category, func.count(Vulnerability.id))
        .join(Scan, Scan.id == Vulnerability.scan_id)
        .filter(Scan.owner_id == current_user.id)
        .group_by(Vulnerability.owasp_category)
        .order_by(func.count(Vulnerability.id).desc())
        .limit(8)
    )
    vuln_by_owasp = [{"category": row[0], "count": row[1]} for row in owasp_query]

    recent = (
        base.order_by(Scan.created_at.desc())
        .limit(5)
        .all()
    )

    open_vulns = (
        db.query(func.count(Vulnerability.id))
        .join(Scan, Scan.id == Vulnerability.scan_id)
        .filter(
            Scan.owner_id == current_user.id,
            Vulnerability.remediation_status == "open",
        )
        .scalar()
    ) or 0

    unique_targets = (
        base.with_entities(func.count(func.distinct(Scan.target_url))).scalar() or 0
    )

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
