"""
routers/reports.py
──────────────────
Endpoints de consultation des rapports de sécurité :
  GET /api/v1/reports              → Historique de tous mes rapports
  GET /api/v1/reports/{scan_id}    → Rapport détaillé + vulnérabilités
  GET /api/v1/reports/{scan_id}/vulnerabilities → Liste filtrée des failles
  PATCH /api/v1/vulnerabilities/{vuln_id} → Marquer une vulnérabilité (résolue/ignorée)
"""

import json

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.deps import get_current_active_user
from app.models.scan import Scan, ScanStatus, SeverityLevel
from app.models.user import User
from app.repositories.scan_repository import ScanRepository
from app.repositories.vulnerability_repository import VulnerabilityRepository
from app.schemas.scan import ScanListItem, ScanResponse, VulnerabilityResponse, VulnerabilityListItem
from app.services.reports.report_export_service import (
    build_export_payload,
    payload_to_csv_bytes,
    payload_to_json_bytes,
    import_report_from_payload,
    PLATFORM,
)

router = APIRouter(prefix="/reports", tags=["Reports"])


# ── GET /reports — Historique ─────────────────────────────────────────────────

@router.get(
    "",
    response_model=list[ScanListItem],
    summary="Lister l'historique des rapports (scans terminés)",
)
def list_reports(
    skip: int = 0,
    limit: int = 20,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Retourne uniquement les scans avec status=COMPLETED.
    Triés par date de complétion décroissante (plus récent en premier).
    """
    reports = ScanRepository(db).list_by_owner(
        current_user.id, status=ScanStatus.COMPLETED, skip=skip, limit=limit
    )
    return [ScanListItem.model_validate(r) for r in reports]


# ── GET /reports/{scan_id} — Détail complet ───────────────────────────────────

@router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    summary="Obtenir le rapport complet avec toutes les vulnérabilités",
)
def get_report(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Retourne le rapport complet d'un scan :
      - Métadonnées du scan (URL, type, durée, score)
      - Liste complète des vulnérabilités avec recommandations
      - Rapport de synthèse (compteurs, résumé IA)

    Utilisé par ReportDetail.jsx.
    """
    scan = _get_completed_scan_or_404(scan_id, current_user.id, db)
    return ScanResponse.model_validate(scan)


# ── GET /reports/export — Exporter tous les rapports terminés (JSON) ─────────

@router.get(
    "/export/all",
    summary="Exporter tous les rapports terminés en JSON",
)
def export_all_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    scans = ScanRepository(db).list_completed_by_owner(current_user.id)
    payload = {
        "export_version": "1.0",
        "platform": PLATFORM,
        "reports": [build_export_payload(s) for s in scans],
    }
    content = payload_to_json_bytes(payload)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="evapi-rapports.json"'},
    )


# ── POST /reports/import — Importer un rapport JSON ───────────────────────────

@router.post(
    "/import",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Importer un rapport de scan depuis un fichier JSON",
)
async def import_report(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    if not file.filename or not file.filename.lower().endswith(".json"):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Seuls les fichiers .json sont acceptés pour l'import de rapport.",
        )
    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Fichier trop volumineux (max 5 Mo).")

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="JSON invalide.")

    # Export groupé : prendre le premier rapport ou fusionner selon structure
    if "reports" in data and isinstance(data["reports"], list):
        if not data["reports"]:
            raise HTTPException(status_code=400, detail="Aucun rapport dans le fichier.")
        data = data["reports"][0]

    try:
        scan = import_report_from_payload(db, current_user.id, data)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return ScanResponse.model_validate(scan)


# ── GET /reports/{scan_id}/export — Exporter un rapport (JSON ou CSV) ────────

@router.get(
    "/{scan_id}/export",
    summary="Exporter un rapport en JSON ou CSV",
)
def export_report(
    scan_id: str,
    format: str = Query("json", pattern="^(json|csv)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    scan = _get_completed_scan_or_404(scan_id, current_user.id, db)
    payload = build_export_payload(scan)
    safe_name = scan.target_url.replace("https://", "").replace("http://", "").replace("/", "_")[:40]

    if format == "csv":
        content = payload_to_csv_bytes(payload)
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="evapi-rapport-{safe_name}.csv"'},
        )

    content = payload_to_json_bytes(payload)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="evapi-rapport-{safe_name}.json"'},
    )


# ── GET /reports/{scan_id}/vulnerabilities — Vulnérabilités filtrées ──────────

@router.get(
    "/{scan_id}/vulnerabilities",
    response_model=list[VulnerabilityResponse],
    summary="Lister les vulnérabilités d'un rapport avec filtres",
)
def list_vulnerabilities(
    scan_id: str,
    severity: SeverityLevel | None = Query(None, description="Filtrer par sévérité"),
    status_filter: str | None = Query(None, alias="status", description="Filtrer par statut : open|resolved|ignored"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Liste les vulnérabilités d'un rapport avec filtres optionnels.
    Utilisé par VulnerabilitiesPage.jsx.
    """
    scan = _get_completed_scan_or_404(scan_id, current_user.id, db)

    vulns = VulnerabilityRepository(db).list_by_scan(
        scan.id, severity=severity, remediation_status=status_filter
    )
    return [VulnerabilityResponse.model_validate(v) for v in vulns]


# ── PATCH /vulnerabilities/{vuln_id} — Mettre à jour une faille ──────────────

vuln_router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])


@vuln_router.get(
    "",
    response_model=list[VulnerabilityListItem],
    summary="Lister toutes les vulnérabilités de l'utilisateur",
)
def list_all_vulnerabilities(
    severity: SeverityLevel | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    owasp: str | None = Query(None, description="Filtrer par catégorie OWASP (ex: API1)"),
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Liste globale des vulnérabilités sur tous les scans de l'utilisateur."""
    rows = VulnerabilityRepository(db).list_for_owner(
        current_user.id,
        severity=severity,
        remediation_status=status_filter,
        owasp=owasp,
        skip=skip,
        limit=limit,
    )

    result = []
    for vuln, target_url in rows:
        item = VulnerabilityListItem.model_validate(vuln)
        item.target_url = target_url
        result.append(item)
    return result


@vuln_router.patch(
    "/{vuln_id}",
    response_model=VulnerabilityResponse,
    summary="Marquer une vulnérabilité comme résolue ou ignorée",
)
def update_vulnerability_status(
    vuln_id: str,
    remediation_status: str = Query(..., pattern="^(open|resolved|ignored)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Met à jour le statut de remédiation d'une vulnérabilité.
    Valeurs acceptées : open | resolved | ignored

    SÉCURITÉ : Vérifie que la vulnérabilité appartient bien à l'utilisateur
    via la jointure avec le scan (protection BOLA).
    """
    # Jointure pour vérifier la propriété (protection BOLA)
    vulns = VulnerabilityRepository(db)
    vuln = vulns.get_by_id_for_owner(vuln_id, current_user.id)

    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnérabilité introuvable ou accès refusé",
        )

    vuln = vulns.update_remediation_status(vuln, remediation_status)

    return VulnerabilityResponse.model_validate(vuln)


# ── Utilitaire ────────────────────────────────────────────────────────────────

def _get_completed_scan_or_404(scan_id: str, owner_id: str, db: Session) -> Scan:
    """Récupère un scan terminé ou lève une 404."""
    scan = ScanRepository(db).get_completed_by_id_for_owner(scan_id, owner_id)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Rapport introuvable, accès refusé, ou scan non terminé",
        )
    return scan
