"""
Router IA — statut Ollama et enrichissement manuel d'un rapport.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.deps import get_current_active_user
from app.models.user import User
from app.models.scan import Scan, ScanStatus
from app.routers.reports import _get_completed_scan_or_404
from app.schemas.scan import ScanResponse
from app.services.ai_service import ollama_service
from app.services.post_scan_tasks import run_post_scan_tasks

router = APIRouter(prefix="/ai", tags=["AI"])


@router.get("/status", summary="Vérifier si Ollama est disponible")
async def ai_status():
    available = await ollama_service.is_available()
    return {
        "available": available,
        "model": ollama_service.model,
        "base_url": ollama_service.base_url,
    }


@router.post(
    "/reports/{scan_id}/enrich",
    response_model=ScanResponse,
    summary="Générer résumé IA et recommandations pour un rapport",
)
async def enrich_report_with_ai(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    scan = _get_completed_scan_or_404(scan_id, current_user.id, db)
    if not await ollama_service.is_available():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ollama n'est pas accessible. Démarrez Ollama ou le conteneur Docker.",
        )
    await run_post_scan_tasks(scan.id)
    db.refresh(scan)
    return ScanResponse.model_validate(scan)
