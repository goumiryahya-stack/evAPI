"""
Intégrations externes — n8n (déclencher un scan via webhook).
"""

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.scan import ScanStatus
from app.repositories.scan_repository import ScanRepository
from app.repositories.user_repository import UserRepository
from app.schemas.scan import ScanStatusResponse
from app.services.scanner.scan_engine import run_scan_in_background
from app.services.integrations.n8n_service import notify_scan_event

router = APIRouter(prefix="/integrations", tags=["Integrations"])


class N8nTriggerScanRequest(BaseModel):
    target_url: str = Field(..., min_length=10)
    scan_type: str = Field(default="standard")
    selected_checks: list[str] = Field(default_factory=list)


def verify_n8n_api_key(x_n8n_api_key: str = Header(..., alias="X-N8N-API-Key")):
    if not settings.N8N_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="N8N_API_KEY non configurée sur le serveur.",
        )
    if x_n8n_api_key != settings.N8N_API_KEY:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Clé API n8n invalide.")


@router.post(
    "/n8n/trigger-scan",
    response_model=ScanStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Déclencher un scan depuis n8n (authentification par clé API)",
)
async def n8n_trigger_scan(
    body: N8nTriggerScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    _: None = Depends(verify_n8n_api_key),
):
    """
    Permet à un workflow n8n de lancer un scan sans JWT utilisateur.
    Configurez N8N_API_KEY et N8N_DEFAULT_USER_EMAIL dans .env
    """
    import json

    user = UserRepository(db).get_by_email(settings.N8N_DEFAULT_USER_EMAIL)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Utilisateur {settings.N8N_DEFAULT_USER_EMAIL} introuvable. Créez-le ou changez N8N_DEFAULT_USER_EMAIL.",
        )

    scan_type = body.scan_type if body.scan_type in ("quick", "standard", "deep") else "standard"
    from app.models.scan import ScanType
    st = ScanType(scan_type)

    new_scan = ScanRepository(db).create(
        target_url=body.target_url.rstrip("/"),
        scan_type=st,
        status=ScanStatus.PENDING,
        progress=0,
        scan_logs=json.dumps(["[n8n] Scan déclenché par workflow"]),
        owner_id=user.id,
    )

    background_tasks.add_task(run_scan_in_background, new_scan.id, body.selected_checks)

    await notify_scan_event("scan.started", {
        "scan_id": new_scan.id,
        "target_url": new_scan.target_url,
        "triggered_by": "n8n",
    })

    return ScanStatusResponse.model_validate(new_scan)


@router.get("/n8n/health", summary="Healthcheck pour workflows n8n")
def n8n_health():
    return {
        "status": "ok",
        "platform": "EvAPI",
        "n8n_webhook_configured": bool(settings.N8N_WEBHOOK_URL),
        "n8n_api_configured": bool(settings.N8N_API_KEY),
    }
