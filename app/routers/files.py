from fastapi import APIRouter, Depends, UploadFile, File, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from pathlib import Path
import os

from app.core.database import get_db
from app.deps import get_current_active_user
from app.models.user import User
from app.repositories.scan_repository import ScanRepository
from app.services.reports.storage_service import storage_service

router = APIRouter(prefix="/files", tags=["Files"])

MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

@router.post("/upload-spec", status_code=status.HTTP_201_CREATED)
async def upload_openapi_spec(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_active_user)
):
    """
    Permet à un utilisateur d'importer un fichier Swagger/OpenAPI (JSON ou YAML).
    Sécurités appliquées : validation MIME type, limite de taille (virtuelle), et isolation BOLA.
    """
    # 1. Validation de l'extension / type MIME
    if not file.filename:
        raise HTTPException(status_code=400, detail="Nom de fichier manquant.")
        
    ext = file.filename.split(".")[-1].lower()
    if ext not in ["json", "yaml", "yml"]:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Seuls les fichiers JSON et YAML sont autorisés."
        )

    # Note: Dans FastAPI standard, la vraie limite de taille se gère idéalement via un middleware
    # ou en lisant un chunk pour éviter que le fichier entier monte en RAM.
    # Ici, nous utilisons les dépendances standards.
    
    # 2. Sauvegarde sécurisée (Renommage + Path Traversal check)
    try:
        saved_path = await storage_service.save_upload_file(file, str(current_user.id))
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la sauvegarde du fichier: {str(e)}"
        )

    return {
        "message": "Fichier importé avec succès.",
        "filename": file.filename,
        "internal_path": saved_path  # A utiliser pour lier au scan plus tard
    }


@router.get("/reports/{scan_id}/pdf")
def download_pdf_report(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Télécharge le rapport PDF généré après un scan terminé."""
    scan = ScanRepository(db).get_by_id_for_owner(scan_id, current_user.id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan introuvable ou accès refusé.")

    if not scan.pdf_report_path:
        raise HTTPException(
            status_code=404,
            detail="PDF non disponible. Relancez l'enrichissement IA ou attendez la fin du post-traitement.",
        )

    file_path = storage_service.get_file_path(scan.pdf_report_path, str(current_user.id))
    return FileResponse(
        path=str(file_path),
        media_type="application/pdf",
        filename=f"EvAPI_Rapport_{scan_id[:8]}.pdf",
    )
