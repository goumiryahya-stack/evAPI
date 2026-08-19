"""
routers/scans.py
────────────────
Endpoints de gestion des scans :
  POST   /api/v1/scans              → Créer et lancer un scan (BackgroundTasks)
  GET    /api/v1/scans              → Lister mes scans
  GET    /api/v1/scans/{id}         → Détail complet d'un scan
  GET    /api/v1/scans/{id}/status  → Polling léger (état + progression)
  GET    /api/v1/scans/{id}/executed-checks → Traçabilité checks demandés/exécutés
  DELETE /api/v1/scans/{id}         → Annuler un scan en cours

Architecture asynchrone :
  Le scan réel NE se fait PAS dans la requête HTTP.
  On crée l'entrée en base (status=PENDING), on répond immédiatement au client
  (HTTP 202 Accepted), puis on lance le moteur dans un thread de fond
  via BackgroundTasks de FastAPI.

  Le frontend React fait ensuite du POLLING sur GET /scans/{id}/status
  toutes les 2-3 secondes pour mettre à jour la barre de progression.
"""

import json
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.deps import get_current_active_user
from app.models.scan import Scan, ScanStatus
from app.models.user import User
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import (
    ChecksReportResponse,
    ScanCreate,
    ScanListItem,
    ScanResponse,
    ScanStatusResponse,
)
from app.services.reports.storage_service import storage_service
from app.services.scanner.scan_engine import run_scan_in_background

router = APIRouter(prefix="/scans", tags=["Scans"])


# ── POST /scans — Lancer un nouveau scan ─────────────────────────────────────

@router.post(
    "",
    response_model=ScanStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,  # 202 = "J'ai reçu, je traite en arrière-plan"
    summary="Lancer un nouveau scan de sécurité API",
)
def create_scan(
    scan_data: ScanCreate,
    background_tasks: BackgroundTasks,  # Injecté automatiquement par FastAPI
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Crée un scan et le lance en arrière-plan.

    ┌─────────────────────────────────────────────────────────────┐
    │  FLUX ASYNCHRONE — Comment ça marche ?                     │
    │                                                             │
    │  1. React envoie POST /scans avec {url, type, checks}       │
    │  2. FastAPI crée l'entrée Scan en base (status=PENDING)     │
    │  3. FastAPI répond IMMÉDIATEMENT → HTTP 202 + {scan_id}     │
    │  4. Le moteur démarre dans un thread de fond (BackgroundTask)│
    │  5. React poll GET /scans/{id}/status toutes les 2-3s      │
    │  6. Le moteur met à jour progress et status en base         │
    │  7. Quand status=COMPLETED → React navigue vers le rapport  │
    └─────────────────────────────────────────────────────────────┘
    """
    # 0. Anti-doublon : bloquer si un scan est déjà en cours (PENDING/RUNNING)
    #    sur cette même URL pour cet utilisateur.
    scan_repo = ScanRepository(db)
    existing = scan_repo.get_active_by_owner_and_url(current_user.id, scan_data.target_url)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Un scan est déjà en cours sur {scan_data.target_url} (id={existing.id})",
        )

    # 0b. Si une spec OpenAPI a été importée, résoudre son chemin réel et
    #    vérifier qu'elle appartient bien à l'utilisateur courant (BOLA).
    #    Erreur 403/404 immédiate si le fichier n'existe pas / n'est pas à lui.
    openapi_spec_path = None
    if scan_data.openapi_spec_id:
        resolved = storage_service.get_file_path(scan_data.openapi_spec_id, str(current_user.id))
        openapi_spec_path = str(resolved)

    # 1. Créer l'entrée Scan en base avec status=PENDING
    # Le SELECT ci-dessus (étape 0) couvre le cas normal ; l'index UNIQUE
    # partiel en base (uq_active_scan_per_target_owner) couvre le cas de
    # course entre deux requêtes simultanées — IntegrityError → 409.
    try:
        new_scan = scan_repo.create(
            target_url=scan_data.target_url,
            scan_type=scan_data.scan_type,
            status=ScanStatus.PENDING,
            progress=0,
            scan_logs=json.dumps(["Scan créé, en attente d'exécution..."]),
            owner_id=current_user.id,
        )
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Un scan est déjà en cours sur {scan_data.target_url}.",
        )

    # 2. Planifier le moteur de scan en arrière-plan
    # IMPORTANT : on passe l'ID (pas l'objet ORM) car la session DB
    # est liée à la requête actuelle et sera fermée après la réponse.
    # Le moteur ouvrira SA PROPRE session DB.
    background_tasks.add_task(
        run_scan_in_background,
        scan_id=new_scan.id,
        checks=scan_data.selected_checks,
        openapi_spec_path=openapi_spec_path,
        auth=scan_data.auth.model_dump() if scan_data.auth else None,
    )

    # 3. Retourner immédiatement le scan_id pour que React puisse poller
    return _scan_status_response(new_scan)


# ── GET /scans — Lister mes scans ─────────────────────────────────────────────

@router.get(
    "",
    response_model=list[ScanListItem],
    summary="Lister tous mes scans",
)
def list_scans(
    skip: int = 0,
    limit: int = 20,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Retourne la liste des scans de l'utilisateur connecté.
    Paginée avec skip/limit pour éviter de charger des milliers de scans.

    SÉCURITÉ : filtre obligatoire sur owner_id — un utilisateur ne voit
    que SES propres scans (principe du moindre privilège).
    """
    scans = ScanRepository(db).list_by_owner(current_user.id, skip=skip, limit=limit)
    return [ScanListItem.model_validate(s) for s in scans]


# ── GET /scans/{id}/status — Polling léger ────────────────────────────────────

@router.get(
    "/{scan_id}/status",
    response_model=ScanStatusResponse,
    summary="Récupérer l'état d'un scan (endpoint de polling)",
)
def get_scan_status(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Endpoint LÉGER utilisé pour le polling React (toutes les 2-3 secondes).

    Retourne uniquement : id, status, progress, score, error_message.
    Ne charge PAS les vulnérabilités (trop lourd pour du polling fréquent).

    Le composant React ScanInProgress.jsx appelle cet endpoint en boucle
    jusqu'à ce que status soit 'completed', 'cancelled' ou 'error'.

    Exemple de code React pour le polling :
        useEffect(() => {
          const interval = setInterval(async () => {
            const res = await fetch(`/api/v1/scans/${scanId}/status`);
            const data = await res.json();
            setProgress(data.progress);
            if (['completed','cancelled','error'].includes(data.status)) {
              clearInterval(interval);
            }
          }, 2500); // toutes les 2.5 secondes
          return () => clearInterval(interval);
        }, [scanId]);
    """
    scan = _get_scan_or_404(scan_id, current_user.id, db)
    return _scan_status_response(scan)


# ── GET /scans/{id}/executed-checks — Traçabilité des checks ─────────────────

@router.get(
    "/{scan_id}/executed-checks",
    response_model=ChecksReportResponse,
    summary="Checks demandés vs réellement exécutés pour ce scan",
)
def get_scan_executed_checks(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Traçabilité de selected_checks : ce qui a été demandé, ce qui a
    effectivement tourné, et ce qui a été demandé sans implémentation
    backend correspondante (ex: libellés UI non encore développés).

    Vide (listes vides) si le scan n'a pas encore atteint la phase des
    checks OWASP (status PENDING, ou erreur avant cette phase).
    """
    scan = _get_scan_or_404(scan_id, current_user.id, db)
    if not scan.checks_report:
        return ChecksReportResponse()
    return ChecksReportResponse(**json.loads(scan.checks_report))


# ── GET /scans/{id} — Détail complet ─────────────────────────────────────────

@router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    summary="Obtenir le détail complet d'un scan avec ses vulnérabilités",
)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Retourne le scan complet avec :
      - La liste des vulnérabilités détectées
      - Le rapport de synthèse (si scan terminé)

    Utilisé par ReportDetail.jsx pour afficher tous les détails.
    """
    scan = _get_scan_or_404(scan_id, current_user.id, db)
    return ScanResponse.model_validate(scan)


# ── DELETE /scans/{id} — Annuler un scan ─────────────────────────────────────

@router.delete(
    "/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Annuler un scan en cours ou en attente",
)
def cancel_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Annule un scan en cours ou en attente.

    Mécanisme d'annulation :
      On met status=CANCELLED en base. Le moteur de scan vérifie
      ce statut à chaque étape et s'arrête proprement s'il est CANCELLED.
    """
    scan = _get_scan_or_404(scan_id, current_user.id, db)

    # On ne peut annuler que les scans actifs
    if scan.status not in (ScanStatus.PENDING, ScanStatus.RUNNING):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Impossible d'annuler un scan avec le statut '{scan.status}'",
        )

    ScanRepository(db).cancel(scan)
    # HTTP 204 = No Content (succès sans corps de réponse)


# ── Utilitaire interne ────────────────────────────────────────────────────────

def _scan_status_response(scan: Scan) -> ScanStatusResponse:
    """Construit la réponse de polling avec les logs parsés."""
    data = ScanStatusResponse.model_validate(scan)
    data.logs = json.loads(scan.scan_logs or "[]")
    return data


def _get_scan_or_404(scan_id: str, owner_id: str, db: Session) -> Scan:
    """
    Récupère un scan ou lève une 404.

    SÉCURITÉ CRITIQUE — BOLA (Broken Object Level Authorization, API1:2023) :
    On filtre TOUJOURS par owner_id en plus du scan_id.
    Sans ce filtre, un utilisateur A pourrait accéder aux scans
    de l'utilisateur B en devinant l'UUID → BOLA !

    Ex. d'attaque sans cette protection :
        GET /api/v1/scans/uuid-de-l-utilisateur-B/status
        → Fuite de données privées
    """
    scan = ScanRepository(db).get_by_id_for_owner(scan_id, owner_id)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan introuvable ou accès refusé",
        )
    return scan
