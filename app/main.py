"""
main.py — Point d'entrée de l'application FastAPI EvAPI
──────────────────────────────────────────────────────────
Ce fichier configure et monte l'application FastAPI complète :
  - Cycle de vie (démarrage / arrêt)
  - Middleware CORS (communication avec le frontend React)
  - Inclusion de tous les routers
  - Endpoint de healthcheck
  - Configuration Swagger UI

Lancement :
  uvicorn app.main:app --reload --port 8000
"""

import logging
import traceback
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import DEFAULT_INSECURE_SECRET_KEY, get_settings
from app.core.database import create_tables
from app.core.logging_config import configure_json_logging
from app.routers import auth, scans, reports, dashboard, files, integrations

logger = logging.getLogger("evapi.main")
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Gestionnaire de cycle de vie de l'application.

    Code AVANT yield → exécuté au DÉMARRAGE
    Code APRÈS yield  → exécuté à l'ARRÊT
    """
    configure_json_logging()

    env = settings.effective_environment
    if (
        not settings.is_local_env
        and settings.SECRET_KEY in {
            DEFAULT_INSECURE_SECRET_KEY,
            "changeme",
            "CHANGE_ME_IN_PRODUCTION_super_secret_key_32chars",
        }
    ):
        raise RuntimeError(
            "SECRET_KEY non sécurisée : définissez une clé forte dans .env "
            f"(ENVIRONMENT={env!r})."
        )

    logger.info("--- %s démarrage [env=%s] ---", settings.PROJECT_NAME, env)
    # create_tables : dev uniquement — en prod préférer Alembic
    create_tables()
    logger.info("--- Tables de base de données vérifiées / créées ---")

    yield

    logger.info("--- Application en cours d'arrêt... ---")


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="""
## EvAPI Backend — Moteur d'audit de sécurité API

API RESTful pour l'analyse automatisée de la sécurité des APIs selon l'**OWASP API Security Top 10**.

### Fonctionnalités
- Authentification JWT OAuth2
- Scan asynchrone (checks OWASP + OWASP ZAP optionnel)
- Rapports, PDF
- Webhooks n8n (Slack / Jira) — l'enrichissement IA (Ollama) se fait côté n8n, jamais depuis ce backend

### Polling depuis React
```
GET /api/v1/scans/{scan_id}/status   (toutes les 2-3 secondes)
```
    """,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
    openapi_url="/openapi.json" if settings.DEBUG else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    max_age=600,
)

API_PREFIX = settings.API_V1_PREFIX

app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(scans.router, prefix=API_PREFIX)
app.include_router(reports.router, prefix=API_PREFIX)
app.include_router(reports.vuln_router, prefix=API_PREFIX)
app.include_router(dashboard.router, prefix=API_PREFIX)
app.include_router(files.router, prefix=API_PREFIX)
app.include_router(integrations.router, prefix=API_PREFIX)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """
    Logue la stack trace côté serveur ; renvoie une 500 générique au client.
    Les HTTPException / RequestValidationError gardent leurs handlers FastAPI natifs
    (plus spécifiques dans le MRO).
    """
    if isinstance(exc, (HTTPException, StarletteHTTPException, RequestValidationError)):
        # Ne pas masquer les erreurs HTTP métier / validation
        if isinstance(exc, RequestValidationError):
            return JSONResponse(status_code=422, content={"detail": exc.errors()})
        status_code = getattr(exc, "status_code", 500)
        detail = getattr(exc, "detail", "Erreur")
        return JSONResponse(status_code=status_code, content={"detail": detail})

    logger.error(
        "Exception non gérée sur %s %s\n%s",
        request.method,
        request.url.path,
        traceback.format_exc(),
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "Une erreur interne est survenue."},
    )


@app.get("/health", tags=["System"], summary="Vérification de l'état du serveur")
async def health_check():
    return JSONResponse({
        "status": "healthy",
        "version": "1.0.0",
        "environment": settings.effective_environment,
        "project": settings.PROJECT_NAME,
        "zap_enabled": settings.ZAP_ENABLED,
        "n8n_configured": bool((settings.N8N_WEBHOOK_URL or "").strip()),
    })


@app.get("/", tags=["System"], include_in_schema=False)
async def root():
    return JSONResponse({
        "message": f"Bienvenue sur {settings.PROJECT_NAME}",
        "docs": "/docs",
        "health": "/health",
    })
