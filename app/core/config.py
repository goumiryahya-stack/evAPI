"""
core/config.py
──────────────
Centralise TOUTE la configuration de l'application via Pydantic Settings.
Les valeurs sont lues depuis les variables d'environnement (fichier .env).
Cela garantit un seul point de vérité pour la configuration.
"""

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Valeur par défaut volontairement non sécurisée — bloquée hors local au démarrage.
DEFAULT_INSECURE_SECRET_KEY = "changeme-insecure-dev-only"


class Settings(BaseSettings):
    # ── Application ─────────────────────────────
    # ENVIRONMENT : local | development | staging | production
    ENVIRONMENT: str = "local"
    APP_ENV: str = "development"  # rétrocompat (.env existants)
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8000
    DEBUG: bool = True
    PROJECT_NAME: str = "EvAPI Backend"
    API_V1_PREFIX: str = "/api/v1"

    # ── Base de données ──────────────────────────
    # SQLite sync (dev actuel). Async ultérieur :
    # sqlite+aiosqlite:///./evapi.db
    # postgresql+asyncpg://user:password@localhost:5432/evapi
    DATABASE_URL: str = "sqlite:///./scanapi.db"

    # ── Sécurité JWT ─────────────────────────────
    SECRET_KEY: str = DEFAULT_INSECURE_SECRET_KEY
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # ── CORS ─────────────────────────────────────
    # CSV ou liste ; ALLOWED_ORIGINS reste supporté pour rétrocompat
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000"
    ALLOWED_ORIGINS: str = ""

    @property
    def allowed_origins_list(self) -> list[str]:
        """Origines CORS : CORS_ORIGINS prioritaire, sinon ALLOWED_ORIGINS."""
        raw = (self.CORS_ORIGINS or self.ALLOWED_ORIGINS or "").strip()
        return [origin.strip() for origin in raw.split(",") if origin.strip()]

    # ── OWASP ZAP ────────────────────────────────
    ZAP_API_URL: str = "http://127.0.0.1:8080"
    ZAP_API_KEY: str = ""
    ZAP_ENABLED: bool = False  # True ou check "zap" dans selected_checks

    # ── Ollama (IA locale) ────────────────────────
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"
    AI_ENABLED: bool = True

    # ── PDF ─────────────────────────────────────
    PDF_ENABLED: bool = True

    # ── n8n (automation & webhooks) ─────────────
    N8N_WEBHOOK_URL: str = ""
    N8N_WEBHOOK_TIMEOUT_SECONDS: int = 15
    N8N_API_KEY: str = ""
    N8N_DEFAULT_USER_EMAIL: str = "demo@evapi.com"

    @property
    def effective_environment(self) -> str:
        """ENVIRONMENT prioritaire ; sinon APP_ENV pour les anciens .env."""
        return (self.ENVIRONMENT or self.APP_ENV or "local").lower()

    @property
    def is_local_env(self) -> bool:
        return self.effective_environment in {"local", "development", "dev"}

    @property
    def is_postgres(self) -> bool:
        return self.DATABASE_URL.startswith("postgresql")

    @field_validator("SECRET_KEY")
    @classmethod
    def warn_empty_secret(cls, value: str) -> str:
        if not value or not value.strip():
            return DEFAULT_INSECURE_SECRET_KEY
        return value

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )


@lru_cache()
def get_settings() -> Settings:
    """
    Retourne les paramètres en singleton grâce à @lru_cache.
    Permet d'éviter de relire le fichier .env à chaque requête.
    """
    return Settings()


settings = get_settings()
