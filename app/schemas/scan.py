"""
schemas/scan.py
───────────────
Schémas Pydantic v2 pour la validation et la sérialisation des données de scan.

Règle fondamentale : séparer clairement les schémas :
  - *Create  : données reçues du client (INPUT)
  - *Update  : mise à jour partielle
  - *Response: données envoyées au client (OUTPUT)

Cela évite de renvoyer accidentellement des données sensibles
et garantit une validation stricte des entrées.
"""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, HttpUrl, Field, computed_field, field_validator

from app.models.scan import ScanStatus, ScanType, SeverityLevel


# ═══════════════════════════════════════════════════════════════════════════════
#  SCAN SCHEMAS
# ═══════════════════════════════════════════════════════════════════════════════

class ScanAuthConfig(BaseModel):
    """
    Identifiants d'un rôle à privilèges restreints sur l'API CIBLE (pas EvAPI).

    Utilisés uniquement par les checks BFLA (API5:2023) et Mass Assignment
    (API3:2023), qui ont besoin d'un token valide pour tester si ce rôle
    accède à des fonctions ou des champs qui devraient lui être interdits.
    """
    token: str = Field(..., description="Bearer token du rôle faible sur l'API cible")
    role_name: str = Field(default="user", description="Nom du rôle testé (ex: 'user')")


class ScanCreate(BaseModel):
    """
    Données reçues du frontend React pour créer un nouveau scan.
    Validé AVANT d'entrer en base de données.
    """
    target_url: str = Field(
        ...,
        description="URL de l'API à auditer",
        examples=["https://api.monsite.com"],
        min_length=10,
        max_length=2048,
    )
    scan_type: ScanType = Field(
        default=ScanType.STANDARD,
        description="Profondeur d'analyse : quick / standard / deep",
    )
    # Vérifications OWASP sélectionnées par l'utilisateur
    selected_checks: list[str] = Field(
        default_factory=list,
        description="Liste des vérifications OWASP à effectuer",
    )
    # Chemin retourné par POST /files/upload-spec (internal_path) — si fourni,
    # le moteur scanne tous les endpoints de la spec au lieu de la seule target_url.
    openapi_spec_id: Optional[str] = Field(
        default=None,
        description="Identifiant (chemin) du fichier OpenAPI/Swagger importé via /files/upload-spec",
    )
    auth: Optional[ScanAuthConfig] = Field(
        default=None,
        description="Identifiants d'un rôle restreint sur l'API cible, pour les checks BFLA/Mass Assignment",
    )

    @field_validator("target_url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        """Vérifie que l'URL commence par http:// ou https://."""
        if not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError("L'URL doit commencer par http:// ou https://")
        return v.rstrip("/")


class ScanStatusUpdate(BaseModel):
    """Mise à jour partielle d'un scan (utilisée en interne par le moteur)."""
    status: Optional[ScanStatus] = None
    progress: Optional[int] = Field(None, ge=0, le=100)
    error_message: Optional[str] = None


class VulnerabilityResponse(BaseModel):
    """
    Schéma de réponse pour une vulnérabilité.
    Sérialisé depuis le modèle SQLAlchemy Vulnerability.
    """
    id: str
    owasp_category: str
    title: str
    description: Optional[str] = None
    recommendation: Optional[str] = None
    endpoint: Optional[str] = None
    http_snippet: Optional[str] = None
    severity: SeverityLevel
    remediation_status: str
    ai_recommendation: Optional[str] = None
    created_at: datetime

    # model_config dit à Pydantic de lire les attributs SQLAlchemy directement
    model_config = {"from_attributes": True}


class ReportResponse(BaseModel):
    """Schéma de réponse pour le rapport de synthèse d'un scan."""
    id: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    security_score: float
    executive_summary: Optional[str] = None
    duration_seconds: Optional[int] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanResponse(BaseModel):
    """
    Schéma de réponse complet pour un scan.
    Envoyé au composant React pour affichage et polling.

    Le frontend fait un GET /api/v1/scans/{scan_id}/status toutes les Xs
    pour mettre à jour la barre de progression (ScanInProgress.jsx).
    """
    id: str
    target_url: str
    scan_type: ScanType
    status: ScanStatus
    progress: int
    score: Optional[float] = None
    error_message: Optional[str] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    owner_id: str

    # exclude=True : on lit pdf_report_path depuis l'objet ORM (via
    # from_attributes) pour calculer pdf_available ci-dessous, mais on ne
    # le sérialise JAMAIS dans la réponse JSON — c'est un chemin de fichier
    # absolu côté serveur (fuite d'infrastructure, API3:2023). Le
    # téléchargement passe par l'endpoint dédié GET /files/reports/{id}/pdf
    # qui résout ce chemin côté serveur, jamais depuis une valeur cliente.
    pdf_report_path: Optional[str] = Field(default=None, exclude=True)

    # Inclus seulement si le scan est terminé (lazily populated)
    vulnerabilities: list[VulnerabilityResponse] = []
    report: Optional[ReportResponse] = None

    model_config = {"from_attributes": True}

    @computed_field
    @property
    def pdf_available(self) -> bool:
        """Indique si un rapport PDF a été généré pour ce scan."""
        return bool(self.pdf_report_path)


class ScanStatusResponse(BaseModel):
    """
    Schéma léger pour le polling (GET /scans/{id}/status).
    Ne renvoie PAS les vulnérabilités — optimisé pour la fréquence.
    Le frontend React poll cet endpoint toutes les 2-3 secondes.
    """
    id: str
    status: ScanStatus
    progress: int        # 0-100 pour la barre de progression
    score: Optional[float] = None
    error_message: Optional[str] = None
    logs: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class ChecksReportResponse(BaseModel):
    """
    Traçabilité des checks pour un scan (GET /scans/{id}/executed-checks).

    - requested : tel qu'envoyé dans ScanCreate.selected_checks (vide = "tous")
    - executed  : checks du pipeline OWASP réellement lancés
    - unavailable : libellés demandés sans check backend correspondant
      (ex: "JWT mal configuré", "Exposition de données" — proposés par
      l'UI mais non implémentés)
    """
    requested: list[str] = Field(default_factory=list)
    executed: list[str] = Field(default_factory=list)
    unavailable: list[str] = Field(default_factory=list)


class ScanListItem(BaseModel):
    """Version allégée pour la liste des scans (GET /scans)."""
    id: str
    target_url: str
    scan_type: ScanType
    status: ScanStatus
    progress: int
    score: Optional[float] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class VulnerabilityListItem(VulnerabilityResponse):
    """Vulnérabilité avec contexte du scan parent (liste globale)."""
    target_url: str = ""


class DashboardStatsResponse(BaseModel):
    """Statistiques agrégées pour le tableau de bord."""
    total_scans: int
    completed_scans: int
    running_scans: int
    open_vulnerabilities: int
    average_score: float
    unique_apis: int
    vulnerabilities_by_severity: dict[str, int]
    vulnerabilities_by_owasp: list[dict]
    recent_scans: list[ScanListItem]


# ═══════════════════════════════════════════════════════════════════════════════
#  AUTH SCHEMAS (utilisés par les routers auth)
# ═══════════════════════════════════════════════════════════════════════════════

class UserCreate(BaseModel):
    """Données d'inscription — validées avant création en base."""
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., pattern=r"^[\w\.-]+@[\w\.-]+\.\w{2,}$")
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        """Vérifie la complexité minimale du mot de passe."""
        if not any(c.isupper() for c in v):
            raise ValueError("Le mot de passe doit contenir au moins une majuscule")
        if not any(c.isdigit() for c in v):
            raise ValueError("Le mot de passe doit contenir au moins un chiffre")
        return v


class UserResponse(BaseModel):
    """Profil utilisateur renvoyé au client — sans mot de passe !"""
    id: str
    email: str
    full_name: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    """Réponse d'authentification — contient le JWT."""
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class LoginRequest(BaseModel):
    """Identifiants de connexion."""
    email: str
    password: str
