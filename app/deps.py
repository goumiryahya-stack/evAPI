"""
app/deps.py
───────────
Dépendances FastAPI réutilisables (Dependency Injection).

Le système Depends() de FastAPI permet d'injecter automatiquement
ces fonctions dans les endpoints, gardant les routers propres et testables.

Dépendances disponibles :
  - get_db()           : session SQLAlchemy (une par requête)
  - get_current_user() : utilisateur authentifié via JWT
  - get_current_active_user() : utilisateur actif uniquement
"""

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token
from app.models.user import User
from app.repositories.user_repository import UserRepository

# ── OAuth2 Bearer Token ──────────────────────────────────────────────────────
# tokenUrl indique à Swagger UI où envoyer les credentials pour le token.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    """
    Extrait et valide l'utilisateur à partir du JWT Bearer Token.

    Flow :
      1. FastAPI extrait le token depuis le header Authorization: Bearer <token>
      2. On décode le JWT et on récupère l'email (claim "sub")
      3. On charge l'utilisateur depuis la base de données
      4. Si une étape échoue → 401 Unauthorized

    Usage dans un router :
        @router.get("/me")
        def get_me(user: User = Depends(get_current_user)):
            return user
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Impossible de valider les identifiants",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # Décoder le token — retourne None si invalide/expiré
    email = decode_access_token(token)
    if not email:
        raise credentials_exception

    # Chercher l'utilisateur en base
    user = UserRepository(db).get_by_email(email)
    if user is None:
        raise credentials_exception

    return user


def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Vérifie que l'utilisateur est actif (non banni/désactivé).
    S'utilise en remplacement de get_current_user quand le statut compte.
    """
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Compte utilisateur désactivé",
        )
    return current_user


def get_current_superuser(
    current_user: User = Depends(get_current_active_user),
) -> User:
    """
    Restreint un endpoint aux superadmins uniquement.
    Usage : pour les endpoints d'administration.
    """
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Droits insuffisants — accès administrateur requis",
        )
    return current_user
