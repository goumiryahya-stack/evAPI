"""
routers/auth.py
───────────────
Endpoints d'authentification :
  POST /api/v1/auth/register → Inscription
  POST /api/v1/auth/login    → Connexion (retourne un JWT)
  GET  /api/v1/auth/me       → Profil de l'utilisateur connecté

Sécurité :
  - Mots de passe hachés avec bcrypt (jamais en clair en base)
  - JWT signé avec HS256 — expire après N minutes (configurable)
  - Email unique vérifié avant insertion
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import hash_password, verify_password, create_access_token
from app.deps import get_current_active_user
from app.models.user import User
from app.schemas.scan import UserCreate, UserResponse, TokenResponse, LoginRequest

router = APIRouter(prefix="/auth", tags=["Authentication"])


# ── POST /register ────────────────────────────────────────────────────────────

@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Créer un nouveau compte utilisateur",
)
def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """
    Inscription d'un nouvel utilisateur.

    Flow :
      1. Vérifie que l'email n'existe pas déjà (unicité)
      2. Hache le mot de passe avec bcrypt
      3. Insère l'utilisateur en base
      4. Génère et retourne un JWT d'accès immédiatement
         (l'utilisateur est connecté dès l'inscription)

    Erreur 409 si l'email est déjà utilisé.
    """
    # 1. Vérifier l'unicité de l'email
    existing = db.query(User).filter(User.email == user_data.email).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Un compte avec cet email existe déjà",
        )

    # 2. Créer l'utilisateur avec le mot de passe haché
    new_user = User(
        email=user_data.email,
        full_name=user_data.full_name,
        hashed_password=hash_password(user_data.password),
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)  # Recharge pour récupérer l'id généré en base

    # 3. Générer le token JWT (claim "sub" = email)
    token = create_access_token(data={"sub": new_user.email})

    return TokenResponse(
        access_token=token,
        user=UserResponse.model_validate(new_user),
    )


# ── POST /login ───────────────────────────────────────────────────────────────

@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Se connecter et obtenir un JWT",
)
def login(credentials: LoginRequest, db: Session = Depends(get_db)):
    """
    Connexion avec email + mot de passe.

    Sécurité : on retourne TOUJOURS le même message d'erreur générique
    pour éviter de révéler si l'email existe ("user enumeration attack").

    Flow :
      1. Cherche l'utilisateur par email
      2. Vérifie le mot de passe avec bcrypt.verify()
      3. Retourne un JWT signé si correct
    """
    # Message d'erreur générique (sécurité anti-enumération)
    invalid_credentials = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Email ou mot de passe incorrect",
        headers={"WWW-Authenticate": "Bearer"},
    )


    # 1. Chercher l'utilisateur
    user = db.query(User).filter(User.email == credentials.email).first()
    if not user:
        raise invalid_credentials

    # 2. Vérifier le mot de passe (bcrypt ; re-hash si ancien compte en clair)
    stored = user.hashed_password or ""
    if stored.startswith("$2"):
        password_ok = verify_password(credentials.password, stored)
    else:
        password_ok = credentials.password == stored
        if password_ok:
            user.hashed_password = hash_password(credentials.password)
            db.commit()

    if not password_ok:
        raise invalid_credentials

    # 3. Vérifier que le compte est actif
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Compte désactivé — contactez l'administrateur",
        )

    # 4. Générer le JWT
    token = create_access_token(data={"sub": user.email})

    return TokenResponse(
        access_token=token,
        user=UserResponse.model_validate(user),
    )


# ── GET /me ───────────────────────────────────────────────────────────────────

@router.get(
    "/me",
    response_model=UserResponse,
    summary="Obtenir le profil de l'utilisateur connecté",
)
def get_me(current_user: User = Depends(get_current_active_user)):
    """
    Retourne le profil de l'utilisateur authentifié.
    Nécessite un token JWT valide dans le header Authorization: Bearer <token>.
    """
    return UserResponse.model_validate(current_user)
