"""
custom_checks/bola.py
──────────────────────
Check custom — API1:2023 BOLA (Broken Object Level Authorization).
"""

import httpx

from app.models.scan import SeverityLevel

BOLA_PATHS = ["/api/v1/users/1", "/api/users/1", "/api/v1/orders/1", "/api/v1/accounts/1"]


async def check_bola(url: str) -> dict | None:
    """API1 — BOLA : accès aux ressources d'autres utilisateurs via IDs."""
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            for path in BOLA_PATHS:
                r = await client.get(url.rstrip("/") + path)
                if r.status_code == 200:
                    return {
                        "owasp_category": "API1:2023",
                        "title": "BOLA — Accès non autorisé aux objets",
                        "severity": SeverityLevel.CRITICAL,
                        "endpoint": f"GET {path}",
                        "description": f"{path} retourne HTTP 200 sans authentification. En changeant l'ID, un attaquant accède aux données de n'importe quel utilisateur.",
                        "recommendation": "Valider côté serveur que l'utilisateur connecté est propriétaire de la ressource demandée. Ne pas exposer les IDs séquentiels.",
                        "http_snippet": f"GET {url}{path}\nAuthorization: Bearer <token_user_A>\n→ HTTP 200 avec données user B",
                    }
    except Exception:
        pass
    return None
