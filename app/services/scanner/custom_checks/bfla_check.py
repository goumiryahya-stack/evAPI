"""
custom_checks/bfla_check.py
─────────────────────────────
Check custom — API5:2023 BFLA (Broken Function Level Authorization).

Teste si un utilisateur muni d'un rôle restreint (ex: "user") peut malgré
tout accéder à des fonctions réservées à un rôle privilégié (ex: "admin").

Contrairement aux checks de scan_engine.py (anonymes, sans identifiants),
celui-ci nécessite un token du rôle faible à tester — fourni par
l'utilisateur d'EvAPI au lancement du scan (ScanCreate.auth).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

logger = logging.getLogger("evapi.bfla_check")

REQUEST_TIMEOUT_SECONDS = 15.0


class BflaCheckError(Exception):
    """Erreur bloquante de configuration du check (pas les échecs réseau par requête)."""


@dataclass
class BflaTestTarget:
    method: str
    path: str
    required_role: str


@dataclass
class BflaFinding:
    method: str
    path: str
    status_code: int
    tested_role: str
    description: str


# Endpoints fonctionnels privilégiés typiques — même logique que les chemins
# admin déjà testés (sans auth) dans scan_engine._check_auth, mais ici avec
# un token valide de rôle faible pour vérifier l'autorisation par fonction.
DEFAULT_TARGETS: list[BflaTestTarget] = [
    BflaTestTarget("GET", "/admin", "admin"),
    BflaTestTarget("GET", "/admin/users", "admin"),
    BflaTestTarget("GET", "/api/admin/users", "admin"),
    BflaTestTarget("DELETE", "/api/v1/users/1", "admin"),
    BflaTestTarget("GET", "/admin/settings", "admin"),
]


async def check_bfla(
    base_url: str,
    weak_role_token: str,
    role_name: str,
    targets: list[BflaTestTarget] | None = None,
) -> list[BflaFinding]:
    """
    Pour chaque target, appelle l'endpoint avec le token du rôle faible.

    Une réponse 2xx (au lieu du 403 attendu) constitue un finding BFLA.
    Les targets dont required_role == role_name sont ignorées (non pertinent :
    on ne teste pas qu'un admin accède à une route admin).

    Chaque requête est isolée : une erreur réseau logue un warning et passe
    à la target suivante, sans faire échouer le check dans son ensemble.
    """
    targets = targets if targets is not None else DEFAULT_TARGETS
    findings: list[BflaFinding] = []

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=True) as client:
        for target in targets:
            if target.required_role == role_name:
                continue
            try:
                response = await client.request(
                    target.method,
                    base_url.rstrip("/") + target.path,
                    headers={"Authorization": f"Bearer {weak_role_token}"},
                )
                if 200 <= response.status_code < 300:
                    findings.append(BflaFinding(
                        method=target.method,
                        path=target.path,
                        status_code=response.status_code,
                        tested_role=role_name,
                        description=(
                            f"{target.method} {target.path} accessible avec le rôle "
                            f"'{role_name}' alors qu'il nécessite normalement "
                            f"'{target.required_role}' (HTTP {response.status_code})."
                        ),
                    ))
            except httpx.HTTPError as exc:
                logger.warning(
                    "Check BFLA ignoré pour %s %s : %s", target.method, target.path, exc
                )

    return findings
