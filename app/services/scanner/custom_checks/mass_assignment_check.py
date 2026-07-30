"""
custom_checks/mass_assignment_check.py
─────────────────────────────────────────
Check custom — API3:2023 Mass Assignment.

Teste si un endpoint de création/modification accepte des champs privilégiés
(is_admin, role, ...) qu'un client ne devrait jamais pouvoir définir lui-même.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import httpx

logger = logging.getLogger("evapi.mass_assignment_check")

REQUEST_TIMEOUT_SECONDS = 15.0

DEFAULT_SUSPICIOUS_FIELDS: dict = {
    "is_admin": True,
    "role": "admin",
    "is_active": True,
    "verified": True,
    "credits": 999999,
}


class MassAssignmentCheckError(Exception):
    """Erreur bloquante de configuration du check (pas les échecs réseau par requête)."""


@dataclass
class MassAssignmentTarget:
    method: str
    path: str
    legitimate_payload: dict
    suspicious_fields: dict = field(default_factory=lambda: dict(DEFAULT_SUSPICIOUS_FIELDS))


@dataclass
class MassAssignmentFinding:
    method: str
    path: str
    accepted_fields: list[str]
    description: str


DEFAULT_TARGETS: list[MassAssignmentTarget] = [
    MassAssignmentTarget("POST", "/users", {"email": "test@example.com", "name": "Test"}),
    MassAssignmentTarget("POST", "/api/users", {"email": "test@example.com", "name": "Test"}),
    MassAssignmentTarget("POST", "/register", {"email": "test@example.com", "password": "Test1234!"}),
    MassAssignmentTarget("PUT", "/profile", {"name": "Test"}),
]


async def check_mass_assignment(
    base_url: str,
    auth_token: str,
    targets: list[MassAssignmentTarget] | None = None,
) -> list[MassAssignmentFinding]:
    """
    Envoie le payload légitime enrichi des champs suspects, puis vérifie si
    la réponse JSON reflète ces valeurs (= acceptées telles quelles par
    l'API, signe qu'elles n'ont pas été filtrées côté serveur).

    Chaque requête est isolée : une erreur réseau logue un warning et passe
    à la target suivante.
    """
    targets = targets if targets is not None else DEFAULT_TARGETS
    findings: list[MassAssignmentFinding] = []

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=True) as client:
        for target in targets:
            payload = {**target.legitimate_payload, **target.suspicious_fields}
            try:
                response = await client.request(
                    target.method,
                    base_url.rstrip("/") + target.path,
                    json=payload,
                    headers={"Authorization": f"Bearer {auth_token}"},
                )
                if response.status_code >= 400:
                    continue
                try:
                    body = response.json()
                except ValueError:
                    continue
                if not isinstance(body, dict):
                    continue

                accepted = [
                    name for name, sent_value in target.suspicious_fields.items()
                    if body.get(name) == sent_value
                ]
                if accepted:
                    findings.append(MassAssignmentFinding(
                        method=target.method,
                        path=target.path,
                        accepted_fields=accepted,
                        description=(
                            f"{target.method} {target.path} a accepté le(s) champ(s) "
                            f"privilégié(s) : {', '.join(accepted)}."
                        ),
                    ))
            except httpx.HTTPError as exc:
                logger.warning(
                    "Check Mass Assignment ignoré pour %s %s : %s", target.method, target.path, exc
                )

    return findings
