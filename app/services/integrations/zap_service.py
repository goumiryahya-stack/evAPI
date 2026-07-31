"""
Service OWASP ZAP — orchestration spider + scan actif via l'API REST JSON.

ZAP doit tourner en mode daemon, par exemple :
  zap.sh -daemon -port 8080 -config api.key=<ZAP_API_KEY>

Pourquoi ce module existe :
  le moteur OWASP maison (scan_engine) couvre des checks ciblés ;
  ZAP apporte un DAST large (spider + active scan) sans bloquer le reste
  du pipeline si le daemon est indisponible (ZapServiceError gérée à l'appel).

Note logging : `evapi_scan_id` (le Scan.id EvAPI, pour corréler les logs à
un scan précis) est distinct de l'ID interne ZAP renvoyé par
start_spider()/start_active_scan() (identifiant de tâche côté ZAP, appelé
"scanId" dans son API JSON) — les deux ne doivent jamais être confondus.
"""

from __future__ import annotations

import asyncio
import logging
import time

import httpx
from fastapi import HTTPException

from app.core.config import get_settings

logger = logging.getLogger("evapi.zap_service")

POLL_INTERVAL_SECONDS = 5
SPIDER_TIMEOUT_SECONDS = 20 * 60
ACTIVE_SCAN_TIMEOUT_SECONDS = 20 * 60
REQUEST_TIMEOUT_SECONDS = 30.0
HEALTHCHECK_TIMEOUT_SECONDS = 5.0
MAX_RETRIES = 3


class ZapServiceError(Exception):
    """Erreur métier liée à l'API OWASP ZAP — jamais remontée brute au client."""


def raise_as_http_exception(exc: ZapServiceError) -> HTTPException:
    """Convertit une ZapServiceError en HTTPException 503 pour les routers."""
    return HTTPException(status_code=503, detail=str(exc))


def _base_params() -> dict[str, str]:
    settings = get_settings()
    return {"apikey": settings.ZAP_API_KEY}


async def _zap_get(
    client: httpx.AsyncClient,
    path: str,
    params: dict | None = None,
    *,
    evapi_scan_id: str | None = None,
) -> dict:
    """
    Appel GET vers l'API JSON de ZAP, avec retry sur les erreurs réseau
    transitoires (pattern repris de n8n_service.send_scan_complete_webhook :
    MAX_RETRIES tentatives, backoff 2*attempt secondes).

    Distinction volontaire (contrairement à n8n_service, qui retry sur tout
    httpx.HTTPError) :
      - httpx.TransportError / httpx.TimeoutException (connexion, DNS,
        timeout) : transitoire → retry.
      - httpx.HTTPStatusError (4xx/5xx) : erreur applicative claire (clé API
        invalide, endpoint inconnu...) — un retry ne changerait rien, échec
        immédiat.
    """
    merged = {**_base_params(), **(params or {})}
    last_error: Exception | None = None

    for attempt in range(1, MAX_RETRIES + 1):
        start = time.monotonic()
        try:
            response = await client.get(path, params=merged)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            msg = f"Échec requête ZAP {path} : {exc}"
            logger.error(
                msg,
                extra={
                    "scan_id": evapi_scan_id,
                    "action": "zap_request_failed",
                    "duration_ms": int((time.monotonic() - start) * 1000),
                },
            )
            raise ZapServiceError(msg) from exc
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            last_error = exc
            logger.warning(
                "Échec requête ZAP %s (tentative %d/%d) : %s",
                path, attempt, MAX_RETRIES, exc,
                extra={
                    "scan_id": evapi_scan_id,
                    "action": "zap_request_retry",
                    "duration_ms": int((time.monotonic() - start) * 1000),
                },
            )
            if attempt < MAX_RETRIES:
                await asyncio.sleep(2 * attempt)

    msg = f"Échec requête ZAP {path} après {MAX_RETRIES} tentatives : {last_error}"
    logger.error(
        msg,
        extra={"scan_id": evapi_scan_id, "action": "zap_request_failed", "duration_ms": None},
    )
    raise ZapServiceError(msg) from last_error


async def check_zap_available(client: httpx.AsyncClient) -> bool:
    """
    GET /JSON/core/view/version/ — True si ZAP répond avec 200, False sinon.

    Ne lève JAMAIS d'exception : les erreurs réseau (ZAP down, DNS, refus de
    connexion, timeout) sont gérées silencieusement et retournent False.
    Timeout dédié de 5s, indépendant du timeout par défaut du client (30s) —
    on veut échouer vite, pas attendre le timeout d'une requête normale.

    Volontairement SANS retry (contrairement à _zap_get) : toute la raison
    d'être de ce health-check (Tâche 2) est d'échouer vite — détecter en <1s
    qu'il faut renoncer à ZAP plutôt que découvrir le problème après le
    timeout du spider (jusqu'à 20 min). Ajouter un backoff ici (jusqu'à
    2+4=6s supplémentaires) irait à l'encontre de cet objectif. Un faux
    négatif isolé (ZAP up mais un ping raté) n'est pas critique : ZAP est un
    plus optionnel, pas un check bloquant — le scan continue sans lui.
    """
    try:
        response = await client.get(
            "/JSON/core/view/version/",
            params=_base_params(),
            timeout=HEALTHCHECK_TIMEOUT_SECONDS,
        )
        return response.status_code == 200
    except httpx.HTTPError:
        return False


async def start_spider(
    client: httpx.AsyncClient,
    target_url: str,
    *,
    evapi_scan_id: str | None = None,
) -> str:
    """
    Lance le spider ZAP sur target_url.

    Returns:
        Identifiant du spider pour le polling de progression.
    """
    data = await _zap_get(
        client,
        "/JSON/spider/action/scan/",
        {"url": target_url, "recurse": "true"},
        evapi_scan_id=evapi_scan_id,
    )
    spider_id = str(data.get("scan", ""))
    if not spider_id:
        raise ZapServiceError(f"ZAP n'a pas retourné d'ID spider pour {target_url}")
    logger.info(
        "Spider ZAP démarré",
        extra={
            "scan_id": evapi_scan_id,
            "action": "zap_spider_start",
            "duration_ms": None,
        },
    )
    return spider_id


async def wait_for_spider_completion(
    client: httpx.AsyncClient,
    spider_id: str,
    *,
    evapi_scan_id: str | None = None,
) -> None:
    """Attend la fin du spider (poll toutes les 5s, timeout ~20 min)."""
    start = time.monotonic()
    elapsed = 0
    while elapsed <= SPIDER_TIMEOUT_SECONDS:
        data = await _zap_get(
            client,
            "/JSON/spider/view/status/",
            {"scanId": spider_id},
            evapi_scan_id=evapi_scan_id,
        )
        progress = int(data.get("status", 0))
        if progress >= 100:
            logger.info(
                "Spider ZAP terminé",
                extra={
                    "scan_id": evapi_scan_id,
                    "action": "zap_spider_complete",
                    "duration_ms": int((time.monotonic() - start) * 1000),
                },
            )
            return
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
        elapsed += POLL_INTERVAL_SECONDS

    raise ZapServiceError(
        f"Timeout spider ZAP après {SPIDER_TIMEOUT_SECONDS}s [id={spider_id}]"
    )


async def start_active_scan(
    client: httpx.AsyncClient,
    target_url: str,
    *,
    evapi_scan_id: str | None = None,
) -> str:
    """Lance le scan actif (ascan) sur target_url."""
    data = await _zap_get(
        client,
        "/JSON/ascan/action/scan/",
        {"url": target_url, "recurse": "true", "inScopeOnly": "false"},
        evapi_scan_id=evapi_scan_id,
    )
    zap_ascan_id = str(data.get("scan", ""))
    if not zap_ascan_id:
        raise ZapServiceError(f"ZAP n'a pas retourné d'ID ascan pour {target_url}")
    logger.info(
        "Scan actif ZAP démarré",
        extra={
            "scan_id": evapi_scan_id,
            "action": "zap_ascan_start",
            "duration_ms": None,
        },
    )
    return zap_ascan_id


async def wait_for_active_scan_completion(
    client: httpx.AsyncClient,
    zap_ascan_id: str,
    *,
    evapi_scan_id: str | None = None,
) -> None:
    """Attend la fin du scan actif (poll toutes les 5s, timeout ~20 min)."""
    start = time.monotonic()
    elapsed = 0
    while elapsed <= ACTIVE_SCAN_TIMEOUT_SECONDS:
        data = await _zap_get(
            client,
            "/JSON/ascan/view/status/",
            {"scanId": zap_ascan_id},
            evapi_scan_id=evapi_scan_id,
        )
        progress = int(data.get("status", 0))
        if progress >= 100:
            logger.info(
                "Scan actif ZAP terminé",
                extra={
                    "scan_id": evapi_scan_id,
                    "action": "zap_ascan_complete",
                    "duration_ms": int((time.monotonic() - start) * 1000),
                },
            )
            return
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
        elapsed += POLL_INTERVAL_SECONDS

    raise ZapServiceError(
        f"Timeout scan actif ZAP après {ACTIVE_SCAN_TIMEOUT_SECONDS}s [id={zap_ascan_id}]"
    )


async def import_openapi_spec(
    client: httpx.AsyncClient,
    spec_path: str,
    target_url: str,
    *,
    evapi_scan_id: str | None = None,
) -> None:
    """
    Importe une spec OpenAPI/Swagger dans ZAP avant le spider.

    Sans ça, ZAP ne découvre les endpoints qu'en crawlant des liens HTML —
    inefficace pour une API REST pure. En lui donnant la spec, il connaît
    directement toutes les routes à tester.

    Nécessite que le daemon ZAP tourne sur la même machine que le backend
    (ou ait accès au même volume monté) : `/JSON/openapi/action/importFile/`
    lit le fichier localement côté ZAP — ce n'est pas un upload HTTP.
    Un échec ici n'empêche pas le scan ZAP : il retombera sur le spider seul.
    """
    start = time.monotonic()
    await _zap_get(
        client,
        "/JSON/openapi/action/importFile/",
        {"file": spec_path, "target": target_url},
        evapi_scan_id=evapi_scan_id,
    )
    logger.info(
        "Spec OpenAPI importée dans ZAP",
        extra={
            "scan_id": evapi_scan_id,
            "action": "zap_openapi_import",
            "duration_ms": int((time.monotonic() - start) * 1000),
        },
    )


async def get_alerts(
    client: httpx.AsyncClient,
    target_url: str,
    *,
    evapi_scan_id: str | None = None,
) -> list[dict]:
    """Récupère les alertes ZAP filtrées par baseurl."""
    data = await _zap_get(
        client,
        "/JSON/core/view/alerts/",
        {"baseurl": target_url},
        evapi_scan_id=evapi_scan_id,
    )
    alerts = data.get("alerts", [])
    logger.info(
        "Alertes ZAP récupérées",
        extra={
            "scan_id": evapi_scan_id,
            "action": "zap_alerts_fetched",
            "duration_ms": None,
        },
    )
    return alerts if isinstance(alerts, list) else []


async def run_full_scan(
    target_url: str,
    openapi_spec_path: str | None = None,
    *,
    evapi_scan_id: str | None = None,
) -> list[dict]:
    """
    Pipeline complet : health-check → (import OpenAPI optionnel) → spider →
    attente → scan actif → attente → alertes.

    Point d'entrée public pour scan_engine ou un router dédié.
    Utilise un seul AsyncClient (timeout 30s par requête).

    Échoue immédiatement (ZapServiceError, <1s) si ZAP n'est pas
    accessible, plutôt que de découvrir le problème après le timeout du
    spider (jusqu'à 20 min).

    Args:
        openapi_spec_path: si fourni, importé dans ZAP avant le spider pour
            qu'il connaisse tous les endpoints de la spec (voir
            import_openapi_spec). Un échec d'import est journalisé et
            n'interrompt pas le scan (ZAP retombe sur le spider seul).
        evapi_scan_id: Scan.id EvAPI (pas un ID interne ZAP), transmis à
            tous les logs de ce pipeline pour corrélation.
    """
    run_start = time.monotonic()
    settings = get_settings()
    base_url = settings.ZAP_API_URL.rstrip("/")
    async with httpx.AsyncClient(
        base_url=base_url,
        timeout=REQUEST_TIMEOUT_SECONDS,
    ) as client:
        if not await check_zap_available(client):
            raise ZapServiceError(f"ZAP indisponible sur {base_url}")

        if openapi_spec_path:
            try:
                await import_openapi_spec(
                    client, openapi_spec_path, target_url, evapi_scan_id=evapi_scan_id,
                )
            except ZapServiceError as exc:
                logger.warning(
                    "Import OpenAPI dans ZAP ignoré : %s",
                    exc,
                    extra={
                        "scan_id": evapi_scan_id,
                        "action": "zap_openapi_import_failed",
                        "duration_ms": None,
                    },
                )

        spider_id = await start_spider(client, target_url, evapi_scan_id=evapi_scan_id)
        await wait_for_spider_completion(client, spider_id, evapi_scan_id=evapi_scan_id)
        zap_ascan_id = await start_active_scan(client, target_url, evapi_scan_id=evapi_scan_id)
        await wait_for_active_scan_completion(client, zap_ascan_id, evapi_scan_id=evapi_scan_id)
        alerts = await get_alerts(client, target_url, evapi_scan_id=evapi_scan_id)

        logger.info(
            "Pipeline ZAP terminé",
            extra={
                "scan_id": evapi_scan_id,
                "action": "zap_run_complete",
                "duration_ms": int((time.monotonic() - run_start) * 1000),
            },
        )
        return alerts
