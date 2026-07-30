"""
Service OWASP ZAP — orchestration spider + scan actif via l'API REST JSON.

ZAP doit tourner en mode daemon, par exemple :
  zap.sh -daemon -port 8080 -config api.key=<ZAP_API_KEY>

Pourquoi ce module existe :
  le moteur OWASP maison (scan_engine) couvre des checks ciblés ;
  ZAP apporte un DAST large (spider + active scan) sans bloquer le reste
  du pipeline si le daemon est indisponible (ZapServiceError gérée à l'appel).
"""

from __future__ import annotations

import asyncio
import logging

import httpx
from fastapi import HTTPException

from app.core.config import get_settings

logger = logging.getLogger("evapi.zap_service")

POLL_INTERVAL_SECONDS = 5
SPIDER_TIMEOUT_SECONDS = 20 * 60
ACTIVE_SCAN_TIMEOUT_SECONDS = 20 * 60
REQUEST_TIMEOUT_SECONDS = 30.0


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
) -> dict:
    """Appel GET vers l'API JSON de ZAP avec gestion d'erreurs centralisée."""
    merged = {**_base_params(), **(params or {})}
    try:
        response = await client.get(path, params=merged)
        response.raise_for_status()
        return response.json()
    except httpx.HTTPError as exc:
        msg = f"Échec requête ZAP {path} : {exc}"
        logger.error(msg)
        raise ZapServiceError(msg) from exc


async def start_spider(client: httpx.AsyncClient, target_url: str) -> str:
    """
    Lance le spider ZAP sur target_url.

    Returns:
        Identifiant du spider pour le polling de progression.
    """
    data = await _zap_get(
        client,
        "/JSON/spider/action/scan/",
        {"url": target_url, "recurse": "true"},
    )
    spider_id = str(data.get("scan", ""))
    if not spider_id:
        raise ZapServiceError(f"ZAP n'a pas retourné d'ID spider pour {target_url}")
    logger.info("Spider ZAP démarré [id=%s, url=%s]", spider_id, target_url)
    return spider_id


async def wait_for_spider_completion(
    client: httpx.AsyncClient,
    spider_id: str,
) -> None:
    """Attend la fin du spider (poll toutes les 5s, timeout ~20 min)."""
    elapsed = 0
    while elapsed <= SPIDER_TIMEOUT_SECONDS:
        data = await _zap_get(
            client,
            "/JSON/spider/view/status/",
            {"scanId": spider_id},
        )
        progress = int(data.get("status", 0))
        logger.info("Spider ZAP [id=%s] progression=%s%%", spider_id, progress)
        if progress >= 100:
            return
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
        elapsed += POLL_INTERVAL_SECONDS

    raise ZapServiceError(
        f"Timeout spider ZAP après {SPIDER_TIMEOUT_SECONDS}s [id={spider_id}]"
    )


async def start_active_scan(client: httpx.AsyncClient, target_url: str) -> str:
    """Lance le scan actif (ascan) sur target_url."""
    data = await _zap_get(
        client,
        "/JSON/ascan/action/scan/",
        {"url": target_url, "recurse": "true", "inScopeOnly": "false"},
    )
    scan_id = str(data.get("scan", ""))
    if not scan_id:
        raise ZapServiceError(f"ZAP n'a pas retourné d'ID ascan pour {target_url}")
    logger.info("Scan actif ZAP démarré [id=%s, url=%s]", scan_id, target_url)
    return scan_id


async def wait_for_active_scan_completion(
    client: httpx.AsyncClient,
    scan_id: str,
) -> None:
    """Attend la fin du scan actif (poll toutes les 5s, timeout ~20 min)."""
    elapsed = 0
    while elapsed <= ACTIVE_SCAN_TIMEOUT_SECONDS:
        data = await _zap_get(
            client,
            "/JSON/ascan/view/status/",
            {"scanId": scan_id},
        )
        progress = int(data.get("status", 0))
        logger.info("Scan actif ZAP [id=%s] progression=%s%%", scan_id, progress)
        if progress >= 100:
            return
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
        elapsed += POLL_INTERVAL_SECONDS

    raise ZapServiceError(
        f"Timeout scan actif ZAP après {ACTIVE_SCAN_TIMEOUT_SECONDS}s [id={scan_id}]"
    )


async def import_openapi_spec(client: httpx.AsyncClient, spec_path: str, target_url: str) -> None:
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
    await _zap_get(
        client,
        "/JSON/openapi/action/importFile/",
        {"file": spec_path, "target": target_url},
    )
    logger.info("Spec OpenAPI importée dans ZAP [file=%s, target=%s]", spec_path, target_url)


async def get_alerts(client: httpx.AsyncClient, target_url: str) -> list[dict]:
    """Récupère les alertes ZAP filtrées par baseurl."""
    data = await _zap_get(
        client,
        "/JSON/core/view/alerts/",
        {"baseurl": target_url},
    )
    alerts = data.get("alerts", [])
    logger.info("%d alerte(s) ZAP pour %s", len(alerts), target_url)
    return alerts if isinstance(alerts, list) else []


async def run_full_scan(target_url: str, openapi_spec_path: str | None = None) -> list[dict]:
    """
    Pipeline complet : (import OpenAPI optionnel) → spider → attente →
    scan actif → attente → alertes.

    Point d'entrée public pour scan_engine ou un router dédié.
    Utilise un seul AsyncClient (timeout 30s par requête).

    Args:
        openapi_spec_path: si fourni, importé dans ZAP avant le spider pour
            qu'il connaisse tous les endpoints de la spec (voir
            import_openapi_spec). Un échec d'import est journalisé et
            n'interrompt pas le scan (ZAP retombe sur le spider seul).
    """
    settings = get_settings()
    base_url = settings.ZAP_API_URL.rstrip("/")
    async with httpx.AsyncClient(
        base_url=base_url,
        timeout=REQUEST_TIMEOUT_SECONDS,
    ) as client:
        if openapi_spec_path:
            try:
                await import_openapi_spec(client, openapi_spec_path, target_url)
            except ZapServiceError as exc:
                logger.warning("Import OpenAPI dans ZAP ignoré : %s", exc)

        spider_id = await start_spider(client, target_url)
        await wait_for_spider_completion(client, spider_id)
        scan_id = await start_active_scan(client, target_url)
        await wait_for_active_scan_completion(client, scan_id)
        return await get_alerts(client, target_url)
