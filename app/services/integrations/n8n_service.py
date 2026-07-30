"""
Service n8n — notification post-scan vers workflows Slack/Jira.

Un échec n8n ne doit jamais faire échouer le scan lui-même :
l'appelant capture N8nServiceError et logue seulement.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from datetime import datetime, timezone

import httpx

from app.core.config import get_settings

logger = logging.getLogger("evapi.n8n_service")

MAX_RETRIES = 3


class N8nServiceError(Exception):
    """Échec définitif d'envoi webhook n8n après toutes les tentatives."""


def build_scan_complete_payload(
    scan_id: str,
    target_url: str,
    status_value: str,
    vulnerabilities: list[dict],
) -> dict:
    """
    Construit le payload standardisé pour le workflow n8n.

    risk_level : sévérité EvAPI ou risque ZAP (High/Medium/Low/...).
    """
    risk_counts = Counter(
        str(v.get("risk_level") or v.get("risk") or v.get("severity") or "unknown").lower()
        for v in vulnerabilities
    )
    return {
        "event": "scan.completed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "platform": "EvAPI",
        "scan": {
            "id": scan_id,
            "target_url": target_url,
            "status": status_value,
        },
        "summary": {
            "total": len(vulnerabilities),
            "by_risk_level": dict(risk_counts),
        },
        "vulnerabilities": vulnerabilities,
    }


async def send_scan_complete_webhook(payload: dict) -> None:
    """
    POST async vers N8N_WEBHOOK_URL avec retry et backoff progressif (2s * tentative).

    Si l'URL est vide : warning + return silencieux.
    Après 3 échecs : lève N8nServiceError.
    """
    settings = get_settings()
    url = (settings.N8N_WEBHOOK_URL or "").strip()
    if not url:
        logger.warning("N8N_WEBHOOK_URL non configurée — notification ignorée")
        return

    timeout = settings.N8N_WEBHOOK_TIMEOUT_SECONDS
    last_error: Exception | None = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                response = await client.post(url, json=payload)
                response.raise_for_status()
            logger.info(
                "Webhook n8n envoyé [scan=%s, attempt=%d]",
                payload.get("scan", {}).get("id"),
                attempt,
            )
            return
        except httpx.HTTPError as exc:
            last_error = exc
            logger.warning(
                "Échec webhook n8n (tentative %d/%d) : %s",
                attempt,
                MAX_RETRIES,
                exc,
            )
            if attempt < MAX_RETRIES:
                await asyncio.sleep(2 * attempt)

    msg = f"Webhook n8n échoué après {MAX_RETRIES} tentatives : {last_error}"
    logger.error(msg)
    raise N8nServiceError(msg)


async def notify_scan_event(event: str, payload: dict) -> bool:
    """
    Wrapper rétrocompatible pour scan_engine / post_scan_tasks.

    Returns:
        True si l'envoi a réussi, False sinon (jamais d'exception remonte).
    """
    settings = get_settings()
    url = (settings.N8N_WEBHOOK_URL or "").strip()
    if not url:
        logger.warning("N8N_WEBHOOK_URL non configurée — event %s ignoré", event)
        return False

    if event == "scan.completed":
        try:
            body = build_scan_complete_payload(
                scan_id=str(payload.get("scan_id", "")),
                target_url=str(payload.get("target_url", "")),
                status_value=str(payload.get("status", "completed")),
                vulnerabilities=list(payload.get("vulnerabilities") or []),
            )
            # Enrichir avec métadonnées optionnelles du caller
            for key in ("score", "vulnerability_count", "pdf_available", "owner_id"):
                if key in payload:
                    body["scan"][key] = payload[key]
            await send_scan_complete_webhook(body)
            return True
        except N8nServiceError:
            return False

    try:
        async with httpx.AsyncClient(timeout=settings.N8N_WEBHOOK_TIMEOUT_SECONDS) as client:
            resp = await client.post(
                url,
                json={"event": event, "platform": "EvAPI", **payload},
            )
            return resp.status_code < 400
    except httpx.HTTPError as exc:
        logger.warning("Échec webhook n8n [%s] : %s", event, exc)
        return False
