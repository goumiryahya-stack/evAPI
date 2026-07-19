"""
Tâches post-scan : IA (Ollama), PDF, notification n8n.
"""

from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.scan import Scan, ScanStatus, Vulnerability
from app.services.ai_service import ollama_service
from app.services.n8n_service import (
    N8nServiceError,
    build_scan_complete_payload,
    send_scan_complete_webhook,
)
from app.services.pdf_service import generate_scan_pdf

logger = logging.getLogger("evapi.post_scan_tasks")


async def run_post_scan_tasks(scan_id: str) -> None:
    """Exécuté après la finalisation d'un scan (nouvelle session DB)."""
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan or scan.status != ScanStatus.COMPLETED:
            return

        if settings.AI_ENABLED:
            await _enrich_with_ai(db, scan)

        if settings.PDF_ENABLED:
            rel_path = generate_scan_pdf(db, scan, scan.owner_id)
            if rel_path:
                scan.pdf_report_path = rel_path
                _append_log(db, scan, "PDF du rapport genere.")

        db.commit()
        db.refresh(scan)

        await _notify_n8n(db, scan)
    except Exception as exc:
        db.rollback()
        logger.error("Post-scan error [scan=%s] : %s", scan_id, exc)
        # Best-effort : notifier l'erreur sans faire échouer davantage
        from app.services.n8n_service import notify_scan_event

        await notify_scan_event(
            "scan.post_process_error",
            {"scan_id": scan_id, "error": str(exc)[:500]},
        )
    finally:
        db.close()


async def _notify_n8n(db: Session, scan: Scan) -> None:
    """Envoie le webhook structuré ; un échec n8n ne casse pas le scan."""
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    vulnerabilities = [
        {
            "id": v.id,
            "title": v.title,
            "risk_level": v.severity.value if hasattr(v.severity, "value") else str(v.severity),
            "owasp_category": v.owasp_category,
            "description": v.description,
            "endpoint": v.endpoint,
            "recommendation": v.recommendation,
        }
        for v in vulns
    ]

    payload = build_scan_complete_payload(
        scan_id=scan.id,
        target_url=scan.target_url,
        status_value=scan.status.value,
        vulnerabilities=vulnerabilities,
    )
    payload["scan"]["score"] = scan.score
    payload["scan"]["pdf_available"] = bool(scan.pdf_report_path)
    payload["scan"]["owner_id"] = scan.owner_id

    try:
        await send_scan_complete_webhook(payload)
        _append_log(db, scan, "Notification n8n envoyee.")
        db.commit()
    except N8nServiceError as exc:
        logger.warning("Notification n8n ignoree [scan=%s] : %s", scan.id, exc)
        _append_log(db, scan, "Notification n8n echouee (scan conserve).")
        db.commit()


async def _enrich_with_ai(db: Session, scan: Scan) -> None:
    if not await ollama_service.is_available():
        _append_log(db, scan, "Ollama indisponible — enrichissement IA ignore.")
        return

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    findings = []
    for v in vulns:
        if not v.ai_recommendation and v.description:
            rec = await ollama_service.generate_recommendation({
                "title": v.title,
                "description": v.description,
                "owasp_category": v.owasp_category,
                "severity": v.severity.value if hasattr(v.severity, "value") else str(v.severity),
            })
            if rec:
                v.ai_recommendation = rec
        findings.append({
            "title": v.title,
            "severity": v.severity.value if hasattr(v.severity, "value") else str(v.severity),
            "owasp_category": v.owasp_category,
        })

    if scan.report and not scan.report.executive_summary:
        summary = await ollama_service.generate_executive_summary({
            "url": scan.target_url,
            "score": scan.score,
            "findings": findings,
        })
        if summary:
            scan.report.executive_summary = summary

    _append_log(db, scan, "Recommandations IA generees (Ollama).")


def _append_log(db: Session, scan: Scan, message: str) -> None:
    from datetime import datetime, timezone
    logs = json.loads(scan.scan_logs or "[]")
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    logs.append(f"[{ts}] {message}")
    scan.scan_logs = json.dumps(logs, ensure_ascii=False)
