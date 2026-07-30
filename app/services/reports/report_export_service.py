"""
Export / import des rapports de scan (JSON et CSV).
"""

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.scan import Scan, ScanStatus, ScanType, Vulnerability, Report, SeverityLevel
from app.schemas.scan import ScanResponse

EXPORT_VERSION = "1.0"
PLATFORM = "EvAPI"


def build_export_payload(scan: Scan) -> dict[str, Any]:
    """Construit le document JSON exportable pour un scan terminé."""
    data = ScanResponse.model_validate(scan).model_dump(mode="json")
    return {
        "export_version": EXPORT_VERSION,
        "platform": PLATFORM,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "scan": data,
        "report": data.get("report"),
        "vulnerabilities": data.get("vulnerabilities", []),
    }


def payload_to_json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def payload_to_csv_bytes(payload: dict) -> bytes:
    """CSV des vulnérabilités + ligne de synthèse en tête."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    scan = payload.get("scan") or payload
    target = scan.get("target_url", "")
    score = scan.get("score", "")
    writer.writerow(["# Rapport EvAPI", target, f"Score: {score}"])
    writer.writerow([])
    writer.writerow([
        "title", "severity", "owasp_category", "endpoint",
        "remediation_status", "description", "recommendation",
    ])
    vulns = payload.get("vulnerabilities") or []
    for v in vulns:
        writer.writerow([
            v.get("title", ""),
            v.get("severity", ""),
            v.get("owasp_category", ""),
            v.get("endpoint", ""),
            v.get("remediation_status", "open"),
            (v.get("description") or "").replace("\n", " "),
            (v.get("recommendation") or "").replace("\n", " "),
        ])
    return buf.getvalue().encode("utf-8-sig")


def parse_import_payload(raw: dict) -> dict[str, Any]:
    """Normalise un fichier importé (format EvAPI ou minimal)."""
    if "scan" in raw:
        scan_part = raw["scan"]
        return {
            "target_url": scan_part.get("target_url") or raw.get("target_url"),
            "scan_type": scan_part.get("scan_type") or raw.get("scan_type", ScanType.STANDARD),
            "score": scan_part.get("score") if scan_part.get("score") is not None else raw.get("score"),
            "vulnerabilities": raw.get("vulnerabilities") or scan_part.get("vulnerabilities") or [],
            "report": raw.get("report") or scan_part.get("report"),
        }
    return {
        "target_url": raw["target_url"],
        "scan_type": raw.get("scan_type", ScanType.STANDARD),
        "score": raw.get("score"),
        "vulnerabilities": raw.get("vulnerabilities", []),
        "report": raw.get("report"),
    }


def import_report_from_payload(
    db: Session,
    owner_id: str,
    raw: dict,
) -> Scan:
    """Crée un scan terminé importé depuis un export JSON."""
    data = parse_import_payload(raw)
    target_url = (data["target_url"] or "").strip()
    if not target_url.startswith(("http://", "https://")):
        raise ValueError("target_url invalide — doit commencer par http:// ou https://")

    scan_type = data.get("scan_type", ScanType.STANDARD)
    if isinstance(scan_type, str):
        try:
            scan_type = ScanType(scan_type)
        except ValueError:
            scan_type = ScanType.STANDARD

    now = datetime.now(timezone.utc)
    score = data.get("score")
    vulns_data = data.get("vulnerabilities") or []
    report_data = data.get("report") or {}

    scan = Scan(
        target_url=target_url.rstrip("/"),
        scan_type=scan_type,
        status=ScanStatus.COMPLETED,
        progress=100,
        score=float(score) if score is not None else None,
        started_at=now,
        completed_at=now,
        owner_id=owner_id,
        scan_logs=json.dumps(["[import] Rapport importé depuis un fichier"], ensure_ascii=False),
    )
    db.add(scan)
    db.flush()

    counts = {SeverityLevel.CRITICAL: 0, SeverityLevel.HIGH: 0, SeverityLevel.MEDIUM: 0,
              SeverityLevel.LOW: 0, SeverityLevel.INFO: 0}

    for v in vulns_data:
        sev = v.get("severity", SeverityLevel.INFO)
        if isinstance(sev, str):
            try:
                sev = SeverityLevel(sev)
            except ValueError:
                sev = SeverityLevel.INFO
        counts[sev] = counts.get(sev, 0) + 1
        db.add(
            Vulnerability(
                scan_id=scan.id,
                owasp_category=v.get("owasp_category", "UNKNOWN"),
                title=v.get("title", "Sans titre"),
                description=v.get("description"),
                recommendation=v.get("recommendation"),
                endpoint=v.get("endpoint"),
                http_snippet=v.get("http_snippet"),
                severity=sev,
                remediation_status=v.get("remediation_status", "open"),
            )
        )

    if not score and vulns_data:
        from app.services.scanner.scan_engine import _calculate_score
        findings = [{"severity": v.get("severity", SeverityLevel.INFO)} for v in vulns_data]
        scan.score = _calculate_score(findings)
    elif score is not None:
        scan.score = float(score)

    db.add(
        Report(
            scan_id=scan.id,
            critical_count=report_data.get("critical_count", counts.get(SeverityLevel.CRITICAL, 0)),
            high_count=report_data.get("high_count", counts.get(SeverityLevel.HIGH, 0)),
            medium_count=report_data.get("medium_count", counts.get(SeverityLevel.MEDIUM, 0)),
            low_count=report_data.get("low_count", counts.get(SeverityLevel.LOW, 0)),
            info_count=report_data.get("info_count", counts.get(SeverityLevel.INFO, 0)),
            security_score=scan.score or 0.0,
            duration_seconds=report_data.get("duration_seconds"),
            executive_summary=report_data.get("executive_summary"),
        )
    )
    db.commit()
    db.refresh(scan)
    return scan
