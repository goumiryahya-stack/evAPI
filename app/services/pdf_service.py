"""
Génération de rapports PDF pour les scans terminés.
"""

from datetime import datetime
from pathlib import Path

from fpdf import FPDF
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.scan import Scan, Vulnerability
from app.services.storage_service import storage_service

REPORTS_SUBFOLDER = "reports"


class EvAPIReportPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.cell(0, 10, "EvAPI - Rapport de securite API", ln=True, align="C")
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, f"Page {self.page_no()}", align="C")


def _safe_text(text: str, max_len: int = 2000) -> str:
    if not text:
        return ""
    cleaned = "".join(c if ord(c) < 256 else "?" for c in str(text))
    return cleaned[:max_len]


def generate_scan_pdf(db: Session, scan: Scan, owner_id: str) -> str | None:
    """
    Génère un PDF et retourne le chemin relatif stocké (pour pdf_report_path).
    """
    if not settings.PDF_ENABLED:
        return None

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    report = scan.report

    pdf = EvAPIReportPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "", 11)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Informations du scan", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, _safe_text(
        f"URL cible : {scan.target_url}\n"
        f"Type : {scan.scan_type.value if hasattr(scan.scan_type, 'value') else scan.scan_type}\n"
        f"Score : {scan.score or 0}/100\n"
        f"Date : {scan.completed_at or scan.created_at}\n"
        f"Duree : {report.duration_seconds if report else '-'} secondes"
    ))
    pdf.ln(4)

    if report:
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, "Synthese des severites", ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(0, 6, _safe_text(
            f"Critique : {report.critical_count} | Elevee : {report.high_count} | "
            f"Moyenne : {report.medium_count} | Faible : {report.low_count}"
        ))
        pdf.ln(3)
        if report.executive_summary:
            pdf.set_font("Helvetica", "B", 11)
            pdf.cell(0, 7, "Resume executif (IA)", ln=True)
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(0, 6, _safe_text(report.executive_summary))
            pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"Vulnerabilites ({len(vulns)})", ln=True)

    for i, v in enumerate(vulns, 1):
        pdf.set_font("Helvetica", "B", 10)
        sev = v.severity.value if hasattr(v.severity, "value") else v.severity
        pdf.multi_cell(0, 6, _safe_text(f"{i}. [{sev}] {v.title} ({v.owasp_category})"))
        pdf.set_font("Helvetica", "", 9)
        if v.endpoint:
            pdf.multi_cell(0, 5, _safe_text(f"Endpoint : {v.endpoint}"))
        if v.description:
            pdf.multi_cell(0, 5, _safe_text(v.description))
        if v.recommendation:
            pdf.multi_cell(0, 5, _safe_text(f"Recommandation : {v.recommendation}"))
        pdf.ln(3)

    user_dir = storage_service._get_user_directory(owner_id, REPORTS_SUBFOLDER)
    filename = f"rapport_{scan.id[:8]}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    out_path = user_dir / filename
    pdf.output(str(out_path))

    return str(out_path.resolve())
