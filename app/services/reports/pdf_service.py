"""
Génération de rapports PDF pour les scans terminés.
"""

import logging
import re
from datetime import datetime
from pathlib import Path

from fpdf import FPDF
from fpdf.errors import FPDFException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.scan import Scan, Vulnerability
from app.services.reports.storage_service import storage_service

logger = logging.getLogger("evapi.pdf_service")

REPORTS_SUBFOLDER = "reports"

# Un "mot" (token sans espace) plus long que ça ne peut physiquement pas
# tenir sur une ligne de fpdf2 — typiquement une URL ou un snippet HTTP sans
# retour à la ligne. On y insère des points d'arrêt pour permettre le wrap.
_MAX_UNBROKEN_TOKEN = 40
_TRUNCATE_LINE_LEN = 120
_TRUNCATE_RETRY_LEN = 200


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


def _break_long_tokens(text: str, max_token_len: int = _MAX_UNBROKEN_TOKEN) -> str:
    """
    Insère un espace tous les max_token_len caractères dans les "mots" trop
    longs (URLs, snippets HTTP sans espace) pour que fpdf2 puisse les couper
    en fin de ligne — sans ça, un seul token trop large fait planter
    multi_cell() avec "Not enough horizontal space to render a single character".
    """
    def _break(match: re.Match) -> str:
        token = match.group(0)
        return " ".join(token[i:i + max_token_len] for i in range(0, len(token), max_token_len))

    return re.sub(rf"\S{{{max_token_len + 1},}}", _break, text)


def _truncate_line(text: str, max_len: int = _TRUNCATE_LINE_LEN) -> str:
    """Tronque une ligne trop longue avec '...' — première ligne de défense."""
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _safe_multi_cell(
    pdf: FPDF,
    w: float,
    h: float,
    text: str,
    *,
    scan_id: str,
    small_font: tuple[str, str, int] | None = None,
) -> None:
    """
    multi_cell() défensif : ne doit jamais faire planter la génération du
    rapport à cause d'un texte trop long ou sans espace (URL, snippet HTTP).

    Stratégie en cascade :
      1. Pré-traitement : cassage des tokens trop longs + troncature à
         _TRUNCATE_LINE_LEN caractères.
      2. Si fpdf2 échoue quand même : re-troncature agressive à
         _TRUNCATE_RETRY_LEN et nouvel essai.
      3. Si ça échoue encore : écrit un message de repli plutôt que de
         laisser planter tout le PDF (et donc tout le post-traitement du scan).
    """
    if small_font:
        family, style, size = small_font
        original_family, original_style_and_size = pdf.font_family, (pdf.font_style, pdf.font_size_pt)
        pdf.set_font(family, style, size)

    prepared = _break_long_tokens(_truncate_line(text))

    # multi_cell(w=0, ...) place le curseur au bord droit de la page en fin
    # d'appel (new_x=XPos.RIGHT par défaut dans fpdf2) au lieu de revenir à
    # la marge gauche. Sans ce reset, l'appel suivant calcule une largeur
    # disponible de 0 et échoue immédiatement — quel que soit son contenu,
    # même un texte très court. C'est la cause réelle de "Not enough
    # horizontal space...", pas la longueur du texte.
    pdf.set_x(pdf.l_margin)

    try:
        pdf.multi_cell(w, h, prepared)
    except FPDFException as exc:
        logger.warning(
            "PDF: multi_cell a échoué [scan=%s], retry avec troncature agressive : %s",
            scan_id, exc,
        )
        pdf.set_x(pdf.l_margin)
        try:
            retry_text = _break_long_tokens(_truncate_line(text, _TRUNCATE_RETRY_LEN))
            pdf.multi_cell(w, h, retry_text)
        except FPDFException as exc2:
            logger.warning(
                "PDF: multi_cell a échoué à nouveau [scan=%s], contenu remplacé : %s",
                scan_id, exc2,
            )
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(w, h, "[contenu trop long pour le PDF]")

    if small_font:
        pdf.set_font(original_family, *original_style_and_size)


def generate_scan_pdf(db: Session, scan: Scan, owner_id: str) -> str | None:
    """
    Génère un PDF et retourne le chemin relatif stocké (pour pdf_report_path).
    """
    if not settings.PDF_ENABLED:
        return None

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    report = scan.report
    scan_id = scan.id

    pdf = EvAPIReportPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "", 11)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Informations du scan", ln=True)
    pdf.set_font("Helvetica", "", 10)
    _safe_multi_cell(pdf, 0, 6, _safe_text(
        f"URL cible : {scan.target_url}\n"
        f"Type : {scan.scan_type.value if hasattr(scan.scan_type, 'value') else scan.scan_type}\n"
        f"Score : {scan.score or 0}/100\n"
        f"Date : {scan.completed_at or scan.created_at}\n"
        f"Duree : {report.duration_seconds if report else '-'} secondes"
    ), scan_id=scan_id)
    pdf.ln(4)

    if report:
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, "Synthese des severites", ln=True)
        pdf.set_font("Helvetica", "", 10)
        _safe_multi_cell(pdf, 0, 6, _safe_text(
            f"Critique : {report.critical_count} | Elevee : {report.high_count} | "
            f"Moyenne : {report.medium_count} | Faible : {report.low_count}"
        ), scan_id=scan_id)
        pdf.ln(3)
        if report.executive_summary:
            pdf.set_font("Helvetica", "B", 11)
            pdf.cell(0, 7, "Resume executif (IA)", ln=True)
            pdf.set_font("Helvetica", "", 10)
            _safe_multi_cell(pdf, 0, 6, _safe_text(report.executive_summary), scan_id=scan_id)
            pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"Vulnerabilites ({len(vulns)})", ln=True)

    for i, v in enumerate(vulns, 1):
        pdf.set_font("Helvetica", "B", 10)
        sev = v.severity.value if hasattr(v.severity, "value") else v.severity
        _safe_multi_cell(
            pdf, 0, 6, _safe_text(f"{i}. [{sev}] {v.title} ({v.owasp_category})"),
            scan_id=scan_id,
        )
        pdf.set_font("Helvetica", "", 9)
        if v.endpoint:
            _safe_multi_cell(
                pdf, 0, 5, _safe_text(f"Endpoint : {v.endpoint}"),
                scan_id=scan_id, small_font=("Helvetica", "", 7),
            )
        if v.description:
            _safe_multi_cell(pdf, 0, 5, _safe_text(v.description), scan_id=scan_id)
        if v.recommendation:
            _safe_multi_cell(
                pdf, 0, 5, _safe_text(f"Recommandation : {v.recommendation}"),
                scan_id=scan_id,
            )
        pdf.ln(3)

    user_dir = storage_service._get_user_directory(owner_id, REPORTS_SUBFOLDER)
    filename = f"rapport_{scan.id[:8]}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    out_path = user_dir / filename
    pdf.output(str(out_path))

    return str(out_path.resolve())
