"""
Tests de app/services/scanner/scan_engine.py — filtrage de selected_checks,
traçabilité (_resolve_checks_report), et les checks JWT mal configuré /
exposition de données.
"""

import pytest
import respx
from httpx import Response

from app.models.scan import SeverityLevel
from app.services.scanner.scan_engine import (
    CHECK_LABELS,
    _build_check_pipeline,
    _check_data_exposure,
    _check_jwt_misconfiguration,
    _resolve_checks_report,
)

TARGET = "https://api.example.com"


def test_empty_checks_means_run_everything():
    """Rétrocompatibilité : selected_checks vide/absent = tout exécuter."""
    pipeline, report = _resolve_checks_report([])

    assert len(pipeline) == len(_build_check_pipeline())
    assert report["requested"] == []
    assert sorted(report["executed"]) == sorted(CHECK_LABELS.keys())
    assert report["unavailable"] == []


def test_none_checks_means_run_everything():
    pipeline, report = _resolve_checks_report(None)

    assert len(pipeline) == len(_build_check_pipeline())
    assert report["unavailable"] == []


def test_partial_selection_filters_pipeline():
    pipeline, report = _resolve_checks_report(["HTTPS obligatoire", "CORS"])

    executed_labels = {label for label, _, _ in pipeline}
    assert executed_labels == {"HTTPS obligatoire", "CORS"}
    assert sorted(report["executed"]) == ["CORS", "HTTPS obligatoire"]
    assert report["requested"] == ["HTTPS obligatoire", "CORS"]
    assert report["unavailable"] == []


def test_unknown_label_reported_as_unavailable():
    """
    Libellé fictif ("Vérification biométrique") pour tester le mécanisme
    "unavailable" indépendamment des 10 checks réels — les 10 checkboxes du
    frontend ont désormais toutes une implémentation (voir
    test_all_10_frontend_labels_are_implemented), donc on ne peut plus
    utiliser un vrai libellé UI pour ce test.
    """
    pipeline, report = _resolve_checks_report(["HTTPS obligatoire", "Vérification biométrique"])

    executed_labels = {label for label, _, _ in pipeline}
    assert executed_labels == {"HTTPS obligatoire"}
    assert report["unavailable"] == ["Vérification biométrique"]


def test_only_unavailable_labels_yields_empty_pipeline_no_crash():
    pipeline, report = _resolve_checks_report(["Vérification biométrique", "Autre chose inconnue"])

    assert pipeline == []
    assert report["executed"] == []
    assert sorted(report["unavailable"]) == ["Autre chose inconnue", "Vérification biométrique"]


def test_all_10_frontend_labels_are_implemented():
    """
    Les 10 checkboxes de NewScanPage.jsx doivent toutes avoir une
    implémentation backend réelle — plus aucune ne doit tomber en
    "unavailable" (contrairement à avant l'ajout de JWT/exposition de données).
    """
    frontend_labels = [
        "HTTPS obligatoire", "En-têtes de sécurité", "CORS", "Authentification",
        "Rate limiting", "Injection SQL", "JWT mal configuré",
        "Exposition de données", "SSRF", "BOLA",
    ]
    pipeline, report = _resolve_checks_report(frontend_labels)

    assert report["unavailable"] == []
    assert len(pipeline) == 10
    assert sorted(report["executed"]) == sorted(frontend_labels)


def test_zap_selector_not_reported_as_unavailable():
    """'zap' pilote un mécanisme séparé (_should_run_zap) — pas un check du pipeline OWASP."""
    pipeline, report = _resolve_checks_report(["zap"])

    assert pipeline == []
    assert report["unavailable"] == []


def test_all_check_labels_have_a_real_pipeline_entry():
    """Garde-fou : CHECK_LABELS et _build_check_pipeline() ne doivent jamais diverger."""
    pipeline_labels = {label for label, _, _ in _build_check_pipeline()}
    assert pipeline_labels == set(CHECK_LABELS.keys())


# ── JWT mal configuré (API2) ───────────────────────────────────────────────────

@pytest.mark.asyncio
@respx.mock
async def test_jwt_misconfiguration_detects_alg_none():
    """Le premier endpoint protégé accepte un JWT alg:none forgé → finding."""
    respx.get(f"{TARGET}/api/v1/users/me").mock(
        return_value=Response(200, json={"sub": "admin"})
    )
    respx.get(url__regex=rf"{TARGET}/.*").mock(return_value=Response(401))

    finding = await _check_jwt_misconfiguration(TARGET)

    assert finding is not None
    assert finding["owasp_category"] == "API2:2023"
    assert finding["severity"] == SeverityLevel.HIGH
    assert "alg:none" in finding["http_snippet"]


@pytest.mark.asyncio
@respx.mock
async def test_jwt_misconfiguration_no_finding_when_rejected():
    """Tous les endpoints rejettent correctement les JWT forgés → pas de finding."""
    respx.get(url__regex=rf"{TARGET}/.*").mock(return_value=Response(401))

    finding = await _check_jwt_misconfiguration(TARGET)

    assert finding is None


# ── Exposition de données (API3) ───────────────────────────────────────────────

@pytest.mark.asyncio
@respx.mock
async def test_data_exposure_detects_stacktrace():
    respx.get(TARGET).mock(
        return_value=Response(500, text="Traceback (most recent call last):\n  File ...")
    )

    finding = await _check_data_exposure(TARGET)

    assert finding is not None
    assert finding["owasp_category"] == "API3:2023"
    assert "trace" in finding["title"].lower()
    assert finding["severity"] == SeverityLevel.MEDIUM


@pytest.mark.asyncio
@respx.mock
async def test_data_exposure_detects_secret():
    respx.get(TARGET).mock(
        return_value=Response(200, json={"user": "admin", "password": "s3cr3t"})
    )

    finding = await _check_data_exposure(TARGET)

    assert finding is not None
    assert finding["owasp_category"] == "API3:2023"
    assert "secret" in finding["title"].lower()
    assert finding["severity"] == SeverityLevel.HIGH


@pytest.mark.asyncio
@respx.mock
async def test_data_exposure_no_finding_on_clean_response():
    respx.get(TARGET).mock(return_value=Response(200, json={"status": "ok"}))

    finding = await _check_data_exposure(TARGET)

    assert finding is None
