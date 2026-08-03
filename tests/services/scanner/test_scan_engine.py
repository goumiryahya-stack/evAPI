"""
Tests de app/services/scanner/scan_engine.py — filtrage de selected_checks
et traçabilité (_resolve_checks_report).
"""

from app.services.scanner.scan_engine import (
    CHECK_LABELS,
    _build_check_pipeline,
    _resolve_checks_report,
)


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
    """'JWT mal configuré' est proposé par l'UI mais n'a pas d'implémentation backend."""
    pipeline, report = _resolve_checks_report(["HTTPS obligatoire", "JWT mal configuré"])

    executed_labels = {label for label, _, _ in pipeline}
    assert executed_labels == {"HTTPS obligatoire"}
    assert report["unavailable"] == ["JWT mal configuré"]


def test_only_unavailable_labels_yields_empty_pipeline_no_crash():
    pipeline, report = _resolve_checks_report(["JWT mal configuré", "Exposition de données"])

    assert pipeline == []
    assert report["executed"] == []
    assert sorted(report["unavailable"]) == ["Exposition de données", "JWT mal configuré"]


def test_zap_selector_not_reported_as_unavailable():
    """'zap' pilote un mécanisme séparé (_should_run_zap) — pas un check du pipeline OWASP."""
    pipeline, report = _resolve_checks_report(["zap"])

    assert pipeline == []
    assert report["unavailable"] == []


def test_all_check_labels_have_a_real_pipeline_entry():
    """Garde-fou : CHECK_LABELS et _build_check_pipeline() ne doivent jamais diverger."""
    pipeline_labels = {label for label, _, _ in _build_check_pipeline()}
    assert pipeline_labels == set(CHECK_LABELS.keys())
