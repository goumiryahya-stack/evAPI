"""
services/scan_engine.py
────────────────────────
Moteur d'audit de sécurité API — cœur du projet PFE.
Exécuté en arrière-plan via FastAPI BackgroundTasks.

OWASP API Security Top 10 (2023) ciblé :
  API1  BOLA — Broken Object Level Authorization
  API2  Broken Authentication (dont JWT mal configuré)
  API3  Broken Object Property Level Authorization (exposition de données)
  API4  Unrestricted Resource Consumption (Rate Limit)
  API6  SSRF
  API7  Security Misconfiguration (Headers, CORS, HTTPS)
  API8  Injection (SQL)
"""

import asyncio
import json
import logging
import time
import httpx
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.scan import Scan, ScanStatus, Vulnerability, Report, SeverityLevel
from app.services.integrations.n8n_service import notify_scan_event
from app.services.integrations.zap_service import ZapServiceError, run_full_scan
from app.services.scanner.custom_checks.bola import check_bola
from app.services.scanner.custom_checks.bfla_check import check_bfla
from app.services.scanner.custom_checks.mass_assignment_check import check_mass_assignment
from app.services.scanner.openapi_parser import OpenApiParserError, parse as parse_openapi_spec

logger = logging.getLogger("evapi.scan_engine")

# Les 10 checks du pipeline OWASP maison, avec leur libellé tel qu'envoyé par
# le frontend dans ScanCreate.selected_checks (voir scanner-api/src/pages/
# scans/NewScanPage.jsx — le frontend envoie les libellés français bruts,
# pas des IDs techniques ; on s'aligne dessus plutôt que d'inventer un
# nouveau schéma qui demanderait aussi de changer le frontend).
#
# Le frontend propose 10 checkboxes, toutes désormais implémentées ici.
# Un libellé inconnu (ex: envoyé par une version future du frontend) serait
# tracé comme "unavailable" dans checks_report plutôt que silencieusement ignoré.
CHECK_LABELS = {
    "HTTPS obligatoire": "_check_https",
    "En-têtes de sécurité": "_check_security_headers",
    "CORS": "_check_cors",
    "Authentification": "_check_auth",
    "Rate limiting": "_check_rate_limiting",
    "BOLA": "check_bola",
    "Injection SQL": "_check_injection",
    "SSRF": "_check_ssrf",
    "JWT mal configuré": "_check_jwt_misconfiguration",
    "Exposition de données": "_check_data_exposure",
}
# Sélecteurs reconnus mais qui ne pilotent pas ce pipeline (gérés ailleurs) —
# ne doivent pas être comptés comme "unavailable" s'ils sont présents.
_NON_PIPELINE_SELECTORS = {"zap"}


def _build_check_pipeline() -> list[tuple[str, str, Callable]]:
    """Construit le pipeline complet (libellé, message de progression, fonction)."""
    return [
        ("HTTPS obligatoire",    "🔒 API7  — Vérification HTTPS",             _check_https),
        ("En-têtes de sécurité", "🔑 API7  — En-têtes de sécurité HTTP",      _check_security_headers),
        ("CORS",                 "🌐 API7  — Test CORS",                       _check_cors),
        ("Authentification",     "🔐 API2  — Authentification manquante",      _check_auth),
        ("Rate limiting",        "⏱️  API4  — Rate limiting",                   _check_rate_limiting),
        ("BOLA",                 "🔴 API1  — BOLA (accès objet non autorisé)", check_bola),
        ("Injection SQL",        "💉 API8  — Injection SQL",                   _check_injection),
        ("SSRF",                 "🤖 API6  — SSRF",                            _check_ssrf),
        ("JWT mal configuré",    "🎫 API2  — JWT mal configuré",              _check_jwt_misconfiguration),
        ("Exposition de données","📂 API3  — Exposition de données",          _check_data_exposure),
    ]


def _resolve_checks_report(checks: list[str] | None) -> tuple[list[tuple[str, str, Callable]], dict]:
    """
    Filtre le pipeline OWASP selon selected_checks et construit le rapport
    de traçabilité {requested, executed (prévisionnel), unavailable}.

    IMPORTANT — rétrocompatibilité : `checks` vide ou absent signifie
    "tout exécuter" (comportement historique, et valeur par défaut envoyée
    par l'intégration n8n — voir docs/N8N_POSTGRESQL.md). Un filtrage réel
    ne s'active QUE si l'appelant envoie une liste non vide.
    """
    full_pipeline = _build_check_pipeline()
    requested = list(checks or [])

    if not requested:
        return full_pipeline, {
            "requested": [],
            "executed": [label for label, _, _ in full_pipeline],
            "unavailable": [],
        }

    selected = set(requested)
    filtered = [(label, msg, fn) for label, msg, fn in full_pipeline if label in selected]
    unavailable = [
        c for c in requested
        if c not in CHECK_LABELS and c not in _NON_PIPELINE_SELECTORS
    ]
    return filtered, {
        "requested": requested,
        "executed": [label for label, _, _ in filtered],
        "unavailable": unavailable,
    }


# ── Point d'entrée appelé par BackgroundTasks ─────────────────────────────────

def run_scan_in_background(
    scan_id: str,
    checks: list[str],
    openapi_spec_path: str | None = None,
    auth: dict | None = None,
) -> None:
    """
    Exécuté dans un thread de fond par FastAPI BackgroundTasks.

    IMPORTANT : crée SA PROPRE session SQLAlchemy.
    La session HTTP parente est fermée avant l'exécution de cette fonction.

    Flux complet :
      1. POST /scans → crée Scan (status=PENDING) → répond HTTP 202
      2. BackgroundTasks lance run_scan_in_background() dans un thread
      3. Le moteur met à jour status/progress en base
      4. React poll GET /scans/{id}/status toutes les 2-3s
      5. Quand status=COMPLETED → React charge le rapport

    Args:
        openapi_spec_path: chemin d'une spec OpenAPI/Swagger déjà résolu et
            validé (BOLA) par le router. Si fourni, le moteur teste chaque
            endpoint de la spec au lieu de la seule target_url.
        auth: {"token": ..., "role_name": ...} — identifiants d'un rôle
            restreint sur l'API CIBLE (pas EvAPI). Si fourni, active les
            checks BFLA (API5:2023) et Mass Assignment (API3:2023).
    """
    db = SessionLocal()
    try:
        asyncio.run(_execute_scan(scan_id, checks, db, openapi_spec_path, auth))
    except Exception as exc:
        _mark_scan_error(db, scan_id, str(exc))
        asyncio.run(notify_scan_event("scan.error", {"scan_id": scan_id, "error": str(exc)[:500]}))
    finally:
        db.close()


# ── Orchestrateur principal ───────────────────────────────────────────────────

async def _execute_scan(
    scan_id: str,
    checks: list[str],
    db: Session,
    openapi_spec_path: str | None = None,
    auth: dict | None = None,
) -> None:
    """Orchestre toutes les phases du scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        return

    # Phase 1 — Démarrage
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(timezone.utc)
    _append_log(db, scan, "🔍 Démarrage du scan...")
    db.commit()

    start_time = time.time()
    findings: list[dict] = []

    try:
        # Phase 2 — Connectivité
        _update_progress(db, scan, 5, "📡 Vérification de la connectivité...")
        if not await _check_connectivity(scan.target_url):
            raise ConnectionError(f"URL inaccessible : {scan.target_url}")

        if _is_cancelled(db, scan_id):
            return

        # Phase 2b — Résolution des endpoints à auditer (spec OpenAPI optionnelle)
        targets = [scan.target_url]
        if openapi_spec_path:
            try:
                endpoints = parse_openapi_spec(openapi_spec_path, fallback_base_url=scan.target_url)
                if endpoints:
                    targets = [e["url"] for e in endpoints]
                    _append_log(
                        db, scan,
                        f"📋 {len(targets)} endpoint(s) extrait(s) de la spec OpenAPI.",
                    )
                    db.commit()
            except OpenApiParserError as exc:
                logger.warning(
                    "Spec OpenAPI ignorée : %s", exc,
                    extra={"scan_id": scan_id, "action": "openapi_spec_ignored", "duration_ms": None},
                )
                _append_log(db, scan, f"⚠️ Spec OpenAPI ignorée ({exc}) — scan limité à l'URL racine.")
                db.commit()

        # Phase 3 — Checks OWASP (libellé, message, fonction), filtrés par
        # selected_checks — exécutés sur chaque endpoint cible.
        check_pipeline, checks_report = _resolve_checks_report(checks)
        scan.checks_report = json.dumps(checks_report, ensure_ascii=False)
        if checks_report["unavailable"]:
            _append_log(
                db, scan,
                f"⚠️ Check(s) demandé(s) sans implémentation : "
                f"{', '.join(checks_report['unavailable'])}.",
            )
        db.commit()

        total_steps = len(targets) * len(check_pipeline)
        step = 0
        for target_url in targets:
            for check_label, msg, fn in check_pipeline:
                if _is_cancelled(db, scan_id):
                    return
                step += 1
                progress = 10 + int(step / total_steps * 84)  # 10 → 94, réparti sur toutes les cibles
                label = msg if len(targets) == 1 else f"{msg} [{target_url}]"
                _update_progress(db, scan, progress, label)
                result = await fn(target_url)
                if result:
                    findings.append(result)
                    _append_log(db, scan, f"⚠️  {result['title']}")

        # Phase 3c — Checks logique métier (BFLA, Mass Assignment) — nécessitent
        # un token d'un rôle restreint sur l'API CIBLE, fourni par l'utilisateur.
        if _is_cancelled(db, scan_id):
            return
        if auth and auth.get("token"):
            _update_progress(db, scan, 95, "🔐 Checks logique métier (BFLA, Mass Assignment)...")
            role_name = auth.get("role_name") or "user"

            try:
                bfla_findings = await check_bfla(scan.target_url, auth["token"], role_name)
                for f in bfla_findings:
                    findings.append({
                        "owasp_category": "API5:2023",
                        "title": "BFLA — Fonction privilégiée accessible à un rôle non autorisé",
                        "severity": SeverityLevel.CRITICAL,
                        "endpoint": f"{f.method} {f.path}",
                        "description": f.description,
                        "recommendation": "Vérifier le rôle/les permissions côté serveur pour chaque "
                                           "fonction sensible, pas seulement la présence d'un token valide.",
                        "http_snippet": f"{f.method} {scan.target_url}{f.path}\n"
                                        f"Authorization: Bearer <token_{f.tested_role}>\n"
                                        f"→ HTTP {f.status_code}",
                    })
                _append_log(db, scan, f"BFLA : {len(bfla_findings)} finding(s).")
            except Exception as exc:
                logger.warning(
                    "Check BFLA ignoré : %s", exc,
                    extra={"scan_id": scan_id, "action": "bfla_check_failed", "duration_ms": None},
                )
                _append_log(db, scan, "Check BFLA ignoré (erreur).")

            try:
                ma_findings = await check_mass_assignment(scan.target_url, auth["token"])
                for f in ma_findings:
                    findings.append({
                        "owasp_category": "API3:2023",
                        "title": "Mass Assignment — champs privilégiés acceptés",
                        "severity": SeverityLevel.HIGH,
                        "endpoint": f"{f.method} {f.path}",
                        "description": f.description,
                        "recommendation": "Utiliser une liste blanche explicite des champs modifiables "
                                           "(DTO dédié) plutôt que de désérialiser l'entrée directement "
                                           "dans le modèle interne.",
                        "http_snippet": f"{f.method} {scan.target_url}{f.path}\n"
                                        f"→ champs acceptés : {', '.join(f.accepted_fields)}",
                    })
                _append_log(db, scan, f"Mass Assignment : {len(ma_findings)} finding(s).")
            except Exception as exc:
                logger.warning(
                    "Check Mass Assignment ignoré : %s", exc,
                    extra={"scan_id": scan_id, "action": "mass_assignment_check_failed", "duration_ms": None},
                )
                _append_log(db, scan, "Check Mass Assignment ignoré (erreur).")

            db.commit()
        else:
            _append_log(db, scan, "Checks BFLA/Mass Assignment ignorés (pas d'identifiants).")
            db.commit()

        # Phase 3b — OWASP ZAP (optionnel : ZAP_ENABLED ou check "zap")
        if _should_run_zap(checks):
            if _is_cancelled(db, scan_id):
                return
            zap_msg = "🕷️  OWASP ZAP — import spec + spider + scan actif..." if openapi_spec_path \
                else "🕷️  OWASP ZAP — spider + scan actif..."
            _update_progress(db, scan, 96, zap_msg)
            zap_start = time.monotonic()
            try:
                zap_alerts = await run_full_scan(
                    scan.target_url, openapi_spec_path=openapi_spec_path, evapi_scan_id=scan_id,
                )
                zap_findings = _map_zap_alerts_to_findings(zap_alerts)
                findings.extend(zap_findings)
                _append_log(
                    db,
                    scan,
                    f"ZAP : {len(zap_findings)} alerte(s) mappée(s) "
                    f"sur {len(zap_alerts)} brute(s).",
                )
            except ZapServiceError as zap_exc:
                # ZAP indisponible ne doit pas faire échouer tout le scan OWASP maison
                logger.warning(
                    "ZAP ignoré : %s", zap_exc,
                    extra={
                        "scan_id": scan_id,
                        "action": "zap_scan_failed",
                        "duration_ms": int((time.monotonic() - zap_start) * 1000),
                    },
                )
                _append_log(db, scan, f"ZAP indisponible — ignoré : {zap_exc}")

        # Phase 4 — Score
        _update_progress(db, scan, 97, "📊 Calcul du score...")
        score = _calculate_score(findings)

        # Phase 5 — Persistance
        _update_progress(db, scan, 99, "💾 Génération du rapport...")
        _save_vulnerabilities(db, scan, findings)
        _create_report(db, scan, findings, score, int(time.time() - start_time))

        # Phase 6 — Finalisation
        scan.status = ScanStatus.COMPLETED
        scan.progress = 100
        scan.score = score
        scan.completed_at = datetime.now(timezone.utc)
        _append_log(db, scan, f"✅ Terminé — Score : {score}/100")
        db.commit()

        # Post-traitement : PDF, webhook n8n (l'IA est déclenchée côté n8n, pas ici)
        from app.services.scanner.post_scan_tasks import run_post_scan_tasks
        await run_post_scan_tasks(scan_id)

    except ConnectionError as e:
        _mark_scan_error(db, scan, str(e))
        await notify_scan_event("scan.error", {"scan_id": scan_id, "error": str(e)[:500]})
    except Exception as e:
        _mark_scan_error(db, scan, f"Erreur : {e}")
        await notify_scan_event("scan.error", {"scan_id": scan_id, "error": str(e)[:500]})


# ── Checks OWASP ──────────────────────────────────────────────────────────────

async def _check_connectivity(url: str) -> bool:
    """Vérifie que l'URL cible répond."""
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            r = await client.head(url)
            return r.status_code < 500
    except Exception:
        return False


async def _check_https(url: str) -> dict | None:
    """API7 — HTTPS non obligatoire."""
    if url.startswith("https://"):
        return None
    try:
        http_url = url.replace("https://", "http://")
        async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
            r = await client.get(http_url)
            if r.status_code not in (301, 302, 307, 308):
                return {
                    "owasp_category": "API7:2023",
                    "title": "HTTPS non obligatoire",
                    "severity": SeverityLevel.CRITICAL,
                    "endpoint": url,
                    "description": "L'API est accessible en HTTP sans redirection HTTPS. Les données transitent en clair.",
                    "recommendation": "Forcer HTTPS avec une redirection 301. Activer HSTS (Strict-Transport-Security: max-age=31536000).",
                    "http_snippet": f"GET {http_url}\n→ HTTP {r.status_code} sans redirection HTTPS",
                }
    except Exception:
        pass
    return None


async def _check_security_headers(url: str) -> dict | None:
    """API7 — En-têtes de sécurité manquants."""
    required = {
        "X-Content-Type-Options": "Protège contre le MIME-sniffing",
        "X-Frame-Options": "Protège contre le clickjacking",
        "Content-Security-Policy": "Contrôle les ressources chargées",
        "Strict-Transport-Security": "Force HTTPS (HSTS)",
    }
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            r = await client.get(url)
            present = {k.lower() for k in r.headers}
            missing = [f"  • {h} — {p}" for h, p in required.items()
                       if h.lower() not in present]
            if missing:
                return {
                    "owasp_category": "API7:2023",
                    "title": "En-têtes de sécurité HTTP manquants",
                    "severity": SeverityLevel.HIGH,
                    "endpoint": url,
                    "description": "En-têtes absents :\n" + "\n".join(missing),
                    "recommendation": "Ajouter ces en-têtes dans la config de votre serveur (Nginx/Apache) ou via middleware.",
                    "http_snippet": f"GET {url}\n→ {len(missing)} en-têtes manquants sur {len(required)}",
                }
    except Exception:
        pass
    return None


async def _check_cors(url: str) -> dict | None:
    """API7 — CORS trop permissif."""
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.options(url, headers={
                "Origin": "https://evil-attacker.com",
                "Access-Control-Request-Method": "GET",
            })
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()

            if acao == "*" and acac == "true":
                return {
                    "owasp_category": "API7:2023",
                    "title": "CORS critique — wildcard + credentials",
                    "severity": SeverityLevel.CRITICAL,
                    "endpoint": url,
                    "description": "ACAO: * avec Allow-Credentials: true permet le vol de données authentifiées depuis n'importe quel site.",
                    "recommendation": "Ne jamais combiner ACAO: * avec Allow-Credentials: true. Lister les origines de confiance explicitement.",
                    "http_snippet": f"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
                }
            elif acao == "*":
                return {
                    "owasp_category": "API7:2023",
                    "title": "CORS trop permissif (wildcard)",
                    "severity": SeverityLevel.HIGH,
                    "endpoint": url,
                    "description": "Toutes les origines sont autorisées. Tout site peut envoyer des requêtes à cette API.",
                    "recommendation": "Remplacer * par vos domaines de confiance.",
                    "http_snippet": f"Access-Control-Allow-Origin: *",
                }
    except Exception:
        pass
    return None


async def _check_auth(url: str) -> dict | None:
    """API2 — Endpoints admin accessibles sans authentification."""
    admin_paths = ["/admin", "/admin/users", "/api/admin", "/actuator", "/management"]
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            for path in admin_paths:
                r = await client.get(url.rstrip("/") + path)
                if r.status_code == 200:
                    return {
                        "owasp_category": "API2:2023",
                        "title": "Endpoint admin sans authentification",
                        "severity": SeverityLevel.CRITICAL,
                        "endpoint": f"GET {path}",
                        "description": f"L'endpoint {path} renvoie HTTP 200 sans token. Accès aux données administrateur non protégé.",
                        "recommendation": "Protéger tous les endpoints /admin avec JWT + vérification de rôle (RBAC).",
                        "http_snippet": f"GET {url}{path}\nAuthorization: <absent>\n→ HTTP 200 OK",
                    }
    except Exception:
        pass
    return None


async def _check_rate_limiting(url: str) -> dict | None:
    """API4 — Absence de rate limiting (20 requêtes sans 429)."""
    try:
        async with httpx.AsyncClient(timeout=12) as client:
            statuses = []
            for _ in range(20):
                r = await client.get(url)
                statuses.append(r.status_code)
            if 429 not in statuses:
                return {
                    "owasp_category": "API4:2023",
                    "title": "Absence de rate limiting",
                    "severity": SeverityLevel.MEDIUM,
                    "endpoint": url,
                    "description": "20 requêtes consécutives sans HTTP 429. L'API est vulnérable au brute force et au DDoS.",
                    "recommendation": "Implémenter un rate limit (ex: 100 req/min/IP). Retourner HTTP 429 avec Retry-After header.",
                    "http_snippet": f"GET {url} × 20\n→ Aucun HTTP 429 reçu",
                }
    except Exception:
        pass
    return None


async def _check_injection(url: str) -> dict | None:
    """API8 — Injection SQL via paramètres de requête."""
    payloads = ["'", "' OR '1'='1", "1; DROP TABLE users--"]
    sql_errors = ["error in your sql", "syntax error", "mysql", "sqlite", "postgresql"]
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            for payload in payloads:
                r = await client.get(url, params={"id": payload, "q": payload})
                body = r.text.lower()
                if any(e in body for e in sql_errors):
                    return {
                        "owasp_category": "API8:2023",
                        "title": "Injection SQL détectée",
                        "severity": SeverityLevel.CRITICAL,
                        "endpoint": f"GET {url}?id={payload}",
                        "description": "Un message d'erreur SQL est visible dans la réponse lors d'une injection de payload. L'API est vulnérable.",
                        "recommendation": "Utiliser des requêtes paramétrées (prepared statements). Ne jamais concaténer des entrées dans des requêtes SQL.",
                        "http_snippet": f"GET {url}?id={payload}\n→ Réponse contient des détails SQL",
                    }
    except Exception:
        pass
    return None


async def _check_ssrf(url: str) -> dict | None:
    """API6 — SSRF via paramètres URL (détection par timing)."""
    ssrf_payloads = [
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8080/admin",
    ]
    try:
        async with httpx.AsyncClient(timeout=6) as client:
            for payload in ssrf_payloads:
                r = await client.get(url, params={"url": payload, "callback": payload})
                if r.elapsed.total_seconds() > 3.5:
                    return {
                        "owasp_category": "API6:2023",
                        "title": "Potentielle vulnérabilité SSRF",
                        "severity": SeverityLevel.HIGH,
                        "endpoint": url,
                        "description": "Délai anormal suggérant que le serveur contacte l'URL fournie. Risque d'accès aux métadonnées cloud ou services internes.",
                        "recommendation": "Valider et filtrer les URLs en entrée. Bloquer les requêtes vers 169.254.x.x, 10.x.x.x, 172.16.x.x, 192.168.x.x.",
                        "http_snippet": f"GET {url}?url={payload}\n→ Réponse après {r.elapsed.total_seconds():.1f}s",
                    }
    except Exception:
        pass
    return None


async def _check_jwt_misconfiguration(url: str) -> dict | None:
    """API2 — JWT mal configuré (accepte alg:none ou signature invalide).

    Deux tests concrets et non destructifs :
      1. Envoi d'un JWT forgé avec l'algorithme "none" (aucune signature) —
         une API correctement configurée doit le rejeter (401/403).
      2. Envoi d'un JWT à signature bidon — même exigence de rejet.
    Si l'un de ces tokens invalides est accepté (2xx) sur un endpoint qui
    exige normalement une authentification, l'API valide mal ses JWT.
    """
    # JWT avec alg:none — header {"alg":"none","typ":"JWT"}, payload {"sub":"admin","role":"admin"}
    # (base64url, sans signature) — un token que toute lib correcte doit refuser.
    jwt_alg_none = (
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0."
        "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9."
    )
    # JWT structurellement valide mais signé avec une clé bidon.
    jwt_bad_sig = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9."
        "ZmFrZV9zaWduYXR1cmVfbm90X3ZhbGlk"
    )
    # Endpoints susceptibles d'exiger une authentification.
    protected_paths = ["/api/v1/users/me", "/api/me", "/me", "/api/v1/account", "/profile"]

    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            for forged_token, token_desc in ((jwt_alg_none, "alg:none"), (jwt_bad_sig, "signature invalide")):
                for path in protected_paths:
                    r = await client.get(
                        url.rstrip("/") + path,
                        headers={"Authorization": f"Bearer {forged_token}"},
                    )
                    if 200 <= r.status_code < 300:
                        return {
                            "owasp_category": "API2:2023",
                            "title": "JWT mal configuré — token invalide accepté",
                            "severity": SeverityLevel.HIGH,
                            "endpoint": f"GET {path}",
                            "description": (
                                f"L'endpoint {path} a accepté un JWT invalide ({token_desc}) et "
                                f"retourné HTTP {r.status_code}. Un attaquant peut forger un token "
                                "arbitraire (rôle admin, autre utilisateur) sans connaître la clé secrète."
                            ),
                            "recommendation": (
                                "Rejeter explicitement l'algorithme 'none'. Fixer la liste des "
                                "algorithmes acceptés côté serveur (ex: algorithms=['HS256']). "
                                "Toujours vérifier la signature avant de faire confiance au payload."
                            ),
                            "http_snippet": (
                                f"GET {url}{path}\n"
                                f"Authorization: Bearer <JWT {token_desc}>\n"
                                f"→ HTTP {r.status_code} (devrait être 401/403)"
                            ),
                        }
    except Exception:
        pass
    return None


async def _check_data_exposure(url: str) -> dict | None:
    """API3 — Exposition de données sensibles dans les réponses.

    Cherche dans le corps et les en-têtes de la réponse des indices de fuite :
      - stack traces / erreurs serveur détaillées (aide un attaquant)
      - secrets en clair (mot de passe, clé API, token) dans le JSON
    Détection par motifs, volontairement conservatrice pour limiter les faux
    positifs (on exige des marqueurs sans ambiguïté).
    """
    # Marqueurs de stack trace / erreur serveur (fragments techniques rares dans une réponse saine).
    stacktrace_markers = [
        "traceback (most recent call last)",
        "at java.", "at org.springframework",
        "system.nullreferenceexception",
        "cannot read property", "referenceerror:",
        "/var/www/", "c:\\\\inetpub", "stack trace:",
    ]
    # Champs sensibles exposés en clair dans un JSON.
    secret_markers = [
        '"password":', '"passwd":', '"secret":',
        '"api_key":', '"apikey":', '"private_key":',
        '"aws_secret_access_key":', '"access_token":',
    ]
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            r = await client.get(url)
            body_lower = r.text.lower()

            found_stacktrace = next((m for m in stacktrace_markers if m in body_lower), None)
            if found_stacktrace:
                return {
                    "owasp_category": "API3:2023",
                    "title": "Exposition de données — trace d'erreur serveur",
                    "severity": SeverityLevel.MEDIUM,
                    "endpoint": url,
                    "description": (
                        "La réponse contient une trace d'erreur technique détaillée "
                        f"(marqueur détecté : « {found_stacktrace} »). Ces informations "
                        "révèlent la stack technique, les chemins internes et facilitent "
                        "le travail d'un attaquant."
                    ),
                    "recommendation": (
                        "Désactiver le mode debug en production. Retourner des messages "
                        "d'erreur génériques (ex: 'Internal Server Error') sans détails "
                        "techniques. Logger les traces côté serveur uniquement."
                    ),
                    "http_snippet": f"GET {url}\n→ Réponse contient une stack trace ({found_stacktrace})",
                }

            found_secret = next((m for m in secret_markers if m in body_lower), None)
            if found_secret:
                return {
                    "owasp_category": "API3:2023",
                    "title": "Exposition de données — secret en clair dans la réponse",
                    "severity": SeverityLevel.HIGH,
                    "endpoint": url,
                    "description": (
                        f"La réponse expose un champ sensible en clair (marqueur : « {found_secret} »). "
                        "Les secrets et mots de passe ne doivent jamais transiter dans les réponses API."
                    ),
                    "recommendation": (
                        "Ne jamais sérialiser les champs sensibles (mot de passe, clé, token) "
                        "dans les réponses. Utiliser des schémas de sortie (DTO/response models) "
                        "qui excluent explicitement ces champs."
                    ),
                    "http_snippet": f"GET {url}\n→ Réponse contient un champ sensible ({found_secret})",
                }
    except Exception:
        pass
    return None


# ── Utilitaires internes ──────────────────────────────────────────────────────

def _should_run_zap(checks: list[str]) -> bool:
    """Active ZAP si ZAP_ENABLED=true ou si 'zap' est dans selected_checks."""
    settings = get_settings()
    if settings.ZAP_ENABLED:
        return True
    return any(str(c).lower() == "zap" for c in (checks or []))


def _map_zap_alerts_to_findings(alerts: list[dict]) -> list[dict]:
    """
    Convertit les alertes JSON ZAP vers le format findings du moteur EvAPI.

    Champs ZAP typiques : name, risk, description, url, solution, cweid, evidence.
    """
    risk_map = {
        "critical": SeverityLevel.CRITICAL,
        "high": SeverityLevel.HIGH,
        "medium": SeverityLevel.MEDIUM,
        "low": SeverityLevel.LOW,
        "informational": SeverityLevel.INFO,
        "info": SeverityLevel.INFO,
    }
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for alert in alerts:
        title = (alert.get("name") or alert.get("alert") or "Alerte ZAP").strip()
        endpoint = (alert.get("url") or alert.get("uri") or "").strip()
        key = (title, endpoint)
        if key in seen:
            continue
        seen.add(key)

        risk_raw = str(alert.get("risk") or alert.get("riskdesc") or "info").split()[0]
        severity = risk_map.get(risk_raw.lower(), SeverityLevel.INFO)
        cwe = alert.get("cweid") or alert.get("cweId")
        owasp = f"ZAP-CWE-{cwe}" if cwe and str(cwe) not in {"-1", "0"} else "ZAP:DAST"

        findings.append({
            "owasp_category": owasp,
            "title": f"[ZAP] {title}",
            "severity": severity,
            "endpoint": endpoint or None,
            "description": (alert.get("description") or alert.get("otherinfo") or "").strip() or None,
            "recommendation": (alert.get("solution") or "").strip() or None,
            "http_snippet": (alert.get("evidence") or alert.get("attack") or "").strip() or None,
        })
    return findings


def _calculate_score(findings: list[dict]) -> float:
    """Score 0-100 avec pénalités par sévérité."""
    penalties = {
        SeverityLevel.CRITICAL: 25,
        SeverityLevel.HIGH:     15,
        SeverityLevel.MEDIUM:    8,
        SeverityLevel.LOW:       3,
        SeverityLevel.INFO:      1,
    }
    score = 100.0
    for f in findings:
        score = max(0.0, score - penalties.get(f.get("severity", SeverityLevel.INFO), 0))
    return round(score, 1)


def _save_vulnerabilities(db: Session, scan: Scan, findings: list[dict]) -> None:
    """Persiste toutes les vulnérabilités détectées."""
    for f in findings:
        db.add(Vulnerability(
            scan_id=scan.id,
            owasp_category=f.get("owasp_category", "UNKNOWN"),
            title=f.get("title", ""),
            description=f.get("description"),
            recommendation=f.get("recommendation"),
            endpoint=f.get("endpoint"),
            http_snippet=f.get("http_snippet"),
            severity=f.get("severity", SeverityLevel.INFO),
            remediation_status="open",
        ))
    db.flush()


def _create_report(db: Session, scan: Scan, findings: list[dict], score: float, duration: int) -> None:
    """Crée le rapport de synthèse agrégé."""
    counts: dict[SeverityLevel, int] = {}
    for f in findings:
        sev = f.get("severity", SeverityLevel.INFO)
        counts[sev] = counts.get(sev, 0) + 1

    db.add(Report(
        scan_id=scan.id,
        critical_count=counts.get(SeverityLevel.CRITICAL, 0),
        high_count=counts.get(SeverityLevel.HIGH, 0),
        medium_count=counts.get(SeverityLevel.MEDIUM, 0),
        low_count=counts.get(SeverityLevel.LOW, 0),
        info_count=counts.get(SeverityLevel.INFO, 0),
        security_score=score,
        duration_seconds=duration,
    ))


def _update_progress(db: Session, scan: Scan, progress: int, log: str) -> None:
    """Met à jour la progression visible par le polling React."""
    scan.progress = progress
    _append_log(db, scan, log)
    db.commit()


def _append_log(db: Session, scan: Scan, message: str) -> None:
    """Ajoute une ligne au journal du scan."""
    logs = json.loads(scan.scan_logs or "[]")
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    logs.append(f"[{ts}] {message}")
    scan.scan_logs = json.dumps(logs, ensure_ascii=False)


def _is_cancelled(db: Session, scan_id: str) -> bool:
    """Vérifie si l'utilisateur a annulé le scan pendant l'exécution."""
    db.expire_all()
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    return scan is None or scan.status == ScanStatus.CANCELLED


def _mark_scan_error(db: Session, scan_or_id, error: str) -> None:
    """Marque le scan en erreur avec le message."""
    scan = db.query(Scan).filter(Scan.id == scan_or_id).first() \
        if isinstance(scan_or_id, str) else scan_or_id
    if scan:
        scan.status = ScanStatus.ERROR
        scan.error_message = error[:1000]
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
