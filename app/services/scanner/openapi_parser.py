"""
services/scanner/openapi_parser.py
────────────────────────────────────
Parse une spécification OpenAPI 3.x ou Swagger 2.0 (JSON ou YAML) et
extrait la liste des endpoints à auditer, avec leur URL complète.

Utilisé par scan_engine.py quand un scan est lancé avec un fichier de
spec importé (voir POST /files/upload-spec puis ScanCreate.openapi_spec_id).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")

# Valeurs factices utilisées pour résoudre les paramètres de chemin (ex: /users/{id})
# — nécessaire pour obtenir une URL concrète à interroger, l'API cible n'a pas
# besoin de connaître un ID réel pour qu'on teste ses en-têtes/CORS/injection/etc.
_DUMMY_BY_TYPE = {
    "integer": "1",
    "number": "1",
    "boolean": "true",
    "string": "test",
}
_DEFAULT_DUMMY = "1"

# Garde-fou : une spec réaliste peut lister des centaines d'endpoints. Sans
# limite, scanner chacun avec le pipeline complet (dont le check rate-limit,
# qui envoie déjà 20 requêtes) peut représenter une charge disproportionnée
# sur l'API cible. 25 couvre largement une démo/PFE tout en restant raisonnable.
MAX_ENDPOINTS = 25


class OpenApiParserError(Exception):
    """Levée quand une spec OpenAPI/Swagger est illisible ou invalide."""


def parse(spec_path: str | Path, fallback_base_url: str | None = None) -> list[dict[str, Any]]:
    """
    Charge une spec OpenAPI 3.x / Swagger 2.0 et retourne la liste des endpoints.

    Chaque endpoint : {"method": "GET", "url": "https://api.example.com/users/1", "params": [...]}

    Args:
        spec_path: chemin du fichier JSON ou YAML.
        fallback_base_url: URL utilisée si la spec ne définit ni `servers`
            (OpenAPI 3) ni `host`/`basePath` (Swagger 2) — typiquement le
            target_url du scan.

    Raises:
        OpenApiParserError: fichier introuvable, JSON/YAML invalide, ou
            structure ne ressemblant ni à OpenAPI 3.x ni à Swagger 2.0.
    """
    spec = _load_spec_file(spec_path)
    base_url = _resolve_base_url(spec, fallback_base_url)
    endpoints = _extract_endpoints(spec, base_url)

    if len(endpoints) > MAX_ENDPOINTS:
        endpoints = endpoints[:MAX_ENDPOINTS]

    return endpoints


def _load_spec_file(spec_path: str | Path) -> dict[str, Any]:
    path = Path(spec_path)
    if not path.is_file():
        raise OpenApiParserError(f"Fichier de spec introuvable : {spec_path}")

    raw = path.read_text(encoding="utf-8")

    try:
        if path.suffix.lower() == ".json":
            spec = json.loads(raw)
        elif path.suffix.lower() in (".yaml", ".yml"):
            spec = yaml.safe_load(raw)
        else:
            # Extension inconnue : on tente JSON puis YAML.
            try:
                spec = json.loads(raw)
            except json.JSONDecodeError:
                spec = yaml.safe_load(raw)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise OpenApiParserError(f"Spec JSON/YAML invalide : {exc}") from exc

    if not isinstance(spec, dict):
        raise OpenApiParserError("La spec doit être un objet JSON/YAML (dict) à la racine.")

    if "openapi" not in spec and "swagger" not in spec:
        raise OpenApiParserError(
            "Spec non reconnue : ni champ 'openapi' (3.x) ni 'swagger' (2.0)."
        )

    if not isinstance(spec.get("paths"), dict):
        raise OpenApiParserError("Spec invalide : bloc 'paths' manquant ou incorrect.")

    return spec


def _resolve_base_url(spec: dict[str, Any], fallback_base_url: str | None) -> str:
    """OpenAPI 3.x → servers[0].url. Swagger 2.0 → scheme+host+basePath. Sinon fallback."""
    if "openapi" in spec:
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict) and servers[0].get("url"):
            return servers[0]["url"].rstrip("/")

    elif "swagger" in spec:
        host = spec.get("host")
        if host:
            schemes = spec.get("schemes") or ["https"]
            base_path = spec.get("basePath") or ""
            return f"{schemes[0]}://{host}{base_path}".rstrip("/")

    if fallback_base_url:
        return fallback_base_url.rstrip("/")

    raise OpenApiParserError(
        "Impossible de résoudre l'URL de base (pas de servers/host dans la spec, "
        "et aucun target_url fourni en secours)."
    )


def _dummy_value(param: dict[str, Any]) -> str:
    # OpenAPI 3.x : le type est dans schema.type — Swagger 2.0 : directement param.type
    param_type = (param.get("schema") or {}).get("type") or param.get("type", "string")
    return _DUMMY_BY_TYPE.get(param_type, _DEFAULT_DUMMY)


def _resolve_path_params(path_template: str, parameters: list[dict[str, Any]]) -> str:
    """Remplace {param} par une valeur factice pour obtenir une URL concrète."""
    resolved = path_template
    for param in parameters:
        if param.get("in") == "path":
            placeholder = "{" + param["name"] + "}"
            if placeholder in resolved:
                resolved = resolved.replace(placeholder, _dummy_value(param))
    return resolved


def _extract_endpoints(spec: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
    endpoints: list[dict[str, Any]] = []

    for path_template, path_item in spec["paths"].items():
        if not isinstance(path_item, dict):
            continue

        path_level_params = path_item.get("parameters") or []

        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue

            op_params = operation.get("parameters") or []
            all_params = [*path_level_params, *op_params]

            resolved_path = _resolve_path_params(path_template, all_params)
            url = f"{base_url}{resolved_path}"

            endpoints.append({
                "method": method.upper(),
                "url": url,
                "params": [
                    {
                        "name": p.get("name"),
                        "in": p.get("in"),
                        "required": bool(p.get("required", False)),
                    }
                    for p in all_params
                    if isinstance(p, dict) and p.get("name")
                ],
            })

    return endpoints
