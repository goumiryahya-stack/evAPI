"""
Tests du parser OpenAPI/Swagger (app/services/scanner/openapi_parser.py).
"""

import json

import pytest

from app.services.scanner.openapi_parser import OpenApiParserError, parse

OPENAPI_V3_JSON = {
    "openapi": "3.0.3",
    "info": {"title": "Demo API", "version": "1.0"},
    "servers": [{"url": "https://api.example.com/v1"}],
    "paths": {
        "/users": {
            "get": {"summary": "Liste des utilisateurs", "parameters": []},
        },
        "/users/{id}": {
            "get": {
                "summary": "Détail utilisateur",
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                ],
            },
        },
        "/orders": {
            "post": {"summary": "Créer une commande", "parameters": []},
        },
    },
}

SWAGGER_V2_YAML = """
swagger: "2.0"
info:
  title: Legacy API
  version: "1.0"
host: legacy.example.com
basePath: /api
schemes:
  - https
paths:
  /items:
    get:
      summary: Liste des items
  /items/{itemId}:
    delete:
      summary: Supprime un item
      parameters:
        - name: itemId
          in: path
          required: true
          type: integer
"""

NO_SERVERS_JSON = {
    "openapi": "3.0.3",
    "info": {"title": "No servers API", "version": "1.0"},
    "paths": {
        "/ping": {"get": {"summary": "Healthcheck"}},
    },
}


def test_parse_openapi_v3_json_returns_all_endpoints(tmp_path):
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(OPENAPI_V3_JSON), encoding="utf-8")

    endpoints = parse(spec_path)

    assert len(endpoints) == 3
    methods_and_urls = {(e["method"], e["url"]) for e in endpoints}
    assert ("GET", "https://api.example.com/v1/users") in methods_and_urls
    assert ("POST", "https://api.example.com/v1/orders") in methods_and_urls
    # Le paramètre de chemin {id} doit être résolu en une valeur factice (entier -> "1")
    assert ("GET", "https://api.example.com/v1/users/1") in methods_and_urls


def test_parse_swagger_v2_yaml_returns_endpoints(tmp_path):
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(SWAGGER_V2_YAML, encoding="utf-8")

    endpoints = parse(spec_path)

    assert len(endpoints) == 2
    methods_and_urls = {(e["method"], e["url"]) for e in endpoints}
    assert ("GET", "https://legacy.example.com/api/items") in methods_and_urls
    assert ("DELETE", "https://legacy.example.com/api/items/1") in methods_and_urls


def test_parse_invalid_spec_raises_openapi_parser_error(tmp_path):
    spec_path = tmp_path / "spec.json"
    spec_path.write_text("{ceci n'est pas du JSON valide", encoding="utf-8")

    with pytest.raises(OpenApiParserError):
        parse(spec_path)


def test_parse_missing_paths_raises_openapi_parser_error(tmp_path):
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps({"openapi": "3.0.3", "info": {}}), encoding="utf-8")

    with pytest.raises(OpenApiParserError):
        parse(spec_path)


def test_parse_missing_file_raises_openapi_parser_error(tmp_path):
    with pytest.raises(OpenApiParserError):
        parse(tmp_path / "does_not_exist.json")


def test_parse_without_servers_uses_fallback_base_url(tmp_path):
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(NO_SERVERS_JSON), encoding="utf-8")

    endpoints = parse(spec_path, fallback_base_url="https://target.example.com")

    assert len(endpoints) == 1
    assert endpoints[0]["url"] == "https://target.example.com/ping"


def test_parse_without_servers_and_without_fallback_raises(tmp_path):
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(NO_SERVERS_JSON), encoding="utf-8")

    with pytest.raises(OpenApiParserError):
        parse(spec_path, fallback_base_url=None)


def test_parse_caps_number_of_endpoints(tmp_path):
    many_paths = {f"/resource{i}": {"get": {"summary": f"r{i}"}} for i in range(40)}
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Big API", "version": "1.0"},
        "servers": [{"url": "https://api.example.com"}],
        "paths": many_paths,
    }
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    endpoints = parse(spec_path)

    from app.services.scanner.openapi_parser import MAX_ENDPOINTS
    assert len(endpoints) == MAX_ENDPOINTS
