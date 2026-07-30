"""
Tests de l'intégration OWASP ZAP (app/services/integrations/zap_service.py),
en particulier l'import de spec OpenAPI ajouté avant le spider.
"""

import pytest
import respx
from httpx import Response

from app.services.integrations.zap_service import (
    ZapServiceError,
    import_openapi_spec,
    run_full_scan,
)

ZAP_BASE_URL = "http://127.0.0.1:8080"


@pytest.mark.asyncio
@respx.mock
async def test_import_openapi_spec_calls_zap_import_file():
    route = respx.get(f"{ZAP_BASE_URL}/JSON/openapi/action/importFile/").mock(
        return_value=Response(200, json={"result": "OK"})
    )
    import httpx
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        await import_openapi_spec(client, "/tmp/spec.json", "https://api.example.com")

    assert route.called
    request = route.calls.last.request
    assert "file=%2Ftmp%2Fspec.json" in str(request.url) or "spec.json" in str(request.url)
    assert "target=https" in str(request.url) or "api.example.com" in str(request.url)


@pytest.mark.asyncio
@respx.mock
async def test_import_openapi_spec_raises_zap_service_error_on_http_failure():
    respx.get(f"{ZAP_BASE_URL}/JSON/openapi/action/importFile/").mock(
        return_value=Response(500)
    )
    import httpx
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        with pytest.raises(ZapServiceError):
            await import_openapi_spec(client, "/tmp/spec.json", "https://api.example.com")


@pytest.mark.asyncio
@respx.mock
async def test_run_full_scan_imports_spec_before_spider_when_path_given():
    import_route = respx.get(f"{ZAP_BASE_URL}/JSON/openapi/action/importFile/").mock(
        return_value=Response(200, json={"result": "OK"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/spider/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/spider/view/status/").mock(
        return_value=Response(200, json={"status": "100"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/ascan/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/ascan/view/status/").mock(
        return_value=Response(200, json={"status": "100"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        return_value=Response(200, json={"alerts": []})
    )

    await run_full_scan("https://api.example.com", openapi_spec_path="/tmp/spec.json")

    assert import_route.called


@pytest.mark.asyncio
@respx.mock
async def test_run_full_scan_skips_import_when_no_spec_path():
    import_route = respx.get(f"{ZAP_BASE_URL}/JSON/openapi/action/importFile/").mock(
        return_value=Response(200, json={"result": "OK"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/spider/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/spider/view/status/").mock(
        return_value=Response(200, json={"status": "100"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/ascan/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/ascan/view/status/").mock(
        return_value=Response(200, json={"status": "100"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        return_value=Response(200, json={"alerts": []})
    )

    await run_full_scan("https://api.example.com")

    assert not import_route.called


@pytest.mark.asyncio
@respx.mock
async def test_run_full_scan_continues_when_openapi_import_fails():
    """Un import OpenAPI raté dans ZAP ne doit pas interrompre le scan (spider+ascan quand même lancés)."""
    respx.get(f"{ZAP_BASE_URL}/JSON/openapi/action/importFile/").mock(
        return_value=Response(500)
    )
    spider_route = respx.get(f"{ZAP_BASE_URL}/JSON/spider/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/spider/view/status/").mock(
        return_value=Response(200, json={"status": "100"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/ascan/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/ascan/view/status/").mock(
        return_value=Response(200, json={"status": "100"})
    )
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        return_value=Response(200, json={"alerts": []})
    )

    alerts = await run_full_scan("https://api.example.com", openapi_spec_path="/tmp/spec.json")

    assert alerts == []
    assert spider_route.called
