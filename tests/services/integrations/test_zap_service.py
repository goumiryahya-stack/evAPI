"""
Tests de l'intégration OWASP ZAP (app/services/integrations/zap_service.py),
en particulier l'import de spec OpenAPI ajouté avant le spider.
"""

import httpx
import pytest
import respx
from httpx import Response

from app.services.integrations import zap_service
from app.services.integrations.zap_service import (
    ZapServiceError,
    _zap_get,
    check_zap_available,
    import_openapi_spec,
    run_full_scan,
)

ZAP_BASE_URL = "http://127.0.0.1:8080"


def _mock_zap_version_ok():
    """Mock le health-check ZAP en succès — nécessaire pour tout test qui
    appelle run_full_scan(), qui le vérifie désormais en tout premier."""
    return respx.get(f"{ZAP_BASE_URL}/JSON/core/view/version/").mock(
        return_value=Response(200, json={"version": "2.14.0"})
    )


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
    _mock_zap_version_ok()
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
    _mock_zap_version_ok()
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
    _mock_zap_version_ok()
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


# ── Health-check ZAP ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
@respx.mock
async def test_check_zap_available_returns_true_on_200():
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/version/").mock(
        return_value=Response(200, json={"version": "2.14.0"})
    )
    import httpx
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        assert await check_zap_available(client) is True


@pytest.mark.asyncio
@respx.mock
async def test_check_zap_available_returns_false_on_non_200():
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/version/").mock(return_value=Response(500))
    import httpx
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        assert await check_zap_available(client) is False


@pytest.mark.asyncio
@respx.mock
async def test_check_zap_available_returns_false_on_network_error_never_raises():
    import httpx
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/version/").mock(
        side_effect=httpx.ConnectError("connection refused")
    )
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        assert await check_zap_available(client) is False


@pytest.mark.asyncio
@respx.mock
async def test_run_full_scan_fails_fast_when_zap_down_no_spider_call():
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/version/").mock(return_value=Response(500))
    spider_route = respx.get(f"{ZAP_BASE_URL}/JSON/spider/action/scan/").mock(
        return_value=Response(200, json={"scan": "0"})
    )

    with pytest.raises(ZapServiceError, match="indisponible"):
        await run_full_scan("https://api.example.com")

    assert not spider_route.called


@pytest.mark.asyncio
@respx.mock
async def test_run_full_scan_proceeds_when_zap_up():
    _mock_zap_version_ok()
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

    alerts = await run_full_scan("https://api.example.com")

    assert alerts == []
    assert spider_route.called


# ── Retry sur erreurs réseau transitoires (_zap_get) ───────────────────────────

@pytest.fixture
def no_real_sleep(monkeypatch):
    """Neutralise le backoff réel (2s/4s) pour que les tests restent rapides."""
    sleep_calls = []

    async def _fake_sleep(seconds):
        sleep_calls.append(seconds)

    monkeypatch.setattr(zap_service.asyncio, "sleep", _fake_sleep)
    return sleep_calls


@pytest.mark.asyncio
@respx.mock
async def test_zap_get_retries_then_succeeds_on_transient_network_errors(no_real_sleep):
    route = respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        side_effect=[
            httpx.ConnectError("connection refused"),
            httpx.ReadTimeout("timed out"),
            Response(200, json={"alerts": []}),
        ]
    )
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        result = await _zap_get(client, "/JSON/core/view/alerts/", evapi_scan_id="scan-abc")

    assert result == {"alerts": []}
    assert route.call_count == 3
    assert no_real_sleep == [2, 4]  # backoff 2*attempt pour les tentatives 1 et 2


@pytest.mark.asyncio
@respx.mock
async def test_zap_get_raises_after_max_retries_exhausted(no_real_sleep):
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        side_effect=httpx.ConnectError("connection refused")
    )
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        with pytest.raises(ZapServiceError, match="après 3 tentatives"):
            await _zap_get(client, "/JSON/core/view/alerts/", evapi_scan_id="scan-abc")

    assert no_real_sleep == [2, 4]  # 2 pauses entre 3 tentatives, pas de pause après la 3e


@pytest.mark.asyncio
@respx.mock
async def test_zap_get_fails_immediately_on_http_status_error_no_retry(no_real_sleep):
    route = respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        return_value=Response(401, json={"message": "invalid api key"})
    )
    async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
        with pytest.raises(ZapServiceError):
            await _zap_get(client, "/JSON/core/view/alerts/", evapi_scan_id="scan-abc")

    assert route.call_count == 1  # une seule tentative, pas de retry sur 4xx/5xx
    assert no_real_sleep == []  # aucun backoff déclenché


@pytest.mark.asyncio
@respx.mock
async def test_zap_get_retry_logs_contain_scan_id_and_attempt_number(no_real_sleep, caplog):
    import logging
    respx.get(f"{ZAP_BASE_URL}/JSON/core/view/alerts/").mock(
        side_effect=[httpx.ConnectError("connection refused"), Response(200, json={"alerts": []})]
    )
    with caplog.at_level(logging.WARNING, logger="evapi.zap_service"):
        async with httpx.AsyncClient(base_url=ZAP_BASE_URL) as client:
            await _zap_get(client, "/JSON/core/view/alerts/", evapi_scan_id="scan-xyz-789")

    retry_records = [r for r in caplog.records if r.action == "zap_request_retry"]
    assert len(retry_records) == 1
    assert retry_records[0].scan_id == "scan-xyz-789"
    assert "tentative 1/3" in retry_records[0].getMessage()
