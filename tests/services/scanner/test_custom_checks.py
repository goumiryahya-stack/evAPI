"""
Tests des checks custom BFLA et Mass Assignment
(app/services/scanner/custom_checks/{bfla_check,mass_assignment_check}.py).
"""

import pytest
import respx
from httpx import Response

from app.services.scanner.custom_checks.bfla_check import BflaTestTarget, check_bfla
from app.services.scanner.custom_checks.mass_assignment_check import (
    MassAssignmentTarget,
    check_mass_assignment,
)

BASE_URL = "https://api.example.com"


# ── BFLA ──────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@respx.mock
async def test_bfla_detects_admin_endpoint_accessible_by_user():
    respx.get(f"{BASE_URL}/admin/users").mock(return_value=Response(200, json={"users": []}))

    findings = await check_bfla(
        BASE_URL, "weak-token", "user",
        targets=[BflaTestTarget("GET", "/admin/users", "admin")],
    )

    assert len(findings) == 1
    assert findings[0].method == "GET"
    assert findings[0].path == "/admin/users"
    assert findings[0].status_code == 200
    assert findings[0].tested_role == "user"


@pytest.mark.asyncio
@respx.mock
async def test_bfla_no_finding_when_403():
    respx.get(f"{BASE_URL}/admin/users").mock(return_value=Response(403))

    findings = await check_bfla(
        BASE_URL, "weak-token", "user",
        targets=[BflaTestTarget("GET", "/admin/users", "admin")],
    )

    assert findings == []


@pytest.mark.asyncio
@respx.mock
async def test_bfla_skips_matching_role():
    route = respx.get(f"{BASE_URL}/admin/users").mock(return_value=Response(200, json={}))

    findings = await check_bfla(
        BASE_URL, "admin-token", "admin",
        targets=[BflaTestTarget("GET", "/admin/users", "admin")],
    )

    assert findings == []
    assert not route.called


# ── Mass Assignment ────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@respx.mock
async def test_mass_assignment_detects_accepted_privileged_field():
    respx.post(f"{BASE_URL}/users").mock(
        return_value=Response(201, json={"email": "test@example.com", "is_admin": True})
    )

    findings = await check_mass_assignment(
        BASE_URL, "user-token",
        targets=[MassAssignmentTarget(
            "POST", "/users",
            {"email": "test@example.com"},
            suspicious_fields={"is_admin": True},
        )],
    )

    assert len(findings) == 1
    assert findings[0].accepted_fields == ["is_admin"]


@pytest.mark.asyncio
@respx.mock
async def test_mass_assignment_no_finding_when_fields_filtered():
    respx.post(f"{BASE_URL}/users").mock(
        return_value=Response(201, json={"email": "test@example.com"})
    )

    findings = await check_mass_assignment(
        BASE_URL, "user-token",
        targets=[MassAssignmentTarget(
            "POST", "/users",
            {"email": "test@example.com"},
            suspicious_fields={"is_admin": True},
        )],
    )

    assert findings == []


@pytest.mark.asyncio
@respx.mock
async def test_mass_assignment_no_finding_on_422():
    respx.post(f"{BASE_URL}/users").mock(return_value=Response(422, json={"detail": "invalid"}))

    findings = await check_mass_assignment(
        BASE_URL, "user-token",
        targets=[MassAssignmentTarget(
            "POST", "/users",
            {"email": "test@example.com"},
            suspicious_fields={"is_admin": True},
        )],
    )

    assert findings == []
