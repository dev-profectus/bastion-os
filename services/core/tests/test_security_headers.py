"""Every API response carries the defensive headers, errors and downloads included."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from bastion_core.app import SECURITY_HEADERS, create_app

client = TestClient(create_app())


def _assert_headers(resp) -> None:  # type: ignore[no-untyped-def]
    for name, value in SECURITY_HEADERS.items():
        assert resp.headers.get_list(name) == [value], name


@pytest.mark.parametrize(
    "path",
    [
        "/api/health",
        "/api/state",
        "/api/catalog",
        "/api/queue",
        "/api/audit",
        "/api/audit/verify",
        "/api/audit/export?format=csv",
        "/api/metrics",
        "/api/does-not-exist",
    ],
)
def test_get_responses(path: str) -> None:
    _assert_headers(client.get(path))


def test_head_and_error_responses() -> None:
    _assert_headers(client.head("/api/health"))
    _assert_headers(client.get("/api/queue", params={"limit": 0}))  # 422
    _assert_headers(client.post("/api/actions/nope/reject"))  # 404


def test_emergency_kit_with_the_recovery_key_is_never_cached() -> None:
    pair = client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "BSTN-4829-K7Q2",
            "device_name": "Laptop",
            "device_public_key": "ed25519:" + "ab" * 32,
        },
    )
    assert pair.status_code == 200
    pdf = client.post("/api/emergency-kit/pdf", json={"recovery_key": pair.json()["recovery_key"]})
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    _assert_headers(pdf)


def test_cors_preflight_for_the_desktop_app_still_works() -> None:
    resp = client.options(
        "/api/state",
        headers={"Origin": "tauri://localhost", "Access-Control-Request-Method": "GET"},
    )
    assert resp.status_code == 200
    assert resp.headers["access-control-allow-origin"] == "tauri://localhost"
