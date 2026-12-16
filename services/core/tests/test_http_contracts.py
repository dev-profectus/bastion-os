"""HTTP contracts relied on by monitors and downloads."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from bastion_core.app import create_app

client = TestClient(create_app())


def test_head_health_returns_the_get_headers_without_a_body() -> None:
    got = client.get("/api/health")
    head = client.head("/api/health")
    assert head.status_code == 200
    assert head.headers["content-type"] == "application/json"
    assert head.headers["content-length"] == got.headers["content-length"]


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_audit_export_is_always_an_uncached_attachment(fmt: str) -> None:
    resp = client.get(f"/api/audit/export?format={fmt}")
    assert resp.status_code == 200
    assert resp.headers["content-disposition"] == f'attachment; filename="bastion-audit.{fmt}"'
    assert resp.headers["cache-control"] == "no-store"
