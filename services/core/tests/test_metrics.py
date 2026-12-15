from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from bastion_core.app import create_app

CATALOG_DIR = Path(__file__).resolve().parents[3] / "catalog"


def test_metrics_prometheus_format_and_headers(tmp_path: Path) -> None:
    db_file = tmp_path / "metrics.db"
    client = TestClient(create_app(catalog_dir=CATALOG_DIR, db_path=db_file))

    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"

    body = resp.text
    assert "bastion_audit_chain_valid 1\n" in body
    assert "bastion_audit_entries_total " in body
    assert "bastion_apps_total " in body
    assert "bastion_apps_running " in body
    assert "bastion_pending_approvals 0\n" in body
    assert "bastion_paired_devices 0\n" in body
    assert "bastion_backup_snapshots_total " in body
    assert "bastion_cpu_percent " in body
    assert "bastion_ram_used_mb " in body
    assert "bastion_ram_total_mb " in body
    # Zero PII / zero box fingerprint or device names leaked
    assert "box_fingerprint" not in body
    assert "Bastion Casa" not in body


def test_metrics_reflects_sqlite_audit_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "tamper.db"
    client = TestClient(create_app(catalog_dir=CATALOG_DIR, db_path=db_file))

    # Ensure at least one persisted audit entry exists
    prop = client.post(
        "/api/actions/propose",
        json={"action": "shield.pause", "params": {"minutes": 15}},
    )
    assert prop.status_code == 200
    assert "bastion_audit_chain_valid 1\n" in client.get("/api/metrics").text

    # Tamper directly with the persisted SQLite audit log
    conn = sqlite3.connect(db_file)
    try:
        cur = conn.execute("UPDATE audit_log SET action = 'tampered'")
        assert cur.rowcount >= 1
        conn.commit()
    finally:
        conn.close()

    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    assert "bastion_audit_chain_valid 0\n" in resp.text
