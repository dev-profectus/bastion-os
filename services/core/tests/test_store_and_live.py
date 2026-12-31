from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from owner import pair

from bastion_core.app import create_app
from bastion_core.crypto import approval_signing_message
from bastion_core.simulator import BastionSimulator


def test_sqlite_wal_persists_wizard_and_audit_across_restarts(tmp_path: Path) -> None:
    db_file = tmp_path / "bastion-core.db"

    app1 = create_app(db_path=db_file, agent_secret="test-secret-key")
    c1 = TestClient(app1)
    paired = pair(c1, "ed25519-pub-persist-12345678", box_name="Bastion Persistente")
    assert paired.status_code == 200
    c1.post(
        "/api/wizard/complete",
        json={"enable_apps": ["nextcloud", "adguard"], "backup_target": "usb"},
    )

    # Simulate service restart against the exact same SQLite DB
    app2 = create_app(db_path=db_file, agent_secret="test-secret-key")
    c2 = TestClient(app2)
    state = c2.get("/api/state").json()
    assert state["paired"] is True
    assert state["wizard_completed"] is True
    assert state["box_name"] == "Bastion Persistente"
    audit = c2.get("/api/audit").json()
    assert audit["chain_valid"] is True
    assert audit["count"] >= 2


def test_live_mode_queues_hmac_signed_jobs_and_detects_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "live.db"
    snap_file = tmp_path / "snapshot.json"
    snap_file.write_text(
        json.dumps(
            {
                "hardware": {
                    "profile": "Intel N100 Real VM (4 vCPU)",
                    "cpu_percent": 11.4,
                    "cpu_temp_c": 44,
                    "ram_total_mb": 16384,
                    "ram_used_mb": 2150,
                    "ollama_loaded": False,
                    "ollama_model": "llama3.2:3b",
                    "raid_status": "HEALTHY (ext4 VM)",
                    "disks": [],
                    "usb_backup_connected": True,
                    "usb_backup_label": "USB_BACKUP",
                },
                "backup": {"target": "local", "last_status": "healthy", "snapshots_count": 1
                }
            }
        ),
        encoding="utf-8",
    )

    app = create_app(
        db_path=db_file,
        mode="live",
        snapshot_path=snap_file,
        agent_secret="super-secret-agent-key",
    )
    client = TestClient(app, base_url="https://testserver")
    assert client.get("/api/health").json()["mode"] == "live"
    assert client.get("/api/state").json()["hardware"]["profile"] == "Intel N100 Real VM (4 vCPU)"

    priv = Ed25519PrivateKey.generate()
    pub = f"ed25519:{priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()}"
    assert pair(client, pub).status_code == 200

    # Propose & approve a YELLOW action with real Ed25519 signature -> queued with valid HMAC
    prop = client.post("/api/actions/propose", json={"action": "backup.verify"}).json()
    sig = priv.sign(approval_signing_message(prop["id"], "backup.verify", {})).hex()
    approved = client.post(
        f"/api/actions/{prop['id']}/approve",
        json={"device_public_key": pub, "signature": sig},
    ).json()
    assert approved["status"] == "approved"

    q = client.get("/api/queue?status=approved").json()
    assert q["count"] == 1
    assert q["items"][0]["signature_valid"] is True

    # Tamper directly with SQLite params -> HMAC verification MUST catch it!
    conn = sqlite3.connect(db_file)
    conn.execute(
        "UPDATE action_queue SET action = 'system.factory_reset' WHERE id = ?",
        (prop["id"],),
    )
    conn.commit()
    conn.close()

    q_tampered = client.get("/api/queue?status=approved").json()
    assert q_tampered["items"][0]["signature_valid"] is False


def test_an_answer_does_not_change_while_another_request_reads_the_box(tmp_path: Path) -> None:
    # The state leaves the lock before it is written out, and each request reads the snapshot again.
    snapshot = tmp_path / "snapshot.json"
    engine = BastionSimulator(
        db_path=tmp_path / "live.db", mode="live", snapshot_path=snapshot, agent_secret="test-only"
    )
    said = {"target": "usb", "last_snapshot_at": "2026-01-02T03:04:05Z", "snapshots_count": 3}
    good = {"hardware": {"disks": []}, "automatic_backups": True, "backup": said}
    snapshot.write_text(json.dumps(good), encoding="utf-8")
    first = engine.get_state()
    before = first.model_dump()
    assert (first.backup.automatic, first.backup.snapshots_count) == (True, 3)

    snapshot.write_text(
        json.dumps({"hardware": {"disks": []}, "backup": {**said, "snapshots_count": 4}}),
        encoding="utf-8",
    )
    assert engine.get_state().backup.snapshots_count == 4
    assert first.model_dump() == before
