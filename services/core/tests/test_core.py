from __future__ import annotations

from fastapi.testclient import TestClient

from bastion_core.app import create_app


def _make_client() -> TestClient:
    return TestClient(create_app())


def test_health_and_closed_catalog() -> None:
    client = _make_client()
    assert client.get("/api/health").json()["status"] == "ok"
    catalog = client.get("/api/catalog").json()
    ids = {item["id"] for item in catalog}
    assert ids == {"nextcloud", "adguard"}
    assert all(item["certified"] is True for item in catalog)


def test_wizard_pairing_and_emergency_kit_pdf() -> None:
    client = _make_client()

    # Wrong factory code is rejected
    bad = client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "WRONG-CODE",
            "device_name": "PC-Sala",
            "device_public_key": "ed25519-pub-key-demo-1234567890",
        },
    )
    assert bad.status_code == 403

    # Valid factory code pairs device and returns Recovery Key
    ok = client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "BSTN-4829-K7Q2",
            "device_name": "PC-Sala",
            "device_public_key": "ed25519-pub-key-demo-1234567890",
            "box_name": "Bastion Familia",
            "language": "pt",
        },
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["paired"] is True
    assert body["recovery_key"].startswith("BSTN-")

    # Complete wizard enables apps + USB target
    done = client.post(
        "/api/wizard/complete",
        json={"enable_apps": ["nextcloud", "adguard"], "backup_target": "usb"},
    )
    assert done.status_code == 200
    state = done.json()
    assert state["wizard_completed"] is True
    assert state["apps"]["nextcloud"]["status"] == "running"
    assert state["apps"]["adguard"]["status"] == "running"

    # Generate printable PDF in memory
    pdf = client.post(
        "/api/emergency-kit/pdf",
        json={"recovery_key": body["recovery_key"], "language": "pt"},
    )
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")


def test_three_tier_guardrails_and_closed_action_blocking() -> None:
    client = _make_client()

    # Arbitrary shell / unknown action is hard-blocked
    blocked = client.post(
        "/api/actions/propose",
        json={"action": "shell.exec", "params": {"cmd": "rm -rf /"}},
    )
    assert blocked.status_code == 400

    # GREEN executes immediately
    green = client.post("/api/actions/propose", json={"action": "system.diagnose"})
    assert green.status_code == 200
    assert green.json()["tier"] == "green"
    assert green.json()["status"] == "executed"

    # YELLOW waits for 1-click approval
    yellow = client.post(
        "/api/actions/propose",
        json={"action": "shield.pause", "params": {"minutes": 15}},
    )
    assert yellow.status_code == 200
    y_data = yellow.json()
    assert y_data["tier"] == "yellow"
    assert y_data["status"] == "pending"

    approved = client.post(f"/api/actions/{y_data['id']}/approve", json={})
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"

    # RED blocks without biometrics + double confirmation
    red = client.post(
        "/api/actions/propose",
        json={"action": "backup.change_target", "params": {"target": "cloud"}},
    )
    r_id = red.json()["id"]
    denied = client.post(
        f"/api/actions/{r_id}/approve",
        json={"biometric_verified": False, "double_confirmed": True},
    )
    assert denied.status_code == 403

    allowed = client.post(
        f"/api/actions/{r_id}/approve",
        json={"biometric_verified": True, "double_confirmed": True},
    )
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "executed"


def test_deterministic_auto_heal_cap_and_audit_chain() -> None:
    client = _make_client()

    # Crash and auto-heal 3 times cleanly
    for _ in range(3):
        client.post("/api/sandbox/fault", json={"fault": "crash_app", "target_app": "nextcloud"})
        healed = client.post("/api/sandbox/tick").json()
        assert len(healed) == 1
        assert healed[0]["action"] == "app.auto_heal"
        assert client.get("/api/state").json()["apps"]["nextcloud"]["status"] == "running"

    # 4th crash within 15 min hits safety cap -> escalates to human attention
    client.post("/api/sandbox/fault", json={"fault": "crash_app", "target_app": "nextcloud"})
    healed_4 = client.post("/api/sandbox/tick").json()
    assert healed_4 == []
    state = client.get("/api/state").json()
    assert state["apps"]["nextcloud"]["needs_attention"] is True

    # Hash-chained audit log verifies cleanly
    audit = client.get("/api/audit").json()
    assert audit["chain_valid"] is True
    assert audit["count"] >= 5
