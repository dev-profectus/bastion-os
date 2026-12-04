from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from bastion_core.app import create_app
from bastion_core.crypto import approval_signing_message


def _ed25519_pair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, f"ed25519:{pub_hex}"


def test_live_mode_enforces_ed25519_signature_and_binds_params(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "ed25519.db",
        mode="live",
        agent_secret="ed25519-test-secret",
    )
    client = TestClient(app)

    owner_priv, owner_pub = _ed25519_pair()
    attacker_priv, attacker_pub = _ed25519_pair()

    # Non-Ed25519 key must be rejected in live mode (fail-closed)
    bad_key = client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "BSTN-4829-K7Q2",
            "device_name": "WEB-DEMO",
            "device_public_key": "ed25519-web-demo-1234567890",
        },
    )
    assert bad_key.status_code == 403

    # Pair owner's real Ed25519 public key
    pair = client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "BSTN-4829-K7Q2",
            "device_name": "DESKTOP-OWNER",
            "device_public_key": owner_pub,
        },
    )
    assert pair.status_code == 200
    owner_dev_id = pair.json()["device"]["device_id"]

    # Second device cannot pair with same code
    second = client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "BSTN-4829-K7Q2",
            "device_name": "ATTACKER",
            "device_public_key": attacker_pub,
        },
    )
    assert second.status_code == 403

    # Propose a YELLOW action
    prop = client.post("/api/actions/propose", json={"action": "backup.run_now"}).json()
    pid = prop["id"]

    # 1. Unsigned request -> 403 Forbidden
    assert client.post(f"/api/actions/{pid}/approve", json={}).status_code == 403

    # 2. Signed by attacker keypair -> 403 Forbidden
    msg = approval_signing_message(pid, "backup.run_now", {})
    bad_sig = attacker_priv.sign(msg).hex()
    r2 = client.post(
        f"/api/actions/{pid}/approve",
        json={"device_public_key": attacker_pub, "signature": bad_sig},
    )
    assert r2.status_code == 403

    # 3. Signed by paired owner keypair -> 200 OK (approved & queued)
    good_sig = owner_priv.sign(msg).hex()
    r3 = client.post(
        f"/api/actions/{pid}/approve",
        json={"device_public_key": owner_pub, "signature": good_sig},
    )
    assert r3.status_code == 200
    assert r3.json()["status"] == "approved"

    # 4. RED device.revoke executes in live mode and actually removes device
    rev = client.post(
        "/api/actions/propose",
        json={"action": "device.revoke", "params": {"device_id": owner_dev_id}},
    ).json()
    rev_sig = owner_priv.sign(
        approval_signing_message(rev["id"], "device.revoke", {"device_id": owner_dev_id})
    ).hex()
    r4 = client.post(
        f"/api/actions/{rev['id']}/approve",
        json={
            "biometric_verified": True,
            "double_confirmed": True,
            "device_public_key": owner_pub,
            "signature": rev_sig,
        },
    )
    assert r4.status_code == 200
    assert r4.json()["status"] == "executed"
    assert client.get("/api/state").json()["paired_devices"] == []


def test_wizard_complete_cannot_repeat_and_sandbox_blocked_in_live(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "lock.db", mode="live", agent_secret="s")
    client = TestClient(app)
    _, pub = _ed25519_pair()

    assert client.post("/api/sandbox/fault", json={"fault": "fill_disk"}).status_code == 403
    assert client.post("/api/sandbox/tick").status_code == 403

    assert (
        client.post(
            "/api/wizard/pair",
            json={"pairing_code": "BSTN-4829-K7Q2", "device_name": "PC", "device_public_key": pub},
        ).status_code
        == 200
    )
    assert client.post("/api/wizard/complete", json={"enable_apps": []}).status_code == 200
    # Repeat wizard/complete must fail
    assert (
        client.post(
            "/api/wizard/complete", json={"enable_apps": [], "backup_target": "cloud"}
        ).status_code
        == 400
    )


def test_invalid_mode_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Invalid BASTION_MODE"):
        create_app(db_path=tmp_path / "bad.db", mode="production", agent_secret="s")
