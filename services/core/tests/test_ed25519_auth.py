from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from bastion_core.app import create_app


def _ed25519_pair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, f"ed25519:{pub_hex}"


def test_live_mode_enforces_ed25519_signature_on_approvals(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "ed25519.db",
        mode="live",
        agent_secret="ed25519-test-secret",
    )
    client = TestClient(app)

    owner_priv, owner_pub = _ed25519_pair()
    attacker_priv, attacker_pub = _ed25519_pair()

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

    # Propose a YELLOW action
    prop = client.post("/api/actions/propose", json={"action": "backup.run_now"}).json()
    pid = prop["id"]

    # 1. Unsigned request -> 403 Forbidden
    r1 = client.post(f"/api/actions/{pid}/approve", json={})
    assert r1.status_code == 403

    # 2. Signed by attacker keypair -> 403 Forbidden
    bad_sig = attacker_priv.sign(f"approve:{pid}".encode()).hex()
    r2 = client.post(
        f"/api/actions/{pid}/approve",
        json={"device_public_key": attacker_pub, "signature": bad_sig},
    )
    assert r2.status_code == 403

    # 3. Signed by paired owner keypair -> 200 OK (approved & queued)
    good_sig = owner_priv.sign(f"approve:{pid}".encode()).hex()
    r3 = client.post(
        f"/api/actions/{pid}/approve",
        json={"device_public_key": owner_pub, "signature": good_sig},
    )
    assert r3.status_code == 200
    assert r3.json()["status"] == "approved"

def test_spoofed_wizard_source_cannot_bypass_ed25519(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "spoof.db", mode="live", agent_secret="s")
    client = TestClient(app)
    _, owner_pub = _ed25519_pair()

    assert client.post(
        "/api/wizard/pair",
        json={
            "pairing_code": "BSTN-4829-K7Q2",
            "device_name": "PC",
            "device_public_key": owner_pub,
        },
    ).status_code == 200

    prop = client.post(
        "/api/actions/propose",
        json={"action": "system.factory_reset", "source": "wizard"},
    ).json()
    assert prop["source"] == "user"

    res = client.post(
        f"/api/actions/{prop['id']}/approve",
        json={"biometric_verified": True, "double_confirmed": True},
    )
    assert res.status_code == 403


def test_wizard_pairing_locks_after_setup_and_throttles_failures(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "lock.db", mode="live", agent_secret="s")
    client = TestClient(app)
    _, pub = _ed25519_pair()

    for _ in range(5):
        r = client.post(
            "/api/wizard/pair",
            json={"pairing_code": "WRONG-CODE", "device_name": "X", "device_public_key": pub},
        )
        assert r.status_code == 403

    throttled = client.post(
        "/api/wizard/pair",
        json={"pairing_code": "BSTN-4829-K7Q2", "device_name": "X", "device_public_key": pub},
    )
    assert throttled.status_code == 403
    assert "Too many" in throttled.json()["detail"]

    app2 = create_app(db_path=tmp_path / "lock2.db", mode="sandbox", agent_secret="s")
    c2 = TestClient(app2)
    assert c2.post(
        "/api/wizard/pair",
        json={"pairing_code": "BSTN-4829-K7Q2", "device_name": "PC", "device_public_key": pub},
    ).status_code == 200
    assert c2.post("/api/wizard/complete", json={"enable_apps": ["adguard"]}).status_code == 200

    after = c2.post(
        "/api/wizard/pair",
        json={"pairing_code": "BSTN-4829-K7Q2", "device_name": "ROGUE", "device_public_key": pub},
    )
    assert after.status_code == 403
