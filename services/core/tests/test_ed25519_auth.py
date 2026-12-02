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
