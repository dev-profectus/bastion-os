"""The desktop's side of the pairing protocol, for tests that need a paired box."""

from __future__ import annotations

import secrets
from functools import lru_cache

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bastion_core.crypto import (
    approval_signing_message,
    audit_export_signing_message,
    backups_signing_message,
    devices_signing_message,
    invite_signing_message,
    join_proof,
    logs_signing_message,
    pairing_key,
    pairing_proof,
    recovery_claim_message,
    recovery_secrets,
    recovery_step_message,
    rejection_signing_message,
    wizard_signing_message,
)

CODE = "BSTN-4829-K7Q2"
stretched = lru_cache(pairing_key)


def new_key() -> tuple[Ed25519PrivateKey, str]:
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return key, f"ed25519:{raw.hex()}"


def box_key(client) -> str:
    return client.get("/api/identity").json()["public_key"]


def pair_body(client, public: str, *, code: str = CODE, box: str | None = None, **over) -> dict:
    """What a desktop sends to pair; `box` is the key it believes the box has."""
    box = box or box_key(client)
    body = {
        "nonce": secrets.token_hex(16),
        "device_name": "PC",
        "device_public_key": public,
        "box_name": "Bastion Casa",
        "language": "pt",
        **over,
    }
    proof = pairing_proof(stretched(code, box), "client", box_public_key=box, **body)
    return {**body, "proof": proof}


def pair(client, public: str, **over):
    return client.post("/api/wizard/pair", json=pair_body(client, public, **over))


def signed(key: Ed25519PrivateKey, public: str, message: bytes) -> dict:
    return {"device_public_key": public, "signature": key.sign(message).hex()}


def complete_body(client, key, public: str, device_id: str, **over) -> dict:
    choices = {
        "enable_apps": [],
        "backup_target": "usb",
        "emergency_kit_printed": True,
        **over,
    }
    message = wizard_signing_message(box_public_key=box_key(client), device_id=device_id, **choices)
    return {**choices, **signed(key, public, message)}


def approve(client, key, public: str, proposal: dict):
    """As the desktop does, with both confirmations."""
    said = proposal["id"], proposal["action"], proposal["params"]
    message = approval_signing_message(*said, box_public_key=box_key(client))
    sure = {"biometric_verified": True, "double_confirmed": True}
    return client.post(
        f"/api/actions/{proposal['id']}/approve", json={**signed(key, public, message), **sure}
    )


def reject_body(client, key, public: str, proposal_id: str) -> dict:
    return signed(key, public, rejection_signing_message(box_key(client), proposal_id))


def logs_params(client, key, public: str, service: str, nonce: str) -> dict:
    """What a desktop adds to the address to read the lines of an app."""
    return signed(key, public, logs_signing_message(box_key(client), service, nonce))


def devices_params(client, key, public: str, nonce: str) -> dict:
    return signed(key, public, devices_signing_message(box_key(client), nonce))


def snapshots_params(client, key, public: str, nonce: str) -> dict:
    return signed(key, public, backups_signing_message(box_key(client), nonce))


def invite(client, key, public: str, *, nonce: str | None = None):
    nonce = nonce or secrets.token_hex(16)
    body = signed(key, public, invite_signing_message(box_key(client), nonce))
    return client.post("/api/devices/invite", json=body, headers={"X-Bastion-Nonce": nonce})


def join_body(client, public: str, code: str, *, box: str | None = None, **over) -> dict:
    """What a new computer sends with the code; `box` is the key it believes the box has."""
    box = box or box_key(client)
    nonce = secrets.token_hex(16)
    said = {"nonce": nonce, "device_public_key": public, "device_name": "Portátil", **over}
    return {**said, "proof": join_proof(stretched(code, box), "client", box_public_key=box, **said)}


def join(client, public: str, code: str, **over):
    return client.post("/api/devices/join", json=join_body(client, public, code, **over))


def export_params(client, key, public: str, fmt: str, nonce: str) -> dict:
    message = audit_export_signing_message(box_key(client), fmt, nonce)
    return {"format": fmt, **signed(key, public, message)}


def claim_body(client, public: str, recovery_key: str, *, box: str | None = None, **over) -> dict:
    """What a new computer sends to take over; `box` is the key it believes the box has."""
    box = box or box_key(client)
    said = {
        "nonce": secrets.token_hex(16),
        "device_public_key": public,
        "device_name": "PC novo",
        **over,
    }
    seed, _ = recovery_secrets(recovery_key, box)
    claim = recovery_claim_message(box_public_key=box, **said)
    return {**said, "signature": Ed25519PrivateKey.from_private_bytes(seed).sign(claim).hex()}


def kit_body(client, key, public: str, step: str, kit: str | None) -> dict:
    return signed(key, public, recovery_step_message(box_key(client), step, kit))
