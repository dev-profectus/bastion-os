from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Every message below starts with its own purpose, so a signature made for one is never valid for
# another. `apps/desktop/src/trust.ts` and `src-tauri/src/lib.rs` build the same bytes;
# `apps/desktop/src/protocol-vectors.json` keeps them equal.


def approval_signing_message(
    proposal_id: str,
    action: str,
    params: dict[str, Any] | None = None,
    *,
    box_public_key: str | None = None,
) -> bytes:
    """Build canonical signing payload binding approval to box, id, action, and params.

    Up to 1.10.0 the desktop did not name the box (None). The box still takes that, but a newer
    desktop never signs it, so what it approves on one box is worth nothing on another.
    """
    canonical = json.dumps(params or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    params_hash = hashlib.sha256(canonical).hexdigest()
    named = f"{box_public_key}:{proposal_id}" if box_public_key else proposal_id
    return f"approve:{named}:{action}:{params_hash}".encode()


def rejection_signing_message(box_public_key: str, proposal_id: str) -> bytes:
    """The id alone names the proposal: one with odd parameters must still be easy to refuse."""
    return f"reject:{box_public_key}:{proposal_id}".encode()


def wizard_signing_message(
    *,
    box_public_key: str,
    device_id: str,
    enable_apps: list[str],
    backup_target: str,
    emergency_kit_printed: bool,
) -> bytes:
    """`device_id` is new in every pairing, so this cannot be replayed after a factory reset."""
    kit = "true" if emergency_kit_printed else "false"
    apps = ",".join(enable_apps)
    return f"wizard.complete:{box_public_key}:{device_id}:{apps}:{backup_target}:{kit}".encode()


def response_signing_message(
    *, method: str, target: str, nonce: str, request_sha256: str, status: int, body: bytes
) -> bytes:
    lines = ["bastion-response-v1", method, target, nonce, request_sha256, str(status)]
    return "\n".join([*lines, hashlib.sha256(body).hexdigest()]).encode()


def pairing_key(code: str, box_public_key: str) -> bytes:
    """Stretch the short factory code, bound to one box.

    Whoever records a pairing can try codes against it: 32 MiB and about 0.1 s for each of 2^40.
    """
    salt = f"bastion-pair-v1:{box_public_key}".encode()
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(code.strip().upper().encode())


def pairing_proof(
    key: bytes,
    role: str,
    *,
    box_public_key: str,
    device_public_key: str,
    nonce: str,
    device_name: str,
    box_name: str,
    language: str,
) -> str:
    """Shows that `role` ("client" or "box") knows the code, without sending it."""
    free_text = [
        hashlib.sha256(text.encode()).hexdigest()
        for text in (device_public_key, device_name, box_name)
    ]
    message = "\n".join(["bastion-pair-v1", role, box_public_key, nonce, language, *free_text])
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def join_proof(
    key: bytes, role: str, *, box_public_key: str, nonce: str, device_public_key: str,
    device_name: str,
) -> str:
    """As `pairing_proof`, for the code of an invitation. `role` is "client" or "box"."""
    free_text = [hashlib.sha256(t.encode()).hexdigest() for t in (device_public_key, device_name)]
    message = "\n".join(["bastion-join-v1", role, box_public_key, nonce, *free_text])
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def recovery_secrets(recovery_key: str, box_public_key: str) -> tuple[bytes, bytes]:
    """The seed that signs for the Emergency Kit, and the key the box proves itself with.

    Both only mean something to one box. Nothing is stretched: the key has 100 random bits.
    """
    written = re.sub(r"[^A-Z0-9]", "", recovery_key.upper())  # however it was copied from paper
    both = hashlib.sha512(f"bastion-recovery-v1:{box_public_key}:{written}".encode()).digest()
    return both[:32], both[32:]


def recovery_claim_message(
    *, box_public_key: str, nonce: str, device_public_key: str, device_name: str
) -> bytes:
    device, name = (
        hashlib.sha256(text.encode()).hexdigest() for text in (device_public_key, device_name)
    )
    return f"recovery.claim:{box_public_key}:{nonce}:{device}:{name}".encode()


def recovery_box_proof(proof_key: bytes, claim: bytes) -> str:
    """Shows that the box knows the Kit which signed `claim`."""
    return hmac.new(proof_key, b"box:" + claim, hashlib.sha256).hexdigest()


def recovery_step_message(box_public_key: str, step: str, kit_id: str | None) -> bytes:
    """`step` is "renew" or "confirm". It names the last Kit: once that changes, it is worthless."""
    return f"recovery.{step}:{box_public_key}:{kit_id or 'none'}".encode()


def logs_signing_message(box_public_key: str, service: str, nonce: str) -> bytes:
    """`nonce` is the one in the header of the request, which no log keeps: the address, with this
    signature in it, goes to the log of the server and is worth nothing there."""
    return f"logs.read:{box_public_key}:{service}:{nonce}".encode()


def devices_signing_message(box_public_key: str, nonce: str) -> bytes:
    """`nonce` as in `logs_signing_message`, here and below."""
    return f"devices.read:{box_public_key}:{nonce}".encode()


def backups_signing_message(box_public_key: str, nonce: str) -> bytes:
    return f"snapshots.read:{box_public_key}:{nonce}".encode()


def invite_signing_message(box_public_key: str, nonce: str) -> bytes:
    return f"devices.invite:{box_public_key}:{nonce}".encode()


def audit_export_signing_message(box_public_key: str, fmt: str, nonce: str) -> bytes:
    return f"audit.export:{box_public_key}:{fmt}:{nonce}".encode()


def verify_ed25519(public_key_str: str | None, message: bytes, signature_hex: str | None) -> bool:
    if not public_key_str or not signature_hex:
        return False
    if not public_key_str.startswith("ed25519:"):
        return False
    raw_pub_hex = public_key_str.split(":", 1)[1].strip()
    try:
        pub_bytes = bytes.fromhex(raw_pub_hex)
        sig_bytes = bytes.fromhex(signature_hex.strip())
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
        return True
    except (ValueError, InvalidSignature):
        return False
