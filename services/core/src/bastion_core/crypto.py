from __future__ import annotations

import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def approval_signing_message(
    proposal_id: str,
    action: str,
    params: dict[str, Any] | None = None,
) -> bytes:
    """Build canonical signing payload binding approval to id, action, and params."""
    canonical = json.dumps(params or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    params_hash = hashlib.sha256(canonical).hexdigest()
    return f"approve:{proposal_id}:{action}:{params_hash}".encode()


def verify_ed25519_approval(
    *,
    public_key_str: str | None,
    proposal_id: str,
    action: str,
    params: dict[str, Any] | None = None,
    signature_hex: str | None,
) -> bool:
    """Verify an Ed25519 signature over 'approve:<proposal_id>:<action>:<params_sha256>'."""
    if not public_key_str or not signature_hex:
        return False
    if not public_key_str.startswith("ed25519:"):
        return False
    raw_pub_hex = public_key_str.split(":", 1)[1].strip()
    try:
        pub_bytes = bytes.fromhex(raw_pub_hex)
        sig_bytes = bytes.fromhex(signature_hex.strip())
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        msg = approval_signing_message(proposal_id, action, params)
        pub_key.verify(sig_bytes, msg)
        return True
    except (ValueError, InvalidSignature):
        return False
