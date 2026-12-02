from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_ed25519_approval(
    *,
    public_key_str: str | None,
    proposal_id: str,
    signature_hex: str | None,
) -> bool:
    """Verify an Ed25519 signature over 'approve:<proposal_id>'."""
    if not public_key_str or not signature_hex:
        return False
    if not public_key_str.startswith("ed25519:"):
        return False
    raw_pub_hex = public_key_str.split(":", 1)[1].strip()
    try:
        pub_bytes = bytes.fromhex(raw_pub_hex)
        sig_bytes = bytes.fromhex(signature_hex.strip())
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, f"approve:{proposal_id}".encode())
        return True
    except (ValueError, InvalidSignature):
        return False
