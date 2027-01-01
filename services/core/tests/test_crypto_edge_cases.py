"""Edge cases for Ed25519 approval verification (fail-closed on any malformed input)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bastion_core.crypto import approval_signing_message, verify_ed25519


def _pair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, f"ed25519:{pub_hex}"


def _verify(pub: str | None, sig: str | None, params: dict | None = None) -> bool:
    return verify_ed25519(pub, approval_signing_message("p-1", "device.revoke", params), sig)


def test_signing_message_is_canonical_regardless_of_key_order() -> None:
    a = approval_signing_message("p-1", "x", {"b": 1, "a": [1, 2]})
    b = approval_signing_message("p-1", "x", {"a": [1, 2], "b": 1})
    assert a == b


def test_none_and_empty_params_produce_the_same_message() -> None:
    assert approval_signing_message("p-1", "x", None) == approval_signing_message("p-1", "x", {})


def test_valid_signature_with_surrounding_whitespace_is_accepted() -> None:
    priv, pub = _pair()
    sig = priv.sign(approval_signing_message("p-1", "device.revoke", {"id": 7})).hex()
    assert _verify(pub, f"  {sig}\n", {"id": 7}) is True


@pytest.mark.parametrize(
    "pub",
    [
        None,
        "",
        "ed25519:",
        "ed25519:zz" + "00" * 31,  # not hex
        "ed25519:" + "00" * 31,  # 31 bytes, wrong length
        "rsa:" + "00" * 32,  # wrong scheme prefix
    ],
)
def test_malformed_public_key_fails_closed(pub: str | None) -> None:
    priv, _ = _pair()
    sig = priv.sign(approval_signing_message("p-1", "device.revoke", None)).hex()
    assert _verify(pub, sig) is False


@pytest.mark.parametrize("sig", [None, "", "not-hex", "00" * 63, "00" * 64, "00" * 65])
def test_malformed_or_forged_signature_fails_closed(sig: str | None) -> None:
    _, pub = _pair()
    assert _verify(pub, sig) is False


def test_signature_does_not_transfer_to_different_params() -> None:
    priv, pub = _pair()
    sig = priv.sign(approval_signing_message("p-1", "device.revoke", {"id": 7})).hex()
    assert _verify(pub, sig, {"id": 8}) is False
    assert _verify(pub, sig, None) is False


def test_the_desktop_reads_parameters_with_accents_the_same_way() -> None:
    vectors = Path(__file__).resolve().parents[3] / "apps/desktop/src/protocol-vectors.json"
    said = json.loads(vectors.read_text(encoding="utf-8"))["params"]
    assert approval_signing_message("p", "a", said["params"]).decode().endswith(said["sha256"])
