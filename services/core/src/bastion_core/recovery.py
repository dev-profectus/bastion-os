"""The Emergency Kit: the key on paper that lets a new computer take over the box.

The box keeps two values derived from the key and never the key itself. One is the public half of an
Ed25519 key, which checks the signature of whoever holds the paper. The other is what the box shows
that it knows the Kit with, so that a new computer does not end up trusting a fake one.

Up to 1.8.0 the box kept a plain hash that nothing read, of a key that had crossed the network in
the clear. Those Kits do not open anything: the owner makes a new one from the paired computer.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel

from bastion_core.crypto import recovery_secrets, verify_ed25519

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def new_recovery_key() -> str:
    groups = ["".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(5)]
    return "BSTN-" + "-".join(groups)


class Kit(BaseModel):
    signer: str
    proof_key: str
    # The owner said that the paper is in a safe place.
    saved: bool = False
    # The device id of whoever made it, and so has seen it. None: made by 1.13.0 or older.
    made_by: str | None = None
    # Of the claims it signed: a repeated one would be answered with another new key.
    nonces: list[str] = []

    @classmethod
    def of(cls, recovery_key: str, box_public_key: str) -> Self:
        seed, proof_key = recovery_secrets(recovery_key, box_public_key)
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(signer=f"ed25519:{raw.hex()}", proof_key=proof_key.hex())

    @property
    def id(self) -> str:
        return hashlib.sha256(self.signer.encode()).hexdigest()[:16]


class Kits:
    """The Kits that open the box: the last one made and, until it is saved, the one before.

    An interruption between the two must not leave the owner with a paper that is worth nothing.
    """

    def __init__(self, box_public_key: str, saved: dict[str, Any] | None = None) -> None:
        self._box = box_public_key
        # A Kit is worth nothing to a box that was given another key.
        mine = saved is not None and saved.get("box") == box_public_key
        self._kits = [Kit.model_validate(kit) for kit in saved["kits"]] if mine else []

    @property
    def last(self) -> Kit | None:
        return self._kits[-1] if self._kits else None

    def issue(self, made_by: str | None) -> str:
        """A new key to print. Only Kits known to be on paper stay valid beside it."""
        key = new_recovery_key()
        new = Kit.of(key, self._box).model_copy(update={"made_by": made_by})
        self._kits = [*(kit for kit in self._kits if kit.saved), new]
        return key

    def made_before_names(self, device_id: str) -> None:
        """A box of 1.13.0 had one computer, so that one made whatever does not say who did."""
        self._kits = [
            kit.model_copy(update={"made_by": kit.made_by or device_id}) for kit in self._kits
        ]

    def forget(self, device_id: str) -> bool:
        """A computer that lost the access does not come back with a Kit of its own."""
        kept = [kit for kit in self._kits if kit.made_by not in {None, device_id}]
        gone = len(kept) < len(self._kits)
        self._kits = kept
        return gone

    def save(self) -> None:
        """The last Kit is on paper: the others stop working."""
        self._kits = [kit.model_copy(update={"saved": True}) for kit in self._kits[-1:]]

    def signer_of(self, claim: bytes, nonce: str, signature: str) -> Kit | None:
        """The Kit that signed this claim, unless it is a repeated one."""
        kit = next((k for k in self._kits if verify_ed25519(k.signer, claim, signature)), None)
        return None if kit is None or nonce in kit.nonces else kit

    def use(self, kit: Kit, nonce: str) -> None:
        """This Kit took the box over: from now on it is the only one."""
        self._kits = [kit.model_copy(update={"saved": True, "nonces": [*kit.nonces, nonce]})]

    def clear(self) -> None:
        self._kits = []

    def dump(self) -> dict[str, Any]:
        return {"box": self._box, "kits": [kit.model_dump() for kit in self._kits]}
