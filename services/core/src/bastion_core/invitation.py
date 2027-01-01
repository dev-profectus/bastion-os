"""One more computer: a code shown by a paired one, that works once and for a few minutes.

The code only lets the new computer ask. A paired one still has to approve its key. All of this is
kept in memory: a restart of the box cancels it.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

from bastion_core.crypto import pairing_key
from bastion_core.recovery import ALPHABET

MAX_DEVICES = 5
LIFETIME = 600  # seconds, for the code and again for the approval
# Of all computers together: each address also has five a minute, so it takes many of them to end an
# invitation before its time. Of 2^40 codes, a thousand guesses are still nothing.
MAX_FAILURES = 1000


def new_code() -> str:
    """40 random bits, like the factory code, and never mistaken for it."""
    groups = ["".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(2)]
    return "ADD-" + "-".join(groups)


@dataclass
class Invitation:
    key: bytes
    # The device id of whoever invited; None in the sandbox, where nobody signs.
    invited_by: str | None
    failures: int = 0
    # The proposal that the new computer made with the code, which is then spent.
    proposal_id: str | None = None
    deadline: float = field(default_factory=lambda: time.monotonic() + LIFETIME)

    @classmethod
    def issue(cls, box_public_key: str, invited_by: str | None) -> tuple[str, Invitation]:
        code = new_code()
        return code, cls(key=pairing_key(code, box_public_key), invited_by=invited_by)

    @property
    def expired(self) -> bool:
        return time.monotonic() >= self.deadline

    def spend(self, proposal_id: str) -> None:
        self.proposal_id = proposal_id
        self.deadline = time.monotonic() + LIFETIME
