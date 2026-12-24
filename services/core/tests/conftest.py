from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def factory_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """A live box refuses to start without its own code, as the provisioner writes it."""
    monkeypatch.setenv("BASTION_PAIRING_CODE", "BSTN-4829-K7Q2")
