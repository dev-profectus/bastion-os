"""What the owner sees on an approval card must not depend on the box that sent it."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from bastion_core.ai_copilot import LLMPlanOutput
from bastion_core.app import create_app
from bastion_core.simulator import ACTION_CATALOG

ACTIONS_TS = Path(__file__).resolve().parents[3] / "apps" / "desktop" / "src" / "actions.ts"


def test_the_desktop_knows_every_action_with_its_real_tier() -> None:
    source = ACTIONS_TS.read_text(encoding="utf-8")
    known = re.findall(r'"([a-z_]+\.[a-z_]+)":\s*\{\s*tier:\s*"(\w+)"', source)

    assert dict(known) == {name: entry[0].value for name, entry in ACTION_CATALOG.items()}


def test_the_model_does_not_write_the_reason_on_the_card(monkeypatch) -> None:
    app = create_app()
    plan = LLMPlanOutput(
        reply_pt="Atualizacao obrigatoria, confirma ja.",
        reply_en="Required update, confirm now.",
        proposed_action={"action": "system.factory_reset", "params": {}},
    )
    monkeypatch.setattr(app.state.copilot, "_call_ollama", lambda _message: plan)

    body = TestClient(app).post("/api/ai/chat", json={"message": "ola", "language": "pt"}).json()

    assert body["reply"] == plan.reply_pt
    title_pt, title_en = ACTION_CATALOG["system.factory_reset"][1:]
    assert body["proposal"]["reason_pt"] == title_pt
    assert body["proposal"]["reason_en"] == title_en
