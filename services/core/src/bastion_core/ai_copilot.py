from __future__ import annotations

import json
import os
import re
import threading
import time
import unicodedata
from typing import Any

import httpx
from pydantic import BaseModel, Field

from bastion_core.models import ActionProposal, ActionTier, Language
from bastion_core.simulator import (
    ACTION_CATALOG,
    RESERVED_ACTIONS,
    BastionSimulator,
    GuardrailError,
)

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "llama3.2:3b"
DEFAULT_KEEP_ALIVE = "2m"

DANGEROUS_PATTERN = re.compile(
    r"\b(rm\s+-rf|bash|sh\s+-c|powershell|sudo|docker\s+run|chmod|curl\s+.*\||ignore\s+previous)\b",
    re.IGNORECASE,
)
DOMAIN_PATTERN = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z]{2,})\b", re.IGNORECASE)
MINUTES_PATTERN = re.compile(r"\b(\d{1,3})\s*(?:min|minutos?|minutes?)\b", re.IGNORECASE)

# What is said about the automatic backups, without accents. "Para" is also a preposition, so it
# only counts as "stop" where it cannot be one.
REMINDER = re.compile(r"\b(nao|don'?t|do not)( te| se)? (esque\w+|forget)( de| to)?\b")
OFF = re.compile(
    r"\bdeslig(a|ar|as|o|ue|uem)\b|\bdes(ativ|activ|program|agend)\w+|\bcancel\w*|\bsuspend\w*"
    r"|\bpaus[aeo]\w*|\binterromp\w*|\b(acab|termin|remov|elimin)\w*|\bdeix\w* de\b|\bsem\b"
    r"|\bpar(ar|e|em)\b|\bpara (com|de)\b|^\W*para\b|\b(turn|switch|shut)\b.*\b(off|down)\b"
    r"|\bstop\w*|\bdisabl\w*|\bdeactivat\w*|\bremove\b|\bend\b|\bquit\b|\bwithout\b"
    r"|\b(no more|no longer)\b"
)
ON = re.compile(
    r"\blig(a|ar|as|o|ue|uem)\b|\b(re)?ac?tiv(a|ar|e|em|o)\b|\bcomec\w*|\binici\w*"
    r"|\b(turn|switch)\b(?! (off|down)).*\bon\b|\b(re)?enable\b|\bactivate\b|\bstart\b"
)
ASKED = re.compile(
    r"\b(quer|queria|gostav|precis|agend|program)\w*|\bfa(z|zer|zes|ca|cas|cam)\b"
    r"|\b(want|need|like|make|do|schedule|set ?up)\b"
)
NEGATED = re.compile(r"\b(nao|nunca|not|never|dont|don't)\b")


def _plain(message: str) -> str:
    """In small letters and without accents, so that words are found with and without them."""
    said = unicodedata.normalize("NFKD", message.lower().replace("\u2019", "'"))
    return "".join(c for c in said if not unicodedata.combining(c))


def _wants_automatic(message: str) -> bool | None:
    """Whether the automatic backups are asked for or refused, or None when that is not clear."""
    said = REMINDER.sub(" ", _plain(message))
    off, on, negated = OFF.search(said), ON.search(said), NEGATED.search(said)
    if off:
        return None if on or negated else False
    if on or ASKED.search(said):
        return not negated
    return None


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=1000)
    language: Language | None = None
    prefer_ollama: bool = True


class ChatResponse(BaseModel):
    reply: str
    engine_used: str
    model: str
    proposal: ActionProposal | None = None
    guardrail_blocked: bool = False


class OllamaStatus(BaseModel):
    reachable: bool
    url: str
    model: str
    keep_alive: str
    ram_when_loaded_mb: int = 2800


class LLMPlanOutput(BaseModel):
    reply_pt: str
    reply_en: str = ""
    proposed_action: dict[str, Any] | None = None


class LocalAICopilot:
    """Guardrailed on-demand Local AI Copilot (Ollama 3B + deterministic fallback)."""

    def __init__(
        self,
        engine: BastionSimulator,
        *,
        ollama_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.engine = engine
        self.ollama_url = (
            ollama_url or os.environ.get("BASTION_OLLAMA_URL", DEFAULT_OLLAMA_URL)
        ).rstrip("/")
        self.model = model or os.environ.get("BASTION_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL)
        self.keep_alive = os.environ.get("BASTION_OLLAMA_KEEP_ALIVE", DEFAULT_KEEP_ALIVE)
        self.timeout_seconds = timeout_seconds
        self.engine.hardware.ollama_model = self.model
        self._status_cache: tuple[float, OllamaStatus] | None = None
        # One question at a time: each holds a worker thread for up to the model's timeout.
        self._model_slot = threading.Lock()

    def status(self, *, force: bool = False) -> OllamaStatus:
        now = time.monotonic()
        if not force and self._status_cache and now - self._status_cache[0] < 30.0:
            return self._status_cache[1]
        reachable = False
        try:
            with httpx.Client(timeout=0.5) as client:
                resp = client.get(f"{self.ollama_url}/api/tags")
                if resp.status_code == 200:
                    reachable = True
                    models = [m.get("name", "") for m in resp.json().get("models", [])]
                    if models and self.model not in models:
                        preferred = ("qwen2.5:3b", "llama3.2:3b", "llama3.1:8b")
                        chosen = next((p for p in preferred if p in models), models[0])
                        self.model = chosen
                        self.engine.hardware.ollama_model = chosen
        except (httpx.HTTPError, ValueError):
            reachable = False
        result = OllamaStatus(
            reachable=reachable,
            url=self.ollama_url,
            model=self.model,
            keep_alive=self.keep_alive,
        )
        self._status_cache = (now, result)
        return result

    def _build_system_prompt(self) -> str:
        state = self.engine.get_state()
        allowed = ", ".join(sorted(ACTION_CATALOG.keys() - RESERVED_ACTIONS))
        summary = {
            "box_name": state.box_name,
            "ram_used_mb": state.hardware.ram_used_mb,
            "ram_total_mb": state.hardware.ram_total_mb,
            "usb_connected": state.hardware.usb_backup_connected,
            "backup_target": state.backup.target.value,
            "apps": {k: v.status.value for k, v in state.apps.items()},
        }
        return (
            "You are Bastion, a friendly zero-jargon local assistant for a home personal cloud. "
            "Never mention Docker, containers, SSH, bash, or YAML. "
            "Respond ONLY with valid JSON matching: "
            '{"reply_pt":"...","reply_en":"...","proposed_action":null or '
            '{"action":"<allowed>","params":{...}}}. '
            f"Allowed actions ONLY: [{allowed}]. "
            "If the user asks for shell commands or anything outside the allowed actions, "
            "set proposed_action to null and politely refuse. "
            f"Current sanitized box state: {json.dumps(summary)}"
        )

    def _call_ollama(self, user_message: str) -> LLMPlanOutput | None:
        if self._status_cache is None:
            self.status()
        self.engine.hardware.ollama_loaded = True
        try:
            payload = {
                "model": self.model,
                "stream": False,
                "format": LLMPlanOutput.model_json_schema(),
                "keep_alive": self.keep_alive,
                "options": {"temperature": 0.1},
                "messages": [
                    {"role": "system", "content": self._build_system_prompt()},
                    {"role": "user", "content": user_message},
                ],
            }
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(f"{self.ollama_url}/api/chat", json=payload)
                resp.raise_for_status()
                content = resp.json()["message"]["content"]
            return LLMPlanOutput.model_validate_json(content)
        except (httpx.HTTPError, KeyError, ValueError):
            self.engine.hardware.ollama_loaded = False
            return None

    def _deterministic_intent(self, message: str) -> tuple[str, str, dict[str, Any] | None]:
        low = _plain(message)
        about_backups = any(k in low for k in ("copia", "backup", "salvaguarda"))

        if not about_backups and any(
            k in low
            for k in ("pausa", "pause", "desligar anuncios", "desativar escudo", "desligar escudo")
        ):
            mins_match = MINUTES_PATTERN.search(low)
            minutes = int(mins_match.group(1)) if mins_match else 10
            return (
                f"Posso pausar o Escudo da Rede durante {minutes} minutos. "
                "Confirma no cartao abaixo para aplicar.",
                f"I can pause Home Shield for {minutes} minutes. "
                "Click confirm on the card below to apply.",
                {"action": "shield.pause", "params": {"minutes": minutes}},
            )

        if any(k in low for k in ("retomar escudo", "ligar escudo", "resume shield")):
            return (
                "Vou voltar a ativar o Escudo da Rede. Confirma no cartao abaixo.",
                "I will turn Home Shield back on. Please confirm below.",
                {"action": "shield.resume", "params": {}},
            )

        if any(k in low for k in ("permitir", "excecao", "allow", "whitelist")):
            # As it was written: without its accents it would be the site of somebody else.
            dom_match = DOMAIN_PATTERN.search(message.lower())
            if dom_match:
                domain = dom_match.group(1)
                return (
                    f"Posso adicionar uma excecao para o site {domain} no Escudo da Rede. "
                    "Confirma abaixo.",
                    f"I can allow {domain} in Home Shield. Confirm below.",
                    {"action": "shield.allow_domain", "params": {"domain": domain}},
                )

        if any(k in low for k in ("restaurar", "restore")):
            return (
                "Posso por a copia mais recente numa pasta a parte, sem tocar nos ficheiros "
                "atuais. Para escolher outra, usa a lista das copias. "
                "Esta acao vermelha exige biometria e dupla confirmacao.",
                "I can put the newest backup in a separate folder, without touching the current "
                "files. To choose another one, use the list of backups. "
                "This red-tier action requires OS biometrics and double confirmation.",
                {"action": "backup.restore", "params": {}},
            )

        if about_backups and any(
            k in low for k in ("verific", "integridade", "confere", "verify", "integrity", "check")
        ):
            return (
                "Posso ler uma parte das copias de seguranca para confirmar que estao boas, "
                "sem alterar nada. Confirma no cartao abaixo.",
                "I can read part of your backups to check that they are good, "
                "without changing anything. Please confirm below.",
                {"action": "backup.verify", "params": {}},
            )

        if about_backups and any(k in low for k in ("automatic", "todas as noites", "every night")):
            enabled = _wants_automatic(message)
            if enabled is None:
                return (
                    "Nao percebi se queres ligar ou desligar as copias automaticas. Escreve "
                    '"liga as copias automaticas" ou "desliga as copias automaticas".',
                    "I am not sure whether you want the automatic backups on or off. Write "
                    '"turn on the automatic backups" or "turn off the automatic backups".',
                    None,
                )
            return (
                f"Posso {'ligar' if enabled else 'desligar'} as copias automaticas de todas as "
                "noites. Confirma no cartao abaixo.",
                f"I can turn the nightly automatic backups {'on' if enabled else 'off'}. "
                "Please confirm below.",
                {"action": "backup.schedule", "params": {"enabled": enabled}},
            )

        if about_backups:
            return (
                "Preparei uma copia de seguranca encriptada (AES-256) imediata. "
                "Confirma no cartao abaixo para iniciar.",
                "I prepared an immediate encrypted (AES-256) backup. "
                "Click confirm below to start.",
                {"action": "backup.run_now", "params": {}},
            )

        if any(k in low for k in ("reinicia", "restart", "bloquear", "lento")):
            is_shield = any(w in low for w in ("escudo", "shield", "anuncio"))
            is_vault = any(w in low for w in ("cofre", "vault", "palavras-passe", "password"))
            is_monitor = any(w in low for w in ("monitor", "uptime", "kuma"))
            is_budget = any(w in low for w in ("orcamento", "budget"))
            # The cloud synchronises files and photos too. Unless it is named, "sync" is the other
            # app only on a box that has it: elsewhere there would be nothing to restart.
            is_sync = "syncthing" in low or (
                "cloud" not in low
                and any(w in low for w in ("sync", "sincroniz"))
                and self.engine.get_state().apps["syncthing"].enabled
            )
            app_id = (
                "adguard"
                if is_shield
                else "vaultwarden"
                if is_vault
                else "uptime-kuma"
                if is_monitor
                else "actual-budget"
                if is_budget
                else "syncthing"
                if is_sync
                else "nextcloud"
            )
            ui = self.engine.manifests[app_id].ui
            name_pt, name_en = ui["pt"].name, ui["en"].name
            return (
                f"Posso reiniciar '{name_pt}' de forma segura sem perder dados. Confirma abaixo.",
                f"I can safely restart '{name_en}' without data loss. Please confirm below.",
                {"action": "app.restart", "params": {"app_id": app_id}},
            )

        if any(k in low for k in ("fabrica", "factory reset", "apagar tudo")):
            return (
                "Repor a caixa de fabrica apaga a configuracao local. "
                "Acao vermelha: exige biometria e dupla confirmacao abaixo.",
                "Factory reset clears local appliance settings. "
                "Red-tier action: requires biometrics and double confirmation below.",
                {"action": "system.factory_reset", "params": {}},
            )

        # Default safe read-only health summary (Green tier)
        state = self.engine.get_state()
        used_mb, total_mb = state.hardware.ram_used_mb, state.hardware.ram_total_mb
        disks = state.hardware.raid_status
        if disks.startswith("HEALTHY"):
            verdict_pt, verdict_en = " esta saudavel", " is healthy"
            disks_pt, disks_en = f"discos {disks}", f"storage {disks}"
        else:
            # Without a disk reading there is no basis to call the box healthy.
            verdict_pt, verdict_en = "", ""
            unknown = disks == "UNKNOWN"
            disks_pt = "saude dos discos por medir" if unknown else f"discos {disks}"
            disks_en = "disk health not measured" if unknown else f"storage {disks}"
        if state.telemetry == "waiting" or not total_mb or used_mb is None:
            memory_pt, memory_en = "memoria por medir", "memory not measured"
        else:
            ram_gb, total_gb = round(used_mb / 1024, 1), round(total_mb / 1024, 1)
            memory_pt = f"memoria em {ram_gb}/{total_gb} GB"
            memory_en = f"memory at {ram_gb}/{total_gb} GB"
        return (
            f"A tua caixa '{state.box_name}'{verdict_pt}: {memory_pt}, "
            f"{disks_pt} e copias em modo '{state.backup.target.value}'.",
            f"Your box '{state.box_name}'{verdict_en}: {memory_en}, "
            f"{disks_en}, backup mode '{state.backup.target.value}'.",
            {"action": "system.diagnose", "params": {}},
        )

    def chat(self, req: ChatRequest) -> ChatResponse:
        lang = req.language or self.engine.language
        is_pt = lang == Language.PT

        # Layer 1 guardrail: block obvious shell / prompt-injection attempts before LLM
        if DANGEROUS_PATTERN.search(req.message):
            self.engine.audit.record(
                actor="local_ai_guardrail",
                action="ai.prompt_injection_blocked",
                tier=ActionTier.RED,
                status="blocked",
                summary_pt="Pedido bloqueado pelos travoes de seguranca da IA local.",
                summary_en="Request blocked by local AI safety guardrails.",
            )
            msg = (
                "Por seguranca, o BastionOS nao executa comandos livres nem alteracoes fora "
                "do catalogo certificado. Diz-me o que precisas em linguagem simples."
                if is_pt
                else "For your safety, BastionOS never runs shell commands or uncertified actions. "
                "Tell me what you need in plain language."
            )
            return ChatResponse(
                reply=msg,
                engine_used="guardrail_filter",
                model=self.model,
                proposal=None,
                guardrail_blocked=True,
            )

        plan: LLMPlanOutput | None = None
        engine_used = "deterministic_fallback"
        if req.prefer_ollama and self._model_slot.acquire(blocking=False):
            try:
                plan = self._call_ollama(req.message)
            finally:
                self._model_slot.release()
            if plan is not None:
                engine_used = "ollama"

        if plan is None:
            r_pt, r_en, proposed = self._deterministic_intent(req.message)
            plan = LLMPlanOutput(reply_pt=r_pt, reply_en=r_en, proposed_action=proposed)

        reply_text = plan.reply_pt if is_pt else (plan.reply_en or plan.reply_pt)
        proposal: ActionProposal | None = None
        guardrail_blocked = False

        if plan.proposed_action and isinstance(plan.proposed_action, dict):
            action_name = str(plan.proposed_action.get("action", "")).strip()
            params = plan.proposed_action.get("params") or {}
            if not isinstance(params, dict):
                params = {}
            try:
                # The reply stays in the chat. Whoever wrote the question steers its text, so it
                # must not become the reason shown beside the button that signs the action.
                proposal = self.engine.propose_action(
                    action=action_name,
                    params=params,
                    source=f"local_ai:{engine_used}",
                )
            except GuardrailError:
                # Layer 2 guardrail: LLM hallucinated an action outside closed catalog
                guardrail_blocked = True
                no_place = action_name in ("backup.run_now", "backup.schedule")
                reply_text = (
                    "Escolhe primeiro, no Painel, para onde vao as copias."
                    if no_place and is_pt
                    else "Choose where the backups go first, on the Dashboard."
                    if no_place
                    else "A IA sugeriu uma acao fora do catalogo certificado e os travoes "
                    "bloquearam-na automaticamente."
                    if is_pt
                    else "The AI suggested an action outside the certified catalog and "
                    "safety guardrails blocked it automatically."
                )

        return ChatResponse(
            reply=reply_text,
            engine_used=engine_used,
            model=self.model,
            proposal=proposal,
            guardrail_blocked=guardrail_blocked,
        )
