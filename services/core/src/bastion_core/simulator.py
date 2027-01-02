from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import wraps
from itertools import islice
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from bastion_core import __version__, history
from bastion_core.alerts import evaluate
from bastion_core.app_logs import AppLogs, read_logs
from bastion_core.audit import AuditLog
from bastion_core.backup_list import (
    StoredBackups,
    is_backup_id,
    read_backups,
    sandbox_backups,
)
from bastion_core.catalog import load_catalog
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
    recovery_box_proof,
    recovery_claim_message,
    recovery_step_message,
    rejection_signing_message,
    verify_ed25519,
    wizard_signing_message,
)
from bastion_core.diagnostics import AgentReport, Diagnostics, build
from bastion_core.identity import BoxIdentity
from bastion_core.invitation import LIFETIME, MAX_DEVICES, MAX_FAILURES, Invitation
from bastion_core.models import (
    ActionProposal,
    ActionStatus,
    ActionTier,
    ApplianceState,
    AppManifest,
    AppRuntimeState,
    AppStatus,
    AuditVerification,
    BackupRun,
    BackupState,
    BackupTarget,
    DeviceSignature,
    DevicesReport,
    DeviceSummary,
    DiskHealth,
    HardwareSnapshot,
    InviteResponse,
    JoinRequest,
    JoinResponse,
    Language,
    NewKit,
    PairedDevice,
    RecoveryClaimRequest,
    RecoveryClaimResponse,
    RestoreRun,
    Retention,
    ServiceId,
    VerifyRecord,
    WizardCompleteRequest,
    WizardPairRequest,
    WizardPairResponse,
    params_problem,
)
from bastion_core.recovery import Kits
from bastion_core.store import BastionStore

logger = logging.getLogger(__name__)

ACTION_CATALOG: dict[str, tuple[ActionTier, str, str]] = {
    "system.diagnose": (
        ActionTier.GREEN,
        "Verificar saude da caixa",
        "Run appliance health diagnostic",
    ),
    "app.auto_heal": (
        ActionTier.GREEN,
        "Recuperacao automatica de servico",
        "Automatic service self-healing",
    ),
    "app.enable": (
        ActionTier.YELLOW,
        "Ativar aplicacao certificada",
        "Enable certified application",
    ),
    "app.disable": (
        ActionTier.YELLOW,
        "Desativar aplicacao certificada",
        "Disable certified application",
    ),
    "app.restart": (
        ActionTier.YELLOW,
        "Reiniciar aplicacao",
        "Restart application",
    ),
    "app.update": (
        ActionTier.YELLOW,
        "Atualizar aplicacao (com rollback automatico)",
        "Update application (with automatic rollback)",
    ),
    "shield.pause": (
        ActionTier.YELLOW,
        "Pausar Escudo da Rede temporariamente",
        "Temporarily pause Home Shield",
    ),
    "shield.resume": (
        ActionTier.YELLOW,
        "Retomar Escudo da Rede",
        "Resume Home Shield",
    ),
    "shield.allow_domain": (
        ActionTier.YELLOW,
        "Permitir site no Escudo da Rede",
        "Allow website in Home Shield",
    ),
    "backup.run_now": (
        ActionTier.YELLOW,
        "Executar copia de seguranca encriptada agora",
        "Run encrypted backup now",
    ),
    "backup.verify": (
        ActionTier.YELLOW,
        "Verificar integridade das copias de seguranca",
        "Check the integrity of the backups",
    ),
    "backup.change_target": (
        ActionTier.RED,
        "Alterar destino das copias de seguranca",
        "Change backup destination",
    ),
    "backup.schedule": (
        ActionTier.YELLOW,
        "Ligar ou desligar as copias automaticas (todas as noites)",
        "Turn automatic backups on or off (every night)",
    ),
    # Red, because fewer of them means that old ones are removed for good.
    "backup.policy": (
        ActionTier.RED,
        "Alterar quantas copias antigas ficam guardadas",
        "Change how many old backups are kept",
    ),
    "backup.restore": (
        ActionTier.RED,
        "Restaurar a copia mais recente para uma pasta a parte",
        "Restore the newest backup to a separate folder",
    ),
    "device.add": (
        ActionTier.RED,
        "Dar acesso a mais um computador",
        "Give access to one more computer",
    ),
    "device.revoke": (
        ActionTier.RED,
        "Revogar acesso de computador emparelhado",
        "Revoke paired computer access",
    ),
    "system.factory_reset": (
        ActionTier.RED,
        "Repor caixa de fabrica",
        "Factory reset appliance",
    ),
}

# One title for both would not say which of the two the owner is about to approve.
SCHEDULE_TITLES = {
    True: ("Ligar as copias automaticas (todas as noites)", "Turn automatic backups on (nightly)"),
    False: ("Desligar as copias automaticas", "Turn automatic backups off"),
}


def pause_minutes(params: dict[str, Any]) -> int:
    """For how long bastion-agent will pause the shield, which reads them in the same way."""
    try:
        return max(1, min(int(params.get("minutes", 10)), 120))
    except (TypeError, ValueError):
        raise GuardrailError("Say for how many minutes to pause, from 1 to 120") from None


def catalogued(action: str, params: dict[str, Any]) -> tuple[ActionTier, str, str]:
    """The tier and the titles of an action of the catalogue, for what it is asked to do."""
    entry = ACTION_CATALOG[action]
    if action == "backup.schedule":
        return (entry[0], *SCHEDULE_TITLES[params["enabled"] is True])
    if action == "backup.policy":
        days, weeks, months = (params[name] for name in Retention.model_fields)
        return (
            entry[0],
            f"Guardar {days} copias diarias, {weeks} semanais e {months} mensais",
            f"Keep {days} daily, {weeks} weekly and {months} monthly backups",
        )
    if action == "backup.restore" and params:
        return (
            entry[0],
            f"Restaurar a copia {params['snapshot']} para uma pasta a parte",
            f"Restore backup {params['snapshot']} to a separate folder",
        )
    return entry


def short_fingerprint(device: PairedDevice) -> str:
    """Long enough to tell two computers apart on the screen."""
    return device.public_key_fingerprint[:12]


# Green, so it runs without approval, yet it restarts a service just like app.restart: only the
# core's own bounded watchdog may ask for it.
WATCHDOG_SOURCE = "deterministic_watchdog"
WATCHDOG_ACTIONS = frozenset({"app.auto_heal"})
# Nobody asks for these by name. A new computer is only added by one that had the code.
RESERVED_ACTIONS = WATCHDOG_ACTIONS | {"device.add"}

# Published in this repository, so it opens the sandbox and nothing else.
SANDBOX_PAIRING_CODE = "BSTN-4829-K7Q2"
SANDBOX_APP_MIB = {
    "nextcloud": 19_650,
    "adguard": 212,
    "vaultwarden": 9,
    "uptime-kuma": 41,
    "syncthing": 3_480,
    "actual-budget": 14,
}

ED25519_PUB_RE = re.compile(r"ed25519:[0-9a-fA-F]{64}")
CORE_STATE_ACTIONS = {"device.add", "device.revoke", "backup.change_target"}
DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
BASE_OS_RAM_MB = 620
OLLAMA_ACTIVE_RAM_MB = 2800
# App ``extra`` keys that are core configuration, not measurements: they are shown before
# the agent reports. Everything else in ``extra`` is a reading and needs a snapshot.
CONFIG_EXTRA_KEYS = frozenset({"explorer_path", "paused_until", "allowed_domains"})
# What bastion-agent says before the colon when a check fails; anything else is an "error".
VERIFY_OUTCOMES = {
    "ok": ("sem problemas na estrutura e em 5% dos dados", "no problem found (5% of data read)"),
    "damaged": ("foram encontrados problemas nas copias", "problems were found in the backups"),
    "unavailable": ("as copias nao abriram ou ainda nao existem", "no backup could be opened"),
    "timeout": ("excedeu o tempo limite", "it took too long"),
    "error": ("nao foi possivel concluir", "it could not be completed"),
}
# The same for a backup.
BACKUP_OUTCOMES = {
    "ok": ("concluida", "done"),
    "unplugged": ("o disco USB nao estava ligado", "the USB drive was not connected"),
    "full": ("nao havia espaco no destino", "there was no room for it"),
    "unreadable": ("as copias que la estao nao abrem", "the backups that are there do not open"),
    "app": ("uma aplicacao nao foi copiada, o resto foi", "all was copied except for one app"),
    "incomplete": ("houve ficheiros que nao se leram", "some files could not be read"),
    "timeout": ("excedeu o tempo limite", "it took too long"),
    "error": ("nao foi possivel concluir", "it could not be completed"),
}
SCHEDULE_OUTCOMES = {
    "ok": ("aplicado na caixa", "applied on the box"),
    "error": ("nao foi possivel mudar", "it could not be changed"),
}
RESTORE_OUTCOMES = {
    "ok": ("esta na pasta dos restauros", "it is in the folder of the restores"),
    "unavailable": ("as copias nao abriram ou ainda nao existem", "no backup could be opened"),
    "full": ("nao havia espaco na caixa", "there was no room for it on the box"),
    "missing": ("essa copia ja nao existe", "that backup is gone"),
    "already": ("essa copia ja la estava", "that backup was already there"),
    "busy": ("estava a decorrer uma copia ou verificacao", "a backup or a check was running"),
    "timeout": ("excedeu o tempo limite", "it took too long"),
    "error": ("nao foi possivel concluir", "it could not be completed"),
}
# The actions whose end is audited too, and not only their approval.
JOB_OUTCOMES = {
    "backup.verify": VERIFY_OUTCOMES,
    "backup.run_now": BACKUP_OUTCOMES,
    "backup.schedule": SCHEDULE_OUTCOMES,
    "backup.policy": SCHEDULE_OUTCOMES,
    "backup.restore": RESTORE_OUTCOMES,
}
# What bastion-backup.sh keeps when nobody said otherwise.
USUAL_RETENTION = Retention(keep_daily=7, keep_weekly=4, keep_monthly=6)
BACKUP_PLACES = (BackupTarget.USB, BackupTarget.LOCAL)
BACKUP_MAX_AGE = timedelta(days=7)
# Starts the id of a job that a timer of the box asked for. The id is part of what the queue signs,
# and the core gives another start to everything it is asked for over the network.
SCHEDULED_PREFIX = "sched-"
VERIFY_HISTORY = 10
# Everything `_persist_state` writes, and what the sandbox changes along with it.
CHANGED_TOGETHER = (
    "_kits",
    "box_name",
    "language",
    "paired",
    "wizard_completed",
    "emergency_kit_printed",
    "paired_devices",
    "apps",
    "backup",
    "hardware",
    "_results",
)
# What `backup-status.json` says, written by the backup script.
BACKUP_REPORT = ("last_snapshot_at", "last_status", "encrypted_aes256", "snapshots_count")
NO_CLOUD = "Backups can go to the USB drive or to the disk of the box"
MAX_AUTO_HEAL_PER_WINDOW = 3
# Anyone on the network may ask, and only the owner can say no.
MAX_WAITING = 100
AUTO_HEAL_WINDOW = timedelta(minutes=15)


def signed_by(device: PairedDevice | None) -> dict[str, str]:
    """For the audit log: with more than one paired computer, "human" does not say which."""
    return {"signed_by": device.device_id} if device else {}


class GuardrailError(ValueError):
    """Raised when an action violates closed-catalog or approval guardrails."""


class SignatureError(GuardrailError):
    """Raised when a live box is asked to act without the signature of a paired device."""


def _one_at_a_time[**P, R](method: Callable[P, R]) -> Callable[P, R]:
    """Hold the engine lock: two requests must not both find the same proposal pending."""

    @wraps(method)
    def locked(*args: P.args, **kwargs: P.kwargs) -> R:
        with args[0]._engine_lock:  # type: ignore[attr-defined]
            return method(*args, **kwargs)

    return locked


class BastionSimulator:
    """Core appliance engine supporting persistent SQLite WAL in sandbox and live modes."""

    def __init__(
        self,
        catalog_dir: Path | None = None,
        *,
        db_path: str | Path = ":memory:",
        mode: str | None = None,
        snapshot_path: str | Path | None = None,
        agent_secret: str | None = None,
    ) -> None:
        self.manifests: dict[str, AppManifest] = load_catalog(catalog_dir)
        self.mode = (mode or os.environ.get("BASTION_MODE", "sandbox")).strip().lower()
        if self.mode not in ("sandbox", "live"):
            raise ValueError(f"Invalid BASTION_MODE {self.mode!r}: expected sandbox or live")
        self._engine_lock = threading.RLock()
        self.snapshot_path = Path(
            snapshot_path
            or os.environ.get("BASTION_SNAPSHOT_PATH", "/var/lib/bastion/snapshot.json")
        )
        self.logs_path = Path(
            os.environ.get("BASTION_LOGS_PATH", "/run/bastion-agent/logs.json")
        )
        self.backups_path = Path(
            os.environ.get("BASTION_BACKUPS_PATH", "/run/bastion-agent/backups.json")
        )
        self.store = BastionStore(db_path=db_path, agent_secret=agent_secret)
        self.audit = AuditLog(store=self.store)
        self._pairing_code = os.environ.get("BASTION_PAIRING_CODE", "").strip()
        if not self._pairing_code:
            if self.mode == "live":
                raise ValueError("BASTION_PAIRING_CODE is not set: a live box needs its own code")
            self._pairing_code = SANDBOX_PAIRING_CODE
        self.identity = BoxIdentity.beside(self.store.db_path)
        self._pairing_key: bytes | None = None
        self._heal_history: dict[str, list[datetime]] = {app_id: [] for app_id in self.manifests}
        self._pair_failures: list[datetime] = []
        self._invitation: Invitation | None = None
        self._agent_report = AgentReport()
        self._last_period: int | None = None
        self._proposals: dict[str, ActionProposal] = self.store.load_proposals()
        self._init_defaults()
        self._load_persisted_state()

    def _init_defaults(self) -> None:
        self._kits = Kits(self.identity.public_key)
        self._box_fingerprint = self.identity.fingerprint
        self.box_name = "Bastion Casa"
        self.language = Language.PT
        self.paired = False
        self.wizard_completed = False
        self.emergency_kit_printed = False
        self.paired_devices: list[PairedDevice] = []
        self.hardware = HardwareSnapshot(
            cpu_temp_c=41,
            raid_status="HEALTHY (RAID-1)",
            disks=[
                DiskHealth(
                    slot="NVMe-1 (RAID-1)",
                    model="Kingston NV3 500GB",
                    size_gb=500,
                    used_gb=42.5,
                    temp_c=33,
                    smart_status="PASSED",
                ),
                DiskHealth(
                    slot="NVMe-2 (RAID-1)",
                    model="Kingston NV3 500GB",
                    size_gb=500,
                    used_gb=42.5,
                    temp_c=34,
                    smart_status="PASSED",
                ),
            ]
        )
        if self.mode == "live":
            # The sandbox figures must never pass for measurements of a real box.
            self.hardware = self._waiting_hardware()
        self.apps: dict[str, AppRuntimeState] = {
            "nextcloud": AppRuntimeState(
                id="nextcloud",
                enabled=False,
                status=AppStatus.STOPPED,
                version=self.manifests["nextcloud"].version,
                extra={
                    "files_gb": 18.4,
                    "photos_synced": 1420,
                    "explorer_path": r"\\bastion.local\Ficheiros",
                },
            ),
            "adguard": AppRuntimeState(
                id="adguard",
                enabled=False,
                status=AppStatus.STOPPED,
                version=self.manifests["adguard"].version,
                extra={
                    "queries_today": 14820,
                    "blocked_today": 2914,
                    "paused_until": None,
                    "allowed_domains": [],
                },
            ),
            "vaultwarden": AppRuntimeState(
                id="vaultwarden",
                enabled=False,
                status=AppStatus.STOPPED,
                version=self.manifests["vaultwarden"].version,
            ),
            "uptime-kuma": AppRuntimeState(
                id="uptime-kuma",
                enabled=False,
                status=AppStatus.STOPPED,
                version=self.manifests["uptime-kuma"].version,
            ),
            "syncthing": AppRuntimeState(
                id="syncthing",
                enabled=False,
                status=AppStatus.STOPPED,
                version=self.manifests["syncthing"].version,
            ),
            "actual-budget": AppRuntimeState(
                id="actual-budget",
                enabled=False,
                status=AppStatus.STOPPED,
                version=self.manifests["actual-budget"].version,
            ),
        }
        if self.mode == "live":
            for runtime in self.apps.values():
                runtime.extra = self._config_extra(runtime.extra)
        else:
            for app_id, size in SANDBOX_APP_MIB.items():
                self.apps[app_id].disk_bytes = size * 1024**2
        self.backup = self._no_backups()
        self._sandbox_backup_damaged = False
        self._sandbox_restored: set[str] = set()
        self._load_results()
        self._recalculate_resources()

    def _no_backups(self) -> BackupState:
        if self.mode == "live":
            return BackupState()
        return BackupState(automatic=False, retention=USUAL_RETENTION)

    def _load_results(self) -> None:
        """The jobs already in the audit log, which is where their results are kept."""
        self._results: dict[str, dict[str, tuple[datetime, str]]] = {}
        for action, outcomes in JOB_OUTCOMES.items():
            results = self._results[action] = {}
            for event in self.audit.events_for(action):
                outcome = str(event.details.get("outcome"))
                if outcome not in outcomes:
                    continue
                try:
                    finished_at = datetime.fromisoformat(str(event.details.get("finished_at")))
                except ValueError:
                    continue  # an edited entry: the verifier reports it, the core still starts
                results[str(event.details.get("proposal_id"))] = (
                    self._aware(finished_at),
                    outcome,
                )

    @staticmethod
    def _aware(moment: datetime) -> datetime:
        """The dates in the database are not signed: one without a zone must still compare."""
        return moment if moment.tzinfo else moment.replace(tzinfo=UTC)

    def _record_result(self, proposal: ActionProposal, outcome: str, *, actor: str) -> None:
        finished_at = self._aware(proposal.resolved_at or datetime.now(UTC))
        pt, en = JOB_OUTCOMES[proposal.action][outcome]
        scheduled = proposal.id.startswith(SCHEDULED_PREFIX)
        when_pt, when_en = (" (agendada)", " (scheduled)") if scheduled else ("", "")
        self.audit.record(
            actor=actor,
            action=proposal.action,
            tier=proposal.tier,
            status=proposal.status.value,
            summary_pt=f"{proposal.title_pt}{when_pt}: {pt}",
            summary_en=f"{proposal.title_en}{when_en}: {en}",
            details={
                "proposal_id": proposal.id,
                "outcome": outcome,
                "finished_at": finished_at.isoformat(),
                **({"params": proposal.params} if proposal.params else {}),
            },
        )
        self._results[proposal.action][proposal.id] = (finished_at, outcome)

    @_one_at_a_time
    def sync_results(self) -> None:
        """Audit the backups and checks that bastion-agent finished, once each; show the last."""
        unfinished: set[str] = set()
        for queued in self.store.load_proposals().values():
            results = self._results.get(queued.action)
            if results is None or queued.id in results:
                continue
            if queued.status in (ActionStatus.APPROVED, ActionStatus.RUNNING):
                unfinished.add(queued.action)
            if queued.status not in (ActionStatus.EXECUTED, ActionStatus.FAILED):
                continue
            proposal, signed = self.store.load_signed_proposal(queued.id)
            if proposal is None or not signed:
                continue  # not what the agent wrote
            outcome = "ok"
            if proposal.status == ActionStatus.FAILED:
                outcome = str(proposal.result_message).partition(":")[0]
                if outcome not in JOB_OUTCOMES[proposal.action] or outcome == "ok":
                    outcome = "error"
            elif (
                proposal.action == "backup.restore"
                and proposal.params
                and not str(proposal.result_message).startswith("ok:")
            ):
                # An agent up to 1.15.0 does not read which one was asked for: it did the newest.
                outcome = "error"
            try:
                self._record_result(proposal, outcome, actor="bastion-agent")
            except sqlite3.Error as exc:
                # The next time, then: a full disk is no reason not to say how the box is.
                logger.warning("The result of %s could not be recorded: %s", proposal.id, exc)
        self.backup.verify_running = "backup.verify" in unfinished
        self.backup.running = "backup.run_now" in unfinished
        self.backup.restoring = "backup.restore" in unfinished
        # The last one recorded, not the latest date: after one made with a wrong clock, that
        # would hide every later result, even a damaged one.
        backups, checks = self._results["backup.run_now"], self._results["backup.verify"]
        restores = self._results["backup.restore"]
        if restores and (self.mode == "live" or self.backup.snapshots_count):
            at, outcome = next(reversed(restores.values()))
            self.backup.last_restore = RestoreRun(finished_at=at, outcome=outcome)
        # A factory reset of the sandbox leaves nothing that an old result could speak for.
        if backups and (self.mode == "live" or self.backup.target != BackupTarget.NONE):
            job, (at, outcome) = next(reversed(backups.items()))
            self.backup.last_run = BackupRun(
                finished_at=at, outcome=outcome, scheduled=job.startswith(SCHEDULED_PREFIX)
            )
        if checks and (self.mode == "live" or self.backup.snapshots_count):
            at, outcome = next(reversed(checks.values()))
            self.backup.last_verified_at = at
            self.backup.last_verify_status = outcome if outcome in ("ok", "damaged") else "error"
            self.backup.verify_history = [
                VerifyRecord(
                    finished_at=at, outcome=outcome, scheduled=check.startswith(SCHEDULED_PREFIX)
                )
                for check, (at, outcome) in islice(reversed(checks.items()), VERIFY_HISTORY)
            ]
        self.backup.overdue = self._overdue(self.backup.last_snapshot_at)

    def _overdue(self, last: datetime | None) -> bool:
        if last is None:
            return False  # there is none, which is another matter
        age = datetime.now(UTC) - self._aware(last)
        # A date that is still to come was made with a wrong clock: nobody knows how old it is.
        return not timedelta(days=-1) <= age <= BACKUP_MAX_AGE

    @staticmethod
    def _waiting_hardware() -> HardwareSnapshot:
        """Neutral hardware for a live box whose agent has not reported yet."""
        return HardwareSnapshot(
            profile="Waiting for the first agent snapshot",
            ram_total_mb=0,
            ram_used_mb=0,
            ollama_model="",
            disks=[],
        )

    @staticmethod
    def _config_extra(extra: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in extra.items() if k in CONFIG_EXTRA_KEYS}

    def _persist_state(self) -> None:
        payload = {
            "box_fingerprint": self._box_fingerprint,
            "recovery_kits": self._kits.dump(),
            "box_name": self.box_name,
            "language": self.language.value,
            "paired": self.paired,
            "wizard_completed": self.wizard_completed,
            "emergency_kit_printed": self.emergency_kit_printed,
            "paired_devices": [d.model_dump(mode="json") for d in self.paired_devices],
            "apps": {k: v.model_dump(mode="json") for k, v in self.apps.items()},
            "backup": self.backup.model_dump(mode="json"),
        }
        self.store.save_kv("appliance_state", payload)

    @contextmanager
    def _all_or_nothing(self) -> Iterator[None]:
        """A change of the box, its place in the queue and its audit entry: all of them or none.

        Without this, a full disk left the memory with an owner that a restart would undo, or an
        owner that no audit entry told about. The checks come before, so their refusals are kept.
        """
        with self._engine_lock:
            before = {name: copy.deepcopy(getattr(self, name)) for name in CHANGED_TOGETHER}
            try:
                with self.audit.together():
                    yield
            except BaseException:
                vars(self).update(before)
                raise

    def _load_persisted_state(self) -> None:
        saved = self.store.load_kv("appliance_state")
        if not saved:
            return
        self._box_fingerprint = str(saved.get("box_fingerprint", self._box_fingerprint))
        self._kits = Kits(self.identity.public_key, saved.get("recovery_kits"))
        self.box_name = str(saved.get("box_name", self.box_name))
        self.language = Language(str(saved.get("language", self.language.value)))
        self.paired = bool(saved.get("paired", False))
        self.wizard_completed = bool(saved.get("wizard_completed", False))
        self.emergency_kit_printed = bool(saved.get("emergency_kit_printed", False))
        self.paired_devices = [
            PairedDevice.model_validate(d) for d in saved.get("paired_devices", [])
        ]
        if len(self.paired_devices) == 1:
            self._kits.made_before_names(self.paired_devices[0].device_id)
        for app_id, raw_app in saved.get("apps", {}).items():
            if app_id in self.apps:
                self.apps[app_id] = AppRuntimeState.model_validate(raw_app)
        chosen = None
        if "backup" in saved:
            self.backup = BackupState.model_validate(
                {
                    "automatic": self.backup.automatic,
                    "retention": self.backup.retention,
                    **saved["backup"],
                }
            )
            if self.wizard_completed and "last_target" not in saved["backup"]:
                chosen = self._chosen_target()
                self.backup.target = chosen or self.backup.target
        self._recalculate_resources()
        if chosen or "recovery_key_hash" in saved:
            self._persist_state()  # without it: that key crossed the network in the clear

    def _chosen_target(self) -> BackupTarget | None:
        """Where the owner last asked for the backups to go, from the audit log.

        Up to 1.10.1, a live box forgot it: it kept the place the last one had gone to instead.
        """
        events = self.audit.events_for("wizard.complete")
        events += self.audit.events_for("backup.change_target")
        done = [event for event in events if event.status == "executed"]
        if not done:
            return None
        details = max(done, key=lambda event: event.seq).details
        params = details.get("params")
        choice = params.get("target", "usb") if isinstance(params, dict) else None
        try:
            return BackupTarget(details.get("backup_target", choice))
        except ValueError:
            return None  # an edited entry

    def reset_sandbox(self) -> ApplianceState:
        if self.mode != "sandbox":
            raise GuardrailError("Sandbox reset is disabled in live mode")
        self.store.clear_all()
        self._last_period = None
        self.audit = AuditLog(store=self.store)
        self._proposals = {}
        self._heal_history = {app_id: [] for app_id in self.manifests}
        self._pair_failures = []
        self._invitation = None
        self._init_defaults()
        return self.get_state()

    def _overlay_live_snapshot(self) -> bool:
        """Apply the agent snapshot; True only when it carried valid hardware readings."""
        self._agent_report = AgentReport()
        if self.mode != "live":
            return False
        self.backup.automatic = None
        self.backup.retention, self.backup.retention_damaged = None, False
        if not self.snapshot_path.is_file():
            return False
        try:
            snap = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            # ValueError covers invalid JSON and bytes that are not UTF-8.
            return False
        if not isinstance(snap, dict):
            return False
        self._agent_report = AgentReport.read(snap)
        received = False
        if isinstance(snap.get("hardware"), dict):
            try:
                self.hardware = HardwareSnapshot.model_validate(snap["hardware"])
                received = True
            except ValidationError:
                pass
        if isinstance(snap.get("apps"), dict):
            for app_id, raw_app in snap["apps"].items():
                if app_id in self.apps:
                    try:
                        self.apps[app_id] = AppRuntimeState.model_validate(raw_app)
                    except ValidationError:
                        continue
        if isinstance(snap.get("backup"), dict):
            try:
                done = BackupState.model_validate(snap["backup"])
                # Only what the backup script reports. Where the next one goes is not up to it.
                for name in BACKUP_REPORT:
                    setattr(self.backup, name, getattr(done, name))
                self.backup.last_target = done.target
            except ValidationError:
                pass
        if isinstance(snap.get("automatic_backups"), bool):
            self.backup.automatic = snap["automatic_backups"]
        if "backup_policy" in snap:
            try:
                self.backup.retention = Retention.model_validate(snap["backup_policy"])
            except ValidationError:
                self.backup.retention_damaged = True
        return received

    def _recalculate_resources(self) -> None:
        if self.mode == "live":
            return
        ram = BASE_OS_RAM_MB
        cpu = 3.2
        for app_id, runtime in self.apps.items():
            manifest = self.manifests[app_id]
            if runtime.enabled and runtime.status == AppStatus.RUNNING:
                runtime.ram_mb = manifest.ram_idle_mb
                ram += manifest.ram_idle_mb
                cpu += 2.5 if app_id == "nextcloud" else 0.8
            else:
                runtime.ram_mb = 0
        if self.hardware.ollama_loaded:
            ram += OLLAMA_ACTIVE_RAM_MB
            cpu += 42.0
        total = self.hardware.ram_total_mb
        self.hardware.ram_used_mb = ram if total is None else min(ram, total)
        self.hardware.cpu_percent = round(min(cpu, 99.0), 1)

    @_one_at_a_time
    def get_state(self) -> ApplianceState:
        received = self._overlay_live_snapshot()
        self.sync_results()
        self._recalculate_resources()
        # Reload latest proposal statuses in case bastion-agent resolved live jobs
        self._proposals = self.store.load_proposals()
        self._drop_late_joins()
        dropped = self._drop_oldest_waiting()  # from before there was a limit
        if dropped:
            self.audit.record(
                actor="core",
                action="proposals.dropped",
                tier=ActionTier.YELLOW,
                status="executed",
                summary_pt=f"Pedidos a mais retirados, os mais antigos: {dropped}.",
                summary_en=f"Requests over the limit dropped, the oldest ones: {dropped}.",
                details={"dropped": dropped},
            )
        pending = [p for p in self._proposals.values() if p.status == ActionStatus.PENDING]
        hardware, apps = self.hardware, self.apps
        if self.mode == "sandbox":
            telemetry = "sandbox"
        elif received:
            telemetry = "live"
        else:
            # No readable snapshot: hide readings, including ones persisted by older versions
            # or left over from a snapshot that has since disappeared.
            telemetry = "waiting"
            hardware = self._waiting_hardware()
            apps = {
                app_id: runtime.model_copy(
                    update={
                        "ram_mb": 0,
                        "disk_bytes": None,
                        "extra": self._config_extra(runtime.extra),
                    }
                )
                for app_id, runtime in self.apps.items()
            }
        state = ApplianceState(
            mode=self.mode,
            telemetry=telemetry,
            box_name=self.box_name,
            box_fingerprint=self._box_fingerprint,
            language=self.language,
            paired=self.paired,
            wizard_completed=self.wizard_completed,
            emergency_kit_printed=self.emergency_kit_printed,
            recovery_kit=self._last_kit_id(),
            recovery_kit_saved=bool(self._kits.last and self._kits.last.saved),
            paired_devices=list(self.paired_devices),
            hardware=hardware,
            apps=apps,
            # A copy: the next request changes this one while the answer to this is still written.
            backup=self.backup.model_copy(deep=True),
            pending_actions=pending,
        )
        state.alerts = evaluate(
            state,
            now=datetime.now(UTC),
            collected_at=self._agent_report.collected_at,
            working=any(p.status == ActionStatus.RUNNING for p in self._proposals.values()),
        )
        return state

    @_one_at_a_time
    def reading(self) -> tuple[ApplianceState, AgentReport]:
        """The state, with what the same snapshot says about the agent."""
        return self.get_state(), self._agent_report

    @_one_at_a_time
    def record_sample(self, now: datetime | None = None) -> None:
        """Keep the first good reading of each five minutes."""
        now = now or datetime.now(UTC)
        if history.period(now) == self._last_period:
            return
        sample = history.take(*self.reading(), now=now)
        if sample is None or history.period(sample.at) == self._last_period:
            return
        period = history.period(sample.at)
        self.store.save_sample(
            period % history.PLACES,
            int(sample.at.timestamp()),
            self.mode,
            (sample.cpu_percent, sample.ram_percent, sample.disk_percent),
        )
        self._last_period = period

    def metrics_history(self, hours: int) -> history.MetricsHistory:
        now = datetime.now(UTC)
        until = int(now.timestamp())
        rows = self.store.load_samples(self.mode, after=until - hours * 3600, until=until)
        return history.report(rows, hours=hours, now=now)

    def app_logs(
        self,
        service: ServiceId,
        *,
        nonce: str,
        device_public_key: str | None,
        signature: str | None,
    ) -> AppLogs:
        """The last lines of an app, for a paired computer.

        Unlike the other readings this is free text, which may name people and their files. A
        refusal is not audited: it changes nothing, and would let anyone fill the audit log.
        """
        if self.mode != "live":
            return AppLogs(service=service, status="sandbox")
        self.require_reader(
            logs_signing_message(self.identity.public_key, service, nonce),
            nonce=nonce,
            device_public_key=device_public_key,
            signature=signature,
            what="read the logs",
        )
        return read_logs(self.logs_path, service)

    def require_reader(
        self,
        message: bytes,
        *,
        nonce: str,
        device_public_key: str | None,
        signature: str | None,
        what: str,
    ) -> PairedDevice | None:
        """The paired computer that signed a request to read, or None in the sandbox, which asks
        for no signature. A refusal is not audited, or anyone could fill the audit log."""
        if self.mode != "live" and signature is None:
            return None
        with self._engine_lock:
            devices = list(self.paired_devices)
        reader = next((d for d in devices if d.public_key == device_public_key), None)
        good = reader and re.fullmatch(r"[0-9a-f]{32}", nonce)
        if not good or not verify_ed25519(device_public_key, message, signature):
            raise SignatureError(f"Only a paired computer can {what}")
        return reader

    def devices(
        self, *, nonce: str, device_public_key: str | None, signature: str | None
    ) -> DevicesReport:
        reader = self.require_reader(
            devices_signing_message(self.identity.public_key, nonce),
            nonce=nonce,
            device_public_key=device_public_key,
            signature=signature,
            what="list the paired computers",
        )
        with self._engine_lock:
            return DevicesReport(
                devices=[
                    DeviceSummary(
                        id=device.device_id,
                        label=device.device_name,
                        fingerprint=short_fingerprint(device),
                        paired_at=device.paired_at,
                        current=reader is not None and device.device_id == reader.device_id,
                        added_by=device.added_by,
                    )
                    for device in self.paired_devices
                ]
            )

    def stored_backups(
        self, *, nonce: str, device_public_key: str | None, signature: str | None
    ) -> StoredBackups:
        """The backups that there are, for a paired computer."""
        self.require_reader(
            backups_signing_message(self.identity.public_key, nonce),
            nonce=nonce,
            device_public_key=device_public_key,
            signature=signature,
            what="list the backups",
        )
        if self.mode == "live":
            return read_backups(self.backups_path, self.get_state().backup)
        return self._sandbox_backups()

    @_one_at_a_time
    def _sandbox_backups(self) -> StoredBackups:
        apps = [app_id for app_id, app in self.apps.items() if app.enabled]
        return sandbox_backups(self.backup, apps, self._sandbox_restored, now=datetime.now(UTC))

    def audit_export(
        self, fmt: str, *, nonce: str, device_public_key: str | None, signature: str | None
    ) -> tuple[AuditVerification, list[dict[str, Any]]]:
        """Who asks is checked before the whole chain is read."""
        self.require_reader(
            audit_export_signing_message(self.identity.public_key, fmt, nonce),
            nonce=nonce,
            device_public_key=device_public_key,
            signature=signature,
            what="export the audit log",
        )
        return self.audit.export_persisted()

    @_one_at_a_time
    def invite(
        self, *, nonce: str, device_public_key: str | None, signature: str | None
    ) -> InviteResponse:
        """A code for one more computer. It takes the place of the one before, if any."""
        host = self.require_reader(
            invite_signing_message(self.identity.public_key, nonce),
            nonce=nonce,
            device_public_key=device_public_key,
            signature=signature,
            what="invite another",
        )
        if not self.wizard_completed:
            raise GuardrailError("The initial setup is not completed")
        self._require_room()
        code, invitation = Invitation.issue(
            self.identity.public_key, host.device_id if host else None
        )
        self.audit.record(
            actor="human",
            action="device.invite",
            tier=ActionTier.YELLOW,
            status="executed",
            summary_pt="Codigo criado para emparelhar mais um computador.",
            summary_en="Code made to pair one more computer.",
            details=signed_by(host),
        )
        self._invitation = invitation
        return InviteResponse(code=code, seconds=LIFETIME)

    def _require_room(self) -> None:
        if len(self.paired_devices) >= MAX_DEVICES:
            raise GuardrailError(f"A box takes {MAX_DEVICES} computers: revoke one first")

    def _open_invitation(self) -> Invitation | None:
        """The one in use. It goes with whoever made it: revoked, replaced or reset."""
        here = self._invitation
        if here and (
            here.expired
            or not self.wizard_completed
            or here.invited_by not in {None, *(d.device_id for d in self.paired_devices)}
        ):
            self._invitation = None
        return self._invitation

    @_one_at_a_time
    def join(self, req: JoinRequest) -> JoinResponse:
        """Whoever has the code may ask for access. Each side shows the other that it knows it."""
        invitation = self._open_invitation()
        if invitation is None or invitation.proposal_id:
            raise GuardrailError("This code does not work: ask for a new one")
        said = {
            "box_public_key": self.identity.public_key,
            "nonce": req.nonce,
            "device_public_key": req.device_public_key,
            "device_name": req.device_name,
        }
        if not hmac.compare_digest(req.proof, join_proof(invitation.key, "client", **said)):
            invitation.failures += 1
            if invitation.failures >= MAX_FAILURES:
                self._invitation = None
            self.audit.record(
                actor="unauthenticated",
                action="device.join",
                tier=ActionTier.RED,
                status="blocked",
                summary_pt="Pedido de acesso bloqueado: codigo incorreto.",
                summary_en="Request for access blocked: wrong code.",
            )
            raise GuardrailError("This code does not work: ask for a new one")
        if self.mode == "live" and not ED25519_PUB_RE.fullmatch(req.device_public_key):
            raise GuardrailError("Live mode requires a valid ed25519:<64-hex> public key")
        if not req.device_name.isprintable():  # it could turn around what the owner reads
            raise GuardrailError("The name of the computer has characters that do not show")
        self._require_new_key(req.device_public_key)
        device = self._new_device(req.device_name, req.device_public_key)
        # All that the owner compares and signs. The full key, so that it is the one that gets in.
        params = {
            "device_name": device.device_name,
            "fingerprint": short_fingerprint(device),
            "public_key": device.public_key,
        }
        problem = params_problem(params)
        if problem:
            raise GuardrailError(problem)
        proposal = self._queue("device.add", params, source="new_device")
        invitation.spend(proposal.id)
        return JoinResponse(
            proposal_id=proposal.id,
            fingerprint=short_fingerprint(device),
            seconds=LIFETIME,
            box_proof=join_proof(invitation.key, "box", **said),
        )

    def _require_new_key(self, public_key: str) -> None:
        # The same 32 bytes can be written in upper and lower case.
        if any(d.public_key.lower() == public_key.lower() for d in self.paired_devices):
            raise GuardrailError("This computer is already paired")

    def _require_join(self, proposal: ActionProposal) -> None:
        invitation = self._open_invitation()
        if invitation is None or invitation.proposal_id != proposal.id:
            raise GuardrailError("This request is no longer valid: ask for a new code")
        self._require_room()
        self._require_new_key(proposal.params["public_key"])

    def _drop_late_joins(self) -> None:
        """A request whose invitation is gone, also by a restart, cannot be approved any more."""
        invitation = self._open_invitation()
        alive = invitation.proposal_id if invitation else None
        for proposal in self._proposals.values():
            late = proposal.action == "device.add" and proposal.id != alive
            if not late or proposal.status != ActionStatus.PENDING:
                continue
            proposal.status = ActionStatus.REJECTED
            proposal.resolved_at = datetime.now(UTC)
            proposal.result_message = "No longer valid"
            self.store.upsert_action(proposal)
            self.audit.record(
                actor="core",
                action=proposal.action,
                tier=proposal.tier,
                status="rejected",
                summary_pt="Pedido de acesso de um computador novo cancelado: ja nao e valido.",
                summary_en="Request for access of a new computer cancelled: no longer valid.",
                details={"proposal_id": proposal.id},
            )

    def _require_revocable(self, params: dict[str, Any], *, signer: str | None = None) -> None:
        """Whoever revokes keeps the access, so there is always one computer that works.

        `fingerprint` is what the owner compares with the list. The desktop sends it, and then it
        is part of what is signed; a proposal made before it existed only has the id.
        """
        device = next(
            (d for d in self.paired_devices if d.device_id == params.get("device_id")), None
        )
        if device is None or not set(params) <= {"device_id", "fingerprint"}:
            raise GuardrailError("Paired device not found")
        if params.get("fingerprint", short_fingerprint(device)) != short_fingerprint(device):
            raise GuardrailError("The fingerprint is not that of the paired device")
        if len(self.paired_devices) < 2:
            raise GuardrailError("The only paired computer cannot be revoked")
        if signer is not None and signer == device.public_key:
            raise GuardrailError("A computer cannot revoke its own access")

    def _forget_samples(self) -> None:
        self.store.clear_samples()
        self._last_period = None

    def diagnostics(self) -> Diagnostics:
        state, agent = self.reading()
        # Walking the whole chain takes a while: the rest of the box does not wait for it.
        audit = self.audit.verify_persisted()
        return build(core_version=__version__, state=state, audit=audit, agent=agent)

    def _proof(self, role: str, req: WizardPairRequest) -> str:
        if self._pairing_key is None:  # made once: it is slow on purpose
            self._pairing_key = pairing_key(self._pairing_code, self.identity.public_key)
        return pairing_proof(
            self._pairing_key,
            role,
            box_public_key=self.identity.public_key,
            device_public_key=req.device_public_key,
            nonce=req.nonce,
            device_name=req.device_name,
            box_name=req.box_name,
            language=req.language.value,
        )

    @_one_at_a_time
    def pair_device(self, req: WizardPairRequest) -> WizardPairResponse:
        """Pair the first device, or let a paired one check the box again with the code.

        The second case is for a desktop that has not kept the key of this box yet, and for one
        that was closed before the setup ended.
        """
        known = next(
            (d for d in self.paired_devices if d.public_key == req.device_public_key), None
        )
        if (self.paired or self.wizard_completed) and known is None:
            raise GuardrailError("Appliance pairing is locked after initial device pairing")
        now = datetime.now(UTC)
        cutoff = now - timedelta(minutes=5)
        self._pair_failures = [t for t in self._pair_failures if t >= cutoff]
        if len(self._pair_failures) >= 5:
            raise GuardrailError("Too many failed pairing attempts; wait 5 minutes")
        if not hmac.compare_digest(req.proof, self._proof("client", req)):
            self._pair_failures.append(now)
            self.audit.record(
                actor="unauthenticated",
                action="wizard.pair",
                tier=ActionTier.RED,
                status="rejected",
                summary_pt="Tentativa de emparelhamento com codigo incorreto bloqueada.",
                summary_en="Pairing attempt with invalid factory code blocked.",
            )
            raise GuardrailError("Invalid factory pairing code")

        if self.mode == "live" and not ED25519_PUB_RE.fullmatch(req.device_public_key):
            raise GuardrailError("Live mode requires a valid ed25519:<64-hex> public key")
        if known and self.wizard_completed:
            self.audit.record(
                actor=known.device_name,
                action="wizard.link",
                tier=ActionTier.YELLOW,
                status="executed",
                summary_pt=f"Computador '{known.device_name}' confirmou a identidade da caixa.",
                summary_en=f"Computer '{known.device_name}' confirmed the identity of the box.",
                details={"device_id": known.device_id},
            )
            return WizardPairResponse(
                paired=True,
                device=known,
                box_fingerprint=self._box_fingerprint,
                recovery_key=None,
                box_proof=self._proof("box", req),
            )
        device = known or self._new_device(req.device_name, req.device_public_key)
        with self._all_or_nothing():
            if not known:
                self.paired_devices.append(device)
            self.box_name = req.box_name
            self.language = req.language
            self.paired = True

            self._kits.clear()
            recovery_key = self._kits.issue(device.device_id)
            self._persist_state()

            self.audit.record(
                actor=device.device_name,
                action="wizard.pair",
                tier=ActionTier.RED,
                status="executed",
                summary_pt=f"Computador '{device.device_name}' emparelhado com biometria.",
                summary_en=f"Computer '{device.device_name}' paired with OS biometrics.",
                details={"device_id": device.device_id, "key_fp": device.public_key_fingerprint},
            )
        return WizardPairResponse(
            paired=True,
            device=device,
            box_fingerprint=self._box_fingerprint,
            recovery_key=recovery_key,
            box_proof=self._proof("box", req),
        )

    @staticmethod
    def _new_device(name: str, public_key: str) -> PairedDevice:
        return PairedDevice(
            device_id=f"dev-{secrets.token_hex(4)}",
            device_name=name,
            public_key_fingerprint=hashlib.sha256(public_key.encode()).hexdigest()[:16].upper(),
            public_key=public_key,
            biometric_bound=True,
            paired_at=datetime.now(UTC),
        )

    @_one_at_a_time
    def claim_with_kit(self, req: RecoveryClaimRequest) -> RecoveryClaimResponse:
        """Hand the box over to the computer that the Emergency Kit signs for.

        It takes the place of the ones before, which may have been stolen. The Kit works until
        the new one is saved, so an interruption here does not lock the owner out.
        """
        claim = recovery_claim_message(
            box_public_key=self.identity.public_key,
            nonce=req.nonce,
            device_public_key=req.device_public_key,
            device_name=req.device_name,
        )
        usable = self.wizard_completed and (
            self.mode != "live" or ED25519_PUB_RE.fullmatch(req.device_public_key)
        )
        kit = self._kits.signer_of(claim, req.nonce, req.signature) if usable else None
        if kit is None:
            self.audit.record(
                actor="unauthenticated",
                action="recovery.claim",
                tier=ActionTier.RED,
                status="blocked",
                summary_pt="Recuperacao bloqueada: o Kit de Emergencia nao abre esta caixa.",
                summary_en="Recovery blocked: the Emergency Kit does not open this box.",
            )
            raise GuardrailError("This Emergency Kit does not open the box")

        replaced = [device.device_id for device in self.paired_devices]
        device = self._new_device(req.device_name, req.device_public_key)
        with self._all_or_nothing():
            self._kits.use(kit, req.nonce)
            self.paired_devices = [device]
            self.paired = True
            recovery_key = self._kits.issue(device.device_id)
            self._persist_state()
            self.audit.record(
                actor=device.device_name,
                action="recovery.claim",
                tier=ActionTier.RED,
                status="executed",
                summary_pt=f"Caixa recuperada com o Kit de Emergencia por '{device.device_name}'.",
                summary_en=f"Box recovered with the Emergency Kit by '{device.device_name}'.",
                details={
                    "device_id": device.device_id,
                    "key_fp": device.public_key_fingerprint,
                    "replaced": replaced,
                },
            )
        return RecoveryClaimResponse(
            device=device,
            recovery_key=recovery_key,
            recovery_kit=self._last_kit_id() or "",
            box_proof=recovery_box_proof(bytes.fromhex(kit.proof_key), claim),
        )

    def _last_kit_id(self) -> str | None:
        kit = self._kits.last
        return kit.id if kit else None

    def _require_kit_step(self, step: str, req: DeviceSignature) -> PairedDevice | None:
        if not self.wizard_completed:
            raise GuardrailError("The initial setup is not completed")
        return self._require_device_signature(
            recovery_step_message(self.identity.public_key, step, self._last_kit_id()),
            device_public_key=req.device_public_key,
            signature=req.signature,
            action=f"recovery.{step}",
            what_pt="Kit de Emergencia bloqueado",
            what_en="Emergency Kit blocked",
            details={},
        )

    def _record_kit(
        self, step: str, signer: PairedDevice | None, summary_pt: str, summary_en: str
    ) -> None:
        self._persist_state()
        self.audit.record(
            actor="human",
            action=f"recovery.{step}",
            tier=ActionTier.RED,
            status="executed",
            summary_pt=summary_pt,
            summary_en=summary_en,
            details={"kit": self._last_kit_id(), **signed_by(signer)},
        )

    @_one_at_a_time
    def renew_kit(self, req: DeviceSignature) -> NewKit:
        signer = self._require_kit_step("renew", req)
        with self._all_or_nothing():
            recovery_key = self._kits.issue(signer.device_id if signer else None)
            self._record_kit(
                "renew", signer, "Novo Kit de Emergencia criado.", "New Emergency Kit made."
            )
        return NewKit(recovery_key=recovery_key, recovery_kit=self._last_kit_id() or "")

    @_one_at_a_time
    def confirm_kit(self, req: DeviceSignature) -> ApplianceState:
        signer = self._require_kit_step("confirm", req)
        if not self._kits.last:
            raise GuardrailError("There is no Emergency Kit to confirm")
        with self._all_or_nothing():
            self._kits.save()
            self.emergency_kit_printed = True
            self._record_kit(
                "confirm",
                signer,
                "Kit de Emergencia guardado: os anteriores deixaram de servir.",
                "Emergency Kit saved: the ones before stopped working.",
            )
        return self.get_state()

    def _require_device_signature(
        self,
        *messages: bytes,
        device_public_key: str | None,
        signature: str | None,
        action: str,
        what_pt: str,
        what_en: str,
        details: dict[str, Any],
    ) -> PairedDevice | None:
        """Which paired device signed. Refuse and audit what none did. Any one message will do.

        The sandbox has no secrets and its browser demo cannot sign, so there a signature is
        only checked when one is sent.
        """
        if self.mode != "live" and signature is None:
            return None
        signer = next((d for d in self.paired_devices if d.public_key == device_public_key), None)
        if (
            signer
            and ED25519_PUB_RE.fullmatch(signer.public_key)
            and any(verify_ed25519(signer.public_key, message, signature) for message in messages)
        ):
            return signer
        self.audit.record(
            actor="unauthenticated",
            action=action,
            tier=ActionTier.RED,
            status="blocked",
            summary_pt=f"{what_pt}: assinatura Ed25519 invalida ou em falta.",
            summary_en=f"{what_en}: invalid or missing Ed25519 device signature.",
            details=details,
        )
        raise SignatureError("Invalid or missing Ed25519 device signature")

    @_one_at_a_time
    def complete_wizard(self, req: WizardCompleteRequest) -> ApplianceState:
        if not self.paired:
            raise GuardrailError("Appliance must be paired before completing wizard")
        if self.wizard_completed:
            raise GuardrailError("Initial setup is already completed")
        signer = next(
            (d for d in self.paired_devices if d.public_key == req.device_public_key), None
        )
        self._require_device_signature(
            wizard_signing_message(
                box_public_key=self.identity.public_key,
                device_id=signer.device_id if signer else "",
                enable_apps=req.enable_apps,
                backup_target=req.backup_target.value,
                emergency_kit_printed=req.emergency_kit_printed,
            ),
            device_public_key=req.device_public_key,
            signature=req.signature,
            action="wizard.complete",
            what_pt="Fim da configuracao bloqueado",
            what_en="End of the setup blocked",
            details={},
        )
        if not set(req.enable_apps) <= self.manifests.keys():
            raise GuardrailError("Unknown certified app in the setup")
        if req.backup_target == BackupTarget.CLOUD:
            raise GuardrailError(NO_CLOUD)
        with self._all_or_nothing():
            self._apply_setup(req)
        return self.get_state()

    def _apply_setup(self, req: WizardCompleteRequest) -> None:
        for app_id in self.manifests:
            enable = app_id in req.enable_apps
            if self.mode == "live" and enable:
                prop = self.propose_action(
                    action="app.enable",
                    params={"app_id": app_id},
                    source="internal:wizard",
                )
                self.approve_action(prop.id, from_wizard=True)
            else:
                self.apps[app_id].enabled = enable
                self.apps[app_id].status = AppStatus.RUNNING if enable else AppStatus.STOPPED

        self.backup.target = req.backup_target
        if self.mode == "sandbox" and req.backup_target == BackupTarget.USB:
            self._sandbox_drive(connected=True)
        self.emergency_kit_printed = req.emergency_kit_printed
        if req.emergency_kit_printed:
            self._kits.save()
        self.wizard_completed = True
        self._recalculate_resources()
        self._persist_state()

        self.audit.record(
            actor="wizard",
            action="wizard.complete",
            tier=ActionTier.YELLOW,
            status="executed",
            summary_pt="Configuracao inicial concluida com sucesso.",
            summary_en="Initial appliance setup completed successfully.",
            details={"apps": req.enable_apps, "backup_target": req.backup_target.value},
        )

    def propose_action(
        self,
        *,
        action: str,
        params: dict[str, Any] | None = None,
        source: str = "user",
        reason_pt: str | None = None,
        reason_en: str | None = None,
    ) -> ActionProposal:
        if action not in ACTION_CATALOG:
            self.audit.record(
                actor=source,
                action=action,
                tier=ActionTier.RED,
                status="blocked",
                summary_pt=f"Acao fora do catalogo fechado bloqueada: {action}",
                summary_en=f"Blocked action outside closed catalog: {action}",
            )
            raise GuardrailError(f"Action '{action}' is not in the closed certified catalog")
        if action in WATCHDOG_ACTIONS and source != WATCHDOG_SOURCE:
            self.audit.record(
                actor=source,
                action=action,
                tier=ActionTier.RED,
                status="blocked",
                summary_pt=f"Acao reservada ao vigilante interno bloqueada: {action}",
                summary_en=f"Blocked action reserved for the internal watchdog: {action}",
            )
            raise GuardrailError(f"Action '{action}' is reserved for the internal watchdog")
        if action in RESERVED_ACTIONS - WATCHDOG_ACTIONS:
            raise GuardrailError(f"Action '{action}' cannot be asked for by name")
        problem = params_problem(params or {})
        if problem:
            raise GuardrailError(problem)
        params = self._backup_params(action, params or {})
        if action == "device.revoke":
            self._require_revocable(params)
        if action == "shield.pause":
            pause_minutes(params)
        return self._queue(
            action, params, source=source, reason_pt=reason_pt, reason_en=reason_en
        )

    def _queue(
        self,
        action: str,
        params: dict[str, Any],
        *,
        source: str,
        reason_pt: str | None = None,
        reason_en: str | None = None,
    ) -> ActionProposal:
        tier, title_pt, title_en = catalogued(action, params)
        proposal = ActionProposal(
            id=f"act-{secrets.token_hex(5)}",
            action=action,
            tier=tier,
            params=params,
            source=source,
            title_pt=title_pt,
            title_en=title_en,
            reason_pt=reason_pt or title_pt,
            reason_en=reason_en or title_en,
            created_at=datetime.now(UTC),
        )
        self._proposals[proposal.id] = proposal
        self.store.upsert_action(proposal)

        if tier == ActionTier.GREEN:
            with self._all_or_nothing():
                self._dispatch_or_execute(proposal, actor=source)
        else:
            dropped = self._drop_oldest_waiting()
            self.audit.record(
                actor=source,
                action=action,
                tier=tier,
                status="pending_approval",
                summary_pt=f"Proposta criada a aguardar confirmacao humana: {title_pt}",
                summary_en=f"Proposal created awaiting human confirmation: {title_en}",
                details={
                    "proposal_id": proposal.id,
                    "params": proposal.params,
                    **({"dropped": dropped} if dropped else {}),
                },
            )
        return proposal

    def _drop_oldest_waiting(self) -> int:
        """Keep the newest: refusing new ones would let a stranger stop the owner from asking.

        Without a limit, the state got too long for the app, which then could not refuse them.
        A computer that waits to get in is not among these: it has limits of its own.
        """
        waiting = [
            p
            for p in self._proposals.values()
            if p.status == ActionStatus.PENDING and p.action != "device.add"
        ]
        old = sorted(waiting, key=lambda p: p.created_at)[: max(0, len(waiting) - MAX_WAITING)]
        if old:
            self.store.delete_actions([p.id for p in old])
        for proposal in old:
            del self._proposals[proposal.id]
        return len(old)

    def _backup_params(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        """What the owner is shown and signs, and the agent then does: exactly this."""
        if action == "backup.change_target":
            if params not in [{"target": place.value} for place in BACKUP_PLACES]:
                raise GuardrailError(NO_CLOUD)
            return params
        if action == "backup.policy":
            try:
                return Retention.model_validate(params).model_dump()
            except ValueError:
                raise GuardrailError(
                    "Say how many backups to keep: 3 to 30 daily, 1 to 12 weekly, 1 to 12 monthly"
                ) from None
        if action == "backup.restore":
            # Without one it is the newest, which is all that an app up to 1.15.0 can ask for.
            if params and (params.keys() != {"snapshot"} or not is_backup_id(params["snapshot"])):
                raise GuardrailError("Say which backup to restore, by the 8 characters of its id")
            return params
        if action == "backup.run_now":
            asked = {"target": self.backup.target.value}
        elif action == "backup.schedule":
            asked = {"enabled": params.get("enabled")}
            if not isinstance(asked["enabled"], bool):
                raise GuardrailError("Say whether to turn the automatic backups on or off")
        else:
            return params
        if self.backup.target not in BACKUP_PLACES and asked != {"enabled": False}:
            raise GuardrailError(f"Choose where the backups go first. {NO_CLOUD}")
        return asked

    @_one_at_a_time
    def approve_action(
        self,
        proposal_id: str,
        *,
        biometric_verified: bool = False,
        double_confirmed: bool = False,
        device_public_key: str | None = None,
        signature: str | None = None,
        from_wizard: bool = False,
    ) -> ActionProposal:
        """Approve a queued proposal; a live box needs the signature of a paired device.

        Only the setup wizard passes `from_wizard`, for the services just chosen. It is an
        argument because the `source` stored with the proposal can be edited in the database.
        """
        proposal, signed = self.store.load_signed_proposal(proposal_id)
        if not proposal:
            raise KeyError(f"Proposal not found: {proposal_id}")
        if proposal.status != ActionStatus.PENDING:
            raise GuardrailError(f"Proposal {proposal_id} is already {proposal.status.value}")
        self._require_intact(proposal, signed=signed)
        self._proposals[proposal_id] = proposal

        signer = None
        if not from_wizard:
            what = (proposal_id, proposal.action, proposal.params)
            signer = self._require_device_signature(
                approval_signing_message(*what, box_public_key=self.identity.public_key),
                approval_signing_message(*what, box_public_key=None),
                device_public_key=device_public_key,
                signature=signature,
                action=proposal.action,
                what_pt="Aprovacao bloqueada",
                what_en="Approval blocked",
                details={"proposal_id": proposal_id},
            )

        if proposal.tier == ActionTier.RED and not (biometric_verified and double_confirmed):
            raise GuardrailError(
                "RED-tier actions require both OS biometric verification and double confirmation"
            )

        if proposal.action == "device.revoke":  # again: the others may be gone by now
            self._require_revocable(proposal.params, signer=device_public_key)
        if proposal.action == "device.add":
            self._require_join(proposal)

        with self._all_or_nothing():
            self._dispatch_or_execute(proposal, actor="human_approved", signer=signer)
        return proposal

    def _require_intact(self, proposal: ActionProposal, *, signed: bool) -> None:
        """Refuse a queued row that was edited: approving it would sign the edit.

        The tier decides which confirmations are asked for, so it has to be the catalogue's.
        In sandbox nothing consumes the queue, and without a fixed agent secret the
        signatures do not survive a restart, so only a live box checks them.
        """
        entry = ACTION_CATALOG.get(proposal.action)
        if entry and entry[0] == proposal.tier and (signed or self.mode != "live"):
            return
        self.audit.record(
            actor="unauthenticated",
            action=proposal.action,
            tier=ActionTier.RED,
            status="blocked",
            summary_pt="Aprovacao bloqueada: a proposta em fila foi alterada.",
            summary_en="Approval blocked: the queued proposal was altered.",
            details={"proposal_id": proposal.id},
        )
        raise GuardrailError("Queued proposal failed its integrity check")

    @_one_at_a_time
    def reject_action(
        self,
        proposal_id: str,
        *,
        device_public_key: str | None = None,
        signature: str | None = None,
    ) -> ActionProposal:
        self._proposals = self.store.load_proposals()
        proposal = self._proposals.get(proposal_id)
        if not proposal:
            raise KeyError(f"Proposal not found: {proposal_id}")
        if proposal.status != ActionStatus.PENDING:
            raise GuardrailError(f"Proposal {proposal_id} is already {proposal.status.value}")
        signer = self._require_device_signature(
            rejection_signing_message(self.identity.public_key, proposal_id),
            device_public_key=device_public_key,
            signature=signature,
            action=proposal.action,
            what_pt="Rejeicao bloqueada",
            what_en="Rejection blocked",
            details={"proposal_id": proposal_id},
        )

        proposal.status = ActionStatus.REJECTED
        proposal.resolved_at = datetime.now(UTC)
        proposal.result_message = "Rejected by user"
        self.store.upsert_action(proposal)
        self.audit.record(
            actor="human",
            action=proposal.action,
            tier=proposal.tier,
            status="rejected",
            summary_pt=f"Acao cancelada pelo utilizador: {proposal.title_pt}",
            summary_en=f"Action cancelled by user: {proposal.title_en}",
            details={"proposal_id": proposal.id, **signed_by(signer)},
        )
        return proposal

    def _dispatch_or_execute(
        self, proposal: ActionProposal, *, actor: str, signer: PairedDevice | None = None
    ) -> None:
        if self.mode == "live":
            if proposal.action in CORE_STATE_ACTIONS:
                self._execute_proposal(proposal, actor=actor, signer=signer)
                return
            if proposal.action == "system.factory_reset":
                self.paired = False
                self.wizard_completed = False
                self.paired_devices.clear()
                self._kits.clear()
                self.backup = self._no_backups()
                self._forget_samples()
                self._persist_state()
            proposal.status = ActionStatus.APPROVED
            proposal.result_message = "Signed and queued for bastion-agent"
            self.store.upsert_action(proposal)
            self.audit.record(
                actor=actor,
                action=proposal.action,
                tier=proposal.tier,
                status="queued_signed",
                summary_pt=f"Acao assinada e enviada para bastion-agent: {proposal.title_pt}",
                summary_en=f"Action signed and queued for bastion-agent: {proposal.title_en}",
                details={
                    "proposal_id": proposal.id,
                    "params": proposal.params,
                    **signed_by(signer),
                },
            )
            return
        self._execute_proposal(proposal, actor=actor, signer=signer)

    def _require_app(self, params: dict[str, Any]) -> AppRuntimeState:
        app_id = str(params.get("app_id", ""))
        if app_id not in self.apps:
            raise GuardrailError(f"Unknown certified app_id: '{app_id}'")
        return self.apps[app_id]

    def _execute_proposal(
        self, proposal: ActionProposal, *, actor: str, signer: PairedDevice | None = None
    ) -> None:
        action = proposal.action
        params = proposal.params
        msg = "OK"

        if action == "system.diagnose":
            healthy_apps = sum(1 for a in self.apps.values() if a.status == AppStatus.RUNNING)
            used, total = self.hardware.ram_used_mb, self.hardware.ram_total_mb
            ram = f"RAM {used}/{total}MB" if total and used is not None else "RAM not measured"
            msg = f"{ram}, apps={healthy_apps}"
        elif action == "app.enable":
            app = self._require_app(params)
            app.enabled = True
            app.status = AppStatus.RUNNING
            app.needs_attention = False
            msg = f"{app.id} enabled"
        elif action == "app.disable":
            app = self._require_app(params)
            app.enabled = False
            app.status = AppStatus.STOPPED
            app.needs_attention = False
            msg = f"{app.id} disabled"
        elif action in {"app.restart", "app.auto_heal"}:
            app = self._require_app(params)
            app.enabled = True
            app.status = AppStatus.RUNNING
            app.needs_attention = False
            msg = f"{app.id} restarted cleanly"
        elif action == "app.update":
            app = self._require_app(params)
            app.status = AppStatus.RUNNING
            msg = f"{app.id} verified on latest certified version {app.version} (healthcheck OK)"
        elif action == "shield.pause":
            minutes = pause_minutes(params)
            until = (datetime.now(UTC) + timedelta(minutes=minutes)).isoformat()
            self.apps["adguard"].extra["paused_until"] = until
            msg = f"Home Shield paused for {minutes} min"
        elif action == "shield.resume":
            self.apps["adguard"].extra["paused_until"] = None
            msg = "Home Shield active"
        elif action == "shield.allow_domain":
            domain = str(params.get("domain", "")).strip().lower()
            if not DOMAIN_RE.match(domain):
                raise GuardrailError("Invalid domain name")
            allowed: list[str] = self.apps["adguard"].extra.setdefault("allowed_domains", [])
            if domain not in allowed:
                allowed.append(domain)
            msg = f"Allowed domain {domain}"
        elif action == "backup.run_now":
            target = BackupTarget(params.get("target", self.backup.target))
            unplugged = target == BackupTarget.USB and not self.hardware.usb_backup_connected
            if not unplugged:
                self.backup.last_snapshot_at = datetime.now(UTC)
                self.backup.last_status = "healthy"
                self.backup.last_target = target
                self.backup.snapshots_count += 1
            self._finish_sandbox_job(proposal, "unplugged" if unplugged else "ok", actor=actor)
            self._persist_state()
            return
        elif action == "backup.verify":
            if self.backup.target == BackupTarget.USB and not self.hardware.usb_backup_connected:
                raise GuardrailError("External USB backup drive is not plugged in")
            if self.backup.snapshots_count == 0:
                raise GuardrailError("There is no backup to verify yet")
            # Simulated, like the backups themselves: nothing is read from the disk.
            outcome = "damaged" if self._sandbox_backup_damaged else "ok"
            self._finish_sandbox_job(proposal, outcome, actor=actor)
            return
        elif action == "backup.change_target":
            # Checked again: one that was already waiting may be from a version that did not.
            target = BackupTarget(self._backup_params(action, params)["target"])
            self.backup.target = target
            msg = f"Backup target changed to {target.value}"
        elif action == "backup.schedule":
            self.backup.automatic = params.get("enabled") is True
            self._finish_sandbox_job(proposal, "ok", actor=actor)
            self._persist_state()
            return
        elif action == "backup.policy":
            self.backup.retention = Retention.model_validate(self._backup_params(action, params))
            self._finish_sandbox_job(proposal, "ok", actor=actor)
            self._persist_state()
            return
        elif action == "backup.restore":
            if self.backup.snapshots_count == 0:
                raise GuardrailError("No backup snapshot available to restore")
            outcome = self._sandbox_restore(params.get("snapshot"))
            self._finish_sandbox_job(proposal, outcome, actor=actor)
            return
        elif action == "device.add":
            device = self._new_device(params["device_name"], params["public_key"])
            device.added_by = signer.device_id if signer else None
            self.paired_devices = [*self.paired_devices, device]
            msg = f"Added device {device.device_id}"
        elif action == "device.revoke":
            dev_id = params["device_id"]
            self.paired_devices = [d for d in self.paired_devices if d.device_id != dev_id]
            msg = f"Revoked device {dev_id}"
            if self._kits.forget(dev_id):
                msg += " and its Emergency Kit"
        elif action == "system.factory_reset":
            self.paired = False
            self.wizard_completed = False
            self.paired_devices.clear()
            self._kits.clear()
            self.backup = self._no_backups()
            self._forget_samples()
            for app in self.apps.values():
                app.enabled = False
                app.status = AppStatus.STOPPED
            msg = "Factory reset completed"

        proposal.status = ActionStatus.EXECUTED
        proposal.resolved_at = datetime.now(UTC)
        proposal.result_message = msg
        self.store.upsert_action(proposal)
        self._recalculate_resources()
        self._persist_state()

        self.audit.record(
            actor=actor,
            action=action,
            tier=proposal.tier,
            status="executed",
            summary_pt=f"{proposal.title_pt} — concluido ({msg})",
            summary_en=f"{proposal.title_en} — completed ({msg})",
            details={"proposal_id": proposal.id, "params": params, **signed_by(signer)},
        )

    def _sandbox_restore(self, chosen: str | None) -> str:
        if self.backup.target == BackupTarget.USB and not self.hardware.usb_backup_connected:
            return "unavailable"
        if chosen is None:
            return "ok"
        if chosen not in {one.id for one in self._sandbox_backups().snapshots}:
            return "missing"
        if chosen in self._sandbox_restored:
            return "already"
        self._sandbox_restored.add(chosen)
        return "ok"

    def _finish_sandbox_job(self, proposal: ActionProposal, outcome: str, *, actor: str) -> None:
        proposal.status = ActionStatus.EXECUTED if outcome == "ok" else ActionStatus.FAILED
        proposal.resolved_at = datetime.now(UTC)
        proposal.result_message = f"{outcome}: {JOB_OUTCOMES[proposal.action][outcome][1]}"
        self.store.upsert_action(proposal)
        self._record_result(proposal, outcome, actor=actor)

    def _sandbox_drive(self, *, connected: bool) -> None:
        self.hardware.usb_backup_connected = connected
        self.hardware.usb_backup_label = "Bastion_Backup_USB (1 TB)" if connected else None
        self.hardware.usb_backup_used_bytes = 186 * 10**9 if connected else None
        self.hardware.usb_backup_free_bytes = 814 * 10**9 if connected else None

    def inject_fault(self, fault: str, target_app: str | None = None) -> ApplianceState:
        if fault == "crash_app":
            app_id = target_app or "nextcloud"
            if app_id not in self.apps:
                raise GuardrailError(f"Unknown app: {app_id}")
            self.apps[app_id].enabled = True
            self.apps[app_id].status = AppStatus.UNHEALTHY
        elif fault == "toggle_usb":
            self._sandbox_drive(connected=not self.hardware.usb_backup_connected)
        elif fault == "damage_backup":
            self._sandbox_backup_damaged = not self._sandbox_backup_damaged
        elif fault == "fill_disk":
            for disk in self.hardware.disks:
                disk.used_gb = 448.0
        elif fault == "clear_alerts":
            for disk in self.hardware.disks:
                disk.used_gb = 42.5
            for app in self.apps.values():
                if app.status == AppStatus.UNHEALTHY:
                    app.status = AppStatus.RUNNING
                    app.needs_attention = False
        else:
            raise GuardrailError(f"Unknown sandbox fault: {fault}")

        self._persist_state()
        self.audit.record(
            actor="sandbox",
            action=f"sandbox.{fault}",
            tier=ActionTier.GREEN,
            status="executed",
            summary_pt=f"Cenario de teste simulado: {fault}",
            summary_en=f"Simulated sandbox scenario: {fault}",
            details={"target_app": target_app},
        )
        return self.get_state()

    def run_maintenance_tick(self) -> list[ActionProposal]:
        """Deterministic Green-tier auto-heal loop (0 LLM tokens, bounded retries)."""
        now = datetime.now(UTC)
        executed: list[ActionProposal] = []
        for app_id, runtime in self.apps.items():
            if not runtime.enabled or runtime.status != AppStatus.UNHEALTHY:
                continue
            recent = [t for t in self._heal_history[app_id] if now - t <= AUTO_HEAL_WINDOW]
            self._heal_history[app_id] = recent
            if len(recent) >= MAX_AUTO_HEAL_PER_WINDOW:
                runtime.needs_attention = True
                continue

            self._heal_history[app_id].append(now)
            runtime.auto_heal_attempts = len(self._heal_history[app_id])
            proposal = self.propose_action(
                action="app.auto_heal",
                params={"app_id": app_id},
                source=WATCHDOG_SOURCE,
                reason_pt=f"Servico {app_id} recuperado automaticamente.",
                reason_en=f"Service {app_id} automatically recovered.",
            )
            executed.append(proposal)
        return executed
