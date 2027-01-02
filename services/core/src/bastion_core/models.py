from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

# The certified apps by name, for what must not repeat an id that somebody else made up.
ServiceId = Literal[
    "actual-budget", "adguard", "nextcloud", "syncthing", "uptime-kuma", "vaultwarden"
]


def _bytes(said: Any) -> int | None:
    # Above 2**53 the app would not read the same number.
    return said if type(said) is int and 0 <= said < 2**53 else None


# A size that is not one is not known. It is no reason to lose the other readings that came with it.
Bytes = Annotated[int | None, BeforeValidator(_bytes)]


class Language(StrEnum):
    PT = "pt"
    EN = "en"


class ActionTier(StrEnum):
    GREEN = "green"
    YELLOW = "yellow"
    RED = "red"


class ActionStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    # Claimed by bastion-agent and being executed (set by the agent, never by the core).
    RUNNING = "running"
    EXECUTED = "executed"
    REJECTED = "rejected"
    FAILED = "failed"


class AppStatus(StrEnum):
    RUNNING = "running"
    STOPPED = "stopped"
    UNHEALTHY = "unhealthy"


class BackupTarget(StrEnum):
    NONE = "none"
    USB = "usb"
    LOCAL = "local"
    CLOUD = "cloud"


class AppUIText(BaseModel):
    name: str
    short_description: str
    primary_action: str
    secondary_action: str


class AppManifest(BaseModel):
    id: str
    category: str
    certified: bool
    compose_guard_score: int
    version: str
    ram_idle_mb: int
    ram_peak_mb: int
    ports_internal: list[int]
    ui: dict[Language, AppUIText]
    health_endpoint: str
    backup_paths: list[str]
    allowed_actions: list[str]


class AppRuntimeState(BaseModel):
    id: str
    enabled: bool = False
    status: AppStatus = AppStatus.STOPPED
    version: str
    ram_mb: int = 0
    auto_heal_attempts: int = 0
    needs_attention: bool = False
    # What its folder takes; None from an agent up to 1.16.0, and while nobody counted it.
    disk_bytes: Bytes = None
    extra: dict[str, Any] = Field(default_factory=dict)


class DiskHealth(BaseModel):
    slot: str
    model: str
    size_gb: int
    used_gb: float
    # What the apps can still use; None from an agent up to 1.11.0, which does not say.
    free_gb: float | None = None
    temp_c: int | None = None
    smart_status: str = "UNKNOWN"


class HardwareSnapshot(BaseModel):
    profile: str = "Intel N100 (4 cores · CPU-only · Sandbox)"
    cpu_percent: float | None = None
    cpu_temp_c: int | None = None
    # None: the agent could not read the host's memory (no or unreadable /proc/meminfo).
    ram_total_mb: int | None = 16384
    ram_used_mb: int | None = 620
    ollama_loaded: bool = False
    ollama_model: str = "qwen2.5:3b"
    raid_status: str = "UNKNOWN"
    disks: list[DiskHealth]
    usb_backup_connected: bool = False
    usb_backup_label: str | None = None
    # None without a drive, and from an agent up to 1.16.0.
    usb_backup_used_bytes: Bytes = None
    usb_backup_free_bytes: Bytes = None


class VerifyRecord(BaseModel):
    finished_at: datetime
    outcome: Literal["ok", "damaged", "unavailable", "timeout", "error"]
    # Asked for by the weekly timer of the box, not approved on a computer.
    scheduled: bool = False


class BackupRun(BaseModel):
    finished_at: datetime
    # "app": the data of an app could not be copied whole. "unreadable": the backups that are
    # there do not open.
    outcome: Literal[
        "ok", "unplugged", "full", "unreadable", "app", "incomplete", "timeout", "error"
    ]
    # Asked for by the nightly timer of the box, not approved on a computer.
    scheduled: bool = False


class RestoreRun(BaseModel):
    finished_at: datetime
    # "missing": there is no such backup any more. "already": its folder is there. "busy": a backup
    # or a check was running.
    outcome: Literal["ok", "unavailable", "full", "missing", "already", "busy", "timeout", "error"]


class Retention(BaseModel):
    """How many old backups stay. bastion-agent and bastion-backup.sh check the same limits."""

    model_config = ConfigDict(extra="forbid", strict=True)

    keep_daily: int = Field(ge=3, le=30)
    keep_weekly: int = Field(ge=1, le=12)
    keep_monthly: int = Field(ge=1, le=12)


class BackupState(BaseModel):
    # Where the owner wants them; "cloud" was offered by versions up to 1.10.1 and never existed.
    target: BackupTarget = BackupTarget.NONE
    # Where the last one went, which is what the other figures are about.
    last_target: BackupTarget | None = None
    last_snapshot_at: datetime | None = None
    last_status: str = "never"
    encrypted_aes256: bool = True
    snapshots_count: int = 0
    # How the last one that was asked for ended. One that failed leaves the date above as it was.
    last_run: BackupRun | None = None
    running: bool = False
    overdue: bool = False
    # Whether the box makes one every night; None when it cannot say.
    automatic: bool | None = None
    # None when the box does not say: its script is from before 1.15.0, or what it goes by is
    # damaged, and then no old backup is removed.
    retention: Retention | None = None
    retention_damaged: bool = False
    # The last check that read the backups back: "error" is one that could not be completed.
    last_verify_status: Literal["never", "ok", "damaged", "error"] = "never"
    last_verified_at: datetime | None = None
    verify_running: bool = False
    verify_history: list[VerifyRecord] = Field(default_factory=list)  # the newest first
    # The last backup that was put in the folder of the restores. Which one it was is not said here.
    last_restore: RestoreRun | None = None
    restoring: bool = False


MAX_PARAMS_BYTES = 1024


def params_problem(params: dict[str, Any]) -> str | None:
    """Why these action parameters are refused, or None when they are fine.

    Every catalogued action takes a few plain values. Anything else (deep nesting, text that is
    not valid Unicode, megabytes) was stored first and then broke every reply that carried it.
    """
    if not all(v is None or isinstance(v, str | int | float) for v in params.values()):
        return "Action parameters must be plain values"
    try:
        encoded = json.dumps(params, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except ValueError:  # NaN, Infinity or a lone surrogate
        return "Action parameters must be finite numbers and valid text"
    if len(encoded) > MAX_PARAMS_BYTES:
        return f"Action parameters are over {MAX_PARAMS_BYTES} bytes"
    return None


class ActionProposal(BaseModel):
    id: str
    action: str
    tier: ActionTier
    status: ActionStatus = ActionStatus.PENDING
    params: dict[str, Any] = Field(default_factory=dict)
    source: str = "user"
    title_pt: str
    title_en: str
    reason_pt: str
    reason_en: str
    created_at: datetime
    resolved_at: datetime | None = None
    result_message: str | None = None


class AuditVerification(BaseModel):
    valid: bool
    entries_checked: int
    broken_at: int | None = None
    head_hash: str | None = None
    # Every stored entry; 'entries_checked' stops at the first one that does not verify.
    total_entries: int = 0


class AuditEvent(BaseModel):
    seq: int
    timestamp: datetime
    actor: str
    action: str
    tier: ActionTier
    status: str
    summary_pt: str
    summary_en: str
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str


class PairedDevice(BaseModel):
    device_id: str
    device_name: str
    public_key_fingerprint: str
    public_key: str = ""
    biometric_bound: bool = True
    paired_at: datetime
    # The device id of the computer that approved this one; None for the first.
    added_by: str | None = None


class DeviceSummary(BaseModel):
    """What tells one paired computer from another, without its whole key."""

    id: str
    label: str
    fingerprint: str
    paired_at: datetime
    current: bool  # the one that signed the request
    added_by: str | None  # it may not be in the list any more


class DevicesReport(BaseModel):
    devices: list[DeviceSummary]


AlertSeverity = Literal["info", "warning", "critical"]
AlertCode = Literal[
    "disk_full",
    "usb_disk_full",
    "ram_high",
    "temp_high",
    "service_down",
    "readings_stale",
    "backup_missing",
    "backup_overdue",
    "retention_damaged",
    "verify_damaged",
    "verify_unfinished",
    "verify_never",
]


class Alert(BaseModel):
    code: AlertCode
    severity: AlertSeverity
    service: ServiceId | None = None
    # Percent for the disks and the memory, degrees Celsius for the processor, days for a backup,
    # minutes for the readings.
    value: float | None = None
    pt: str
    en: str


class AlertsReport(BaseModel):
    generated_at: datetime
    counts: dict[AlertSeverity, int]
    alerts: list[Alert]


class ApplianceState(BaseModel):
    version: str = "1.17.0"
    mode: str = "sandbox"
    # sandbox: simulated figures; waiting: live box, no agent snapshot yet; live: measured.
    telemetry: Literal["sandbox", "waiting", "live"] = "sandbox"
    box_name: str = "Bastion Casa"
    box_fingerprint: str
    language: Language = Language.PT
    paired: bool = False
    wizard_completed: bool = False
    emergency_kit_printed: bool = False
    # Names the last Emergency Kit; None when no Kit opens this box.
    recovery_kit: str | None = None
    recovery_kit_saved: bool = False
    paired_devices: list[PairedDevice] = Field(default_factory=list)
    hardware: HardwareSnapshot
    apps: dict[str, AppRuntimeState]
    backup: BackupState
    pending_actions: list[ActionProposal] = Field(default_factory=list)
    alerts: list[Alert] = Field(default_factory=list)


class BoxIdentityResponse(BaseModel):
    public_key: str


class WizardPairRequest(BaseModel):
    # The factory code itself is never sent: a fake box would keep it.
    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")
    proof: str = Field(pattern=r"^[0-9a-f]{64}$")
    device_name: str = Field(min_length=1, max_length=64)
    device_public_key: str = Field(min_length=16, max_length=256)
    box_name: str = Field(default="Bastion Casa", min_length=1, max_length=64)
    language: Language = Language.PT


class WizardPairResponse(BaseModel):
    paired: bool
    device: PairedDevice
    box_fingerprint: str
    # None once the setup is over: a paired computer that repeats the code changes nothing.
    recovery_key: str | None
    box_proof: str


class InviteResponse(BaseModel):
    """Shown once, on the computer that asked."""

    code: str
    seconds: int


class JoinRequest(BaseModel):
    # As in the pairing, the code itself is never sent.
    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")
    proof: str = Field(pattern=r"^[0-9a-f]{64}$")
    device_name: str = Field(min_length=1, max_length=64)
    device_public_key: str = Field(min_length=16, max_length=256)


class JoinResponse(BaseModel):
    """Nothing is paired yet: a computer that already is has to approve this proposal."""

    proposal_id: str
    fingerprint: str
    seconds: int
    box_proof: str


class DeviceSignature(BaseModel):
    device_public_key: str | None = None
    signature: str | None = None


class WizardCompleteRequest(DeviceSignature):
    enable_apps: list[str] = Field(default_factory=lambda: ["nextcloud", "adguard"])
    backup_target: BackupTarget = BackupTarget.USB
    emergency_kit_printed: bool = True


class RecoveryClaimRequest(BaseModel):
    """Signed by the key of the Emergency Kit, which itself is never sent."""

    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")
    device_name: str = Field(min_length=1, max_length=64)
    device_public_key: str = Field(min_length=16, max_length=256)
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")


class NewKit(BaseModel):
    recovery_key: str
    recovery_kit: str


class RecoveryClaimResponse(NewKit):
    device: PairedDevice
    box_proof: str


class EmergencyKitRequest(BaseModel):
    recovery_key: str = Field(min_length=12, max_length=64)
    language: Language | None = None
    backup_target: BackupTarget | None = None


class ProposeActionRequest(BaseModel):
    # An unknown name is written to the audit log as given.
    action: str = Field(max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    source: str = "user"
    reason_pt: str | None = None
    reason_en: str | None = None


class ApproveActionRequest(DeviceSignature):
    biometric_verified: bool = False
    double_confirmed: bool = False


class FaultInjectionRequest(BaseModel):
    fault: str
    target_app: str | None = None
