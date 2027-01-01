"""A report about the box that its owner can hand to a stranger.

Nothing is filtered out of it: it is built from a closed list of numbers, dates, yes or no, and
words written in this file. Text that comes from anywhere else (names, addresses, paths, messages,
what the agent says about the hardware) has no field to go in, so a secret in it has no way out.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, get_args

from pydantic import BaseModel, StringConstraints

from bastion_core.models import (
    ApplianceState,
    AppStatus,
    AuditVerification,
    BackupRun,
    BackupTarget,
    ServiceId,
    VerifyRecord,
)

VERSION = r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$"
Version = Annotated[str, StringConstraints(pattern=VERSION)]
MAX_NUMBER = 10**12
MAX_CPU_TEMP = 125  # degrees Celsius: no processor works above this


def _version(value: Any) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(VERSION[1:-1], value) else None


def _number(value: Any) -> float | None:
    """A plain number, or None for what is not measured or cannot be a measurement."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    # False for NaN and infinity too; float() alone would raise on an integer that is too long.
    return round(float(value), 1) if abs(value) < MAX_NUMBER else None


def cpu_temp(state: ApplianceState) -> float | None:
    """How hot the processor is, when that is something that a processor can be."""
    degrees = _number(state.hardware.cpu_temp_c)
    return degrees if degrees is not None and 0 < degrees <= MAX_CPU_TEMP else None


def _count(value: Any) -> int | None:
    number = _number(value)
    return None if number is None else int(number)


def _utc(value: Any) -> datetime | None:
    """The moment without its time zone, which would say where the box is."""
    try:
        moment = value if isinstance(value, datetime) else datetime.fromisoformat(value)
        moment = moment.astimezone(UTC) if moment.tzinfo else moment.replace(tzinfo=UTC)
    except (TypeError, ValueError, OverflowError):
        return None
    return moment.replace(microsecond=0)


class AgentReport(BaseModel):
    """What the snapshot says about the agent itself, already reduced to what may be shown."""

    version: Version | None = None
    collected_at: datetime | None = None
    uptime_seconds: int | None = None
    compose_guard_available: bool | None = None

    @classmethod
    def read(cls, snapshot: dict[str, Any]) -> AgentReport:
        guard = snapshot.get("compose_guard_available")
        return cls(
            version=_version(snapshot.get("agent_version")),
            collected_at=_utc(snapshot.get("collected_at")),
            uptime_seconds=_count(snapshot.get("uptime_seconds")),
            compose_guard_available=guard if isinstance(guard, bool) else None,
        )


class Versions(BaseModel):
    core: Version | None
    agent: Version | None


class Service(BaseModel):
    id: ServiceId
    version: Version | None
    enabled: bool
    status: AppStatus
    needs_attention: bool
    auto_heal_attempts: int | None


class Audit(BaseModel):
    valid: bool
    entries_checked: int
    total_entries: int
    broken_at: int | None
    # The start of the hash, as the desktop shows it: enough to compare two readings.
    head: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{12}$")] | None


class Backup(BaseModel):
    target: BackupTarget
    last_snapshot_at: datetime | None
    last_status: Literal["never", "healthy", "other"]
    snapshots_count: int | None
    last_target: BackupTarget | None
    last_run: BackupRun | None
    running: bool
    overdue: bool
    automatic: bool | None
    retention_damaged: bool
    last_verify_status: Literal["never", "ok", "damaged", "error"]
    last_verified_at: datetime | None
    verify_running: bool
    verify_history: list[VerifyRecord]


class Disk(BaseModel):
    size_gb: float | None
    used_gb: float | None
    health: Literal["PASSED", "FAILED", "UNKNOWN"]


class System(BaseModel):
    uptime_seconds: int | None
    snapshot_age_seconds: int | None
    compose_guard_available: bool | None
    cpu_percent: float | None
    cpu_temp_c: float | None
    ram_used_mb: int | None
    ram_total_mb: int | None
    raid: Literal["HEALTHY", "DEGRADED", "FAILED", "UNKNOWN"]
    usb_backup_connected: bool
    disks: list[Disk]


class Diagnostics(BaseModel):
    report: Literal["bastionos-diagnostics"] = "bastionos-diagnostics"
    format_version: Literal[1] = 1
    generated_at: datetime
    mode: Literal["sandbox", "live"]
    telemetry: Literal["sandbox", "waiting", "live"]
    versions: Versions
    services: list[Service]
    audit: Audit
    backup: Backup
    system: System
    pending_actions: int
    paired_devices: int


def _one_of(value: str, known: Iterable[str], other: str) -> Any:
    """The first known word that `value` starts with: 'HEALTHY (RAID-1)' is HEALTHY."""
    return next((word for word in known if value.upper().startswith(word)), other)


def build(
    *,
    core_version: str,
    state: ApplianceState,
    audit: AuditVerification,
    agent: AgentReport,
    now: datetime | None = None,
) -> Diagnostics:
    now = (now or datetime.now(UTC)).replace(microsecond=0)
    hardware, backup = state.hardware, state.backup
    history = [
        check.model_copy(update={"finished_at": finished_at})
        for check in backup.verify_history
        if (finished_at := _utc(check.finished_at))
    ]
    last_run = None
    if backup.last_run and (finished_at := _utc(backup.last_run.finished_at)):
        last_run = backup.last_run.model_copy(update={"finished_at": finished_at})
    return Diagnostics(
        generated_at=now,
        mode=state.mode,
        telemetry=state.telemetry,
        versions=Versions(core=_version(core_version), agent=agent.version),
        services=[
            Service(
                id=app_id,
                version=_version(app.version),
                enabled=app.enabled,
                status=app.status,
                needs_attention=app.needs_attention,
                auto_heal_attempts=_count(app.auto_heal_attempts),
            )
            for app_id, app in sorted(state.apps.items())
            if app_id in get_args(ServiceId)
        ],
        audit=Audit(
            valid=audit.valid,
            entries_checked=audit.entries_checked,
            total_entries=audit.total_entries,
            broken_at=audit.broken_at,
            # Only a chain that verifies has a hash that was worked out here, not just read.
            head=audit.head_hash[:12] if audit.valid and audit.head_hash else None,
        ),
        backup=Backup(
            target=backup.target,
            last_snapshot_at=_utc(backup.last_snapshot_at),
            last_status=(
                backup.last_status if backup.last_status in ("never", "healthy") else "other"
            ),
            snapshots_count=_count(backup.snapshots_count),
            last_target=backup.last_target,
            last_run=last_run,
            running=backup.running,
            overdue=backup.overdue,
            automatic=backup.automatic,
            retention_damaged=backup.retention_damaged,
            last_verify_status=backup.last_verify_status,
            last_verified_at=_utc(backup.last_verified_at),
            verify_running=backup.verify_running,
            verify_history=history,
        ),
        system=System(
            uptime_seconds=agent.uptime_seconds,
            snapshot_age_seconds=(
                int((now - agent.collected_at).total_seconds()) if agent.collected_at else None
            ),
            compose_guard_available=agent.compose_guard_available,
            cpu_percent=_number(hardware.cpu_percent),
            cpu_temp_c=cpu_temp(state),
            # A box that is still waiting for its agent has zeros here, which are not readings.
            ram_used_mb=_count(hardware.ram_used_mb) if hardware.ram_total_mb else None,
            ram_total_mb=_count(hardware.ram_total_mb) or None,
            raid=_one_of(hardware.raid_status, ("HEALTHY", "DEGRADED", "FAILED"), "UNKNOWN"),
            usb_backup_connected=hardware.usb_backup_connected,
            disks=[
                Disk(
                    size_gb=_number(disk.size_gb),
                    used_gb=_number(disk.used_gb),
                    health=_one_of(disk.smart_status, ("PASSED", "FAILED"), "UNKNOWN"),
                )
                for disk in hardware.disks[:16]
            ],
        ),
        pending_actions=len(state.pending_actions),
        paired_devices=len(state.paired_devices),
    )


def _show(value: Any, unit: str = "") -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, datetime):
        return f"{value:%Y-%m-%d %H:%M} UTC"
    return f"{value}{unit}"


def to_markdown(report: Diagnostics) -> str:
    """The same report to read. Every value in it is a number, a date or a word from this file."""
    audit, backup, system = report.audit, report.backup, report.system
    run = backup.last_run
    chain = (
        f"valid, {audit.entries_checked} entries, head {_show(audit.head)}"
        if audit.valid
        else f"BROKEN at entry {_show(audit.broken_at)} of {audit.total_entries}"
    )
    lines = [
        "# BastionOS diagnostics",
        "",
        f"Generated {_show(report.generated_at)}. It has no names, addresses, keys or codes.",
        "",
        f"- Mode: {report.mode}" + (" (simulated figures)" if report.mode == "sandbox" else ""),
        f"- Telemetry: {report.telemetry}",
        f"- bastion-core: {_show(report.versions.core)}",
        f"- bastion-agent: {_show(report.versions.agent)}",
        f"- compose-guard available: {_show(system.compose_guard_available)}",
        f"- Paired computers: {report.paired_devices}",
        f"- Actions waiting for approval: {report.pending_actions}",
        "",
        "## Services",
        "",
        "| Service | Version | Enabled | Status | Needs attention | Auto-heals |",
        "| :-- | :-- | :-- | :-- | :-- | :-- |",
    ]
    lines += [
        f"| {s.id} | {_show(s.version)} | {_show(s.enabled)} | {s.status.value} "
        f"| {_show(s.needs_attention)} | {_show(s.auto_heal_attempts)} |"
        for s in report.services
    ]
    lines += [
        "",
        "## Audit chain",
        "",
        f"- Result: {chain}",
        "",
        "## Backups",
        "",
        f"- Target: {backup.target.value}",
        f"- Last backup: {_show(backup.last_snapshot_at)} ({backup.last_status})"
        + (f", to {backup.last_target.value}" if backup.last_target else ""),
        f"- Older than 7 days: {_show(backup.overdue)}",
        f"- Last one asked for: {_show(run.finished_at)}: {run.outcome}"
        + (" (scheduled)" if run.scheduled else "")
        if run
        else "- Last one asked for: none",
        f"- Backup running: {_show(backup.running)}",
        f"- Every night: {_show(backup.automatic)}",
        f"- Snapshots: {_show(backup.snapshots_count)}",
        f"- Number of old backups to keep: {'damaged' if backup.retention_damaged else 'ok'}",
        f"- Last check: {backup.last_verify_status}, {_show(backup.last_verified_at)}",
        f"- Check running: {_show(backup.verify_running)}",
    ]
    lines += [
        f"  - {_show(check.finished_at)}: {check.outcome}"
        + (" (scheduled)" if check.scheduled else "")
        for check in backup.verify_history
    ]
    lines += [
        "",
        "## System",
        "",
        f"- Uptime: {_show(system.uptime_seconds, ' s')}",
        f"- Age of the readings: {_show(system.snapshot_age_seconds, ' s')}",
        f"- CPU: {_show(system.cpu_percent, '%')}, {_show(system.cpu_temp_c, ' C')}",
        f"- RAM: {_show(system.ram_used_mb)} of {_show(system.ram_total_mb)} MiB",
        f"- RAID: {system.raid}",
        f"- USB backup drive connected: {_show(system.usb_backup_connected)}",
    ]
    lines += [
        f"- Disk {number}: {_show(disk.used_gb)} of {_show(disk.size_gb)} GB, health {disk.health}"
        for number, disk in enumerate(system.disks, start=1)
    ]
    return "\n".join(lines) + "\n"
