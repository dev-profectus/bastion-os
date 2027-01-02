"""What is wrong with the box right now, worked out from its state and nothing else.

Every sentence is one of this file and holds at most a number: nothing that the agent wrote is
repeated. What is not known raises no alert, because it is not known to be wrong either.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import get_args

from bastion_core.diagnostics import _number, cpu_temp
from bastion_core.models import (
    Alert,
    AlertSeverity,
    AlertsReport,
    ApplianceState,
    AppStatus,
    DiskHealth,
    ServiceId,
)

DISK_WARNING = 85.0
DISK_CRITICAL = 95.0
RAM_WARNING = 90.0
# Degrees Celsius. Small processors slow down by themselves somewhere between 95 and 105.
TEMP_WARNING = 80.0
TEMP_CRITICAL = 90.0
# The agent writes a snapshot every 15 seconds, but none while it works: a backup may take 6 hours.
STALE_AFTER = timedelta(minutes=10)
STALE_WHILE_WORKING = timedelta(hours=7)
WORST_FIRST: tuple[AlertSeverity, ...] = ("critical", "warning", "info")


def disk_percent(disk: DiskHealth) -> float | None:
    """How full a disk is for the apps, which cannot use the part that Linux keeps for root."""
    used, free = _number(disk.used_gb), _number(disk.free_gb)
    if used is None or free is None:
        return _percent(used, _number(disk.size_gb))
    return _percent(used, used + free)


def _percent(used: float | None, total: float | None) -> float | None:
    if used is None or not total:
        return None
    percent = used / total * 100
    return percent if 0 <= percent <= 100 else None  # anything else is not a reading


def usb_percent(state: ApplianceState) -> float | None:
    """How full the drive of the backups is, while it is connected."""
    hardware = state.hardware
    used, free = hardware.usb_backup_used_bytes, hardware.usb_backup_free_bytes
    if not hardware.usb_backup_connected or used is None or free is None:
        return None
    return _percent(used, used + free)


def ram_percent(state: ApplianceState) -> float | None:
    return _percent(_number(state.hardware.ram_used_mb), _number(state.hardware.ram_total_mb))


def evaluate(
    state: ApplianceState,
    *,
    now: datetime,
    collected_at: datetime | None = None,
    working: bool = False,
) -> list[Alert]:
    """The alerts of this moment, the worst first.

    `collected_at` is when the agent took the readings, and `working` whether it has a job at hand.
    """
    found = [*_readings(state, now, collected_at, working), *_checks(state, now)]
    return sorted(found, key=lambda alert: WORST_FIRST.index(alert.severity))


def report(alerts: list[Alert], *, now: datetime) -> AlertsReport:
    counts = {severity: 0 for severity in WORST_FIRST}
    for alert in alerts:
        counts[alert.severity] += 1
    return AlertsReport(generated_at=now.replace(microsecond=0), counts=counts, alerts=alerts)


def _readings(
    state: ApplianceState, now: datetime, collected_at: datetime | None, working: bool
) -> Iterator[Alert]:
    """Whether the rest is still true: an agent that died leaves its last snapshot behind."""
    if state.telemetry == "waiting" and state.wizard_completed:
        yield Alert(
            code="readings_stale",
            severity="warning",
            pt="A caixa nao tem leituras do seu estado.",
            en="The box has no readings of its state.",
        )
    if state.telemetry != "live" or collected_at is None:
        return
    # One that is still to come was taken before the clock was set right, and is not renewed either.
    age = abs(now - collected_at)
    if age > (STALE_WHILE_WORKING if working else STALE_AFTER):
        minutes = age // timedelta(minutes=1)
        yield Alert(
            code="readings_stale",
            severity="warning",
            value=minutes,
            pt=f"As leituras da caixa pararam ha {minutes} minutos.",
            en=f"The readings of the box stopped {minutes} minutes ago.",
        )


def _checks(state: ApplianceState, now: datetime) -> Iterator[Alert]:
    # Without a snapshot, what the state says about the apps and the backups is from another time.
    if state.telemetry != "waiting":
        yield from _resources(state)
        yield from _services(state)
        yield from _backups(state, now)
    yield from _checked_backups(state)


def _resources(state: ApplianceState) -> Iterator[Alert]:
    # The fullest one: the box has a single disk, two that hold the same, or one for the apps.
    disk = max((p for d in state.hardware.disks if (p := disk_percent(d)) is not None), default=0)
    if disk > DISK_WARNING:
        yield Alert(
            code="disk_full",
            severity="critical" if disk > DISK_CRITICAL else "warning",
            value=round(disk, 1),
            pt=f"O disco esta a {disk:.0f}% da capacidade.",
            en=f"The disk is {disk:.0f}% full.",
        )
    usb = usb_percent(state)
    if usb is not None and usb > DISK_WARNING:
        yield Alert(
            code="usb_disk_full",
            severity="critical" if usb > DISK_CRITICAL else "warning",
            value=round(usb, 1),
            pt=f"O disco USB das copias esta a {usb:.0f}% da capacidade.",
            en=f"The USB drive of the backups is {usb:.0f}% full.",
        )
    ram = ram_percent(state)
    if ram is not None and ram > RAM_WARNING:
        yield Alert(
            code="ram_high",
            severity="warning",
            value=round(ram, 1),
            pt=f"A memoria esta a {ram:.0f}% da capacidade.",
            en=f"The memory is {ram:.0f}% full.",
        )
    temp = cpu_temp(state)
    if temp is not None and temp > TEMP_WARNING:
        yield Alert(
            code="temp_high",
            severity="critical" if temp > TEMP_CRITICAL else "warning",
            value=temp,
            pt=f"O processador esta a {temp:.0f} graus.",
            en=f"The processor is at {temp:.0f} degrees Celsius.",
        )


def _services(state: ApplianceState) -> Iterator[Alert]:
    for app_id in get_args(ServiceId):
        app = state.apps.get(app_id)
        if app and app.enabled and app.status != AppStatus.RUNNING:
            yield Alert(
                code="service_down",
                severity="critical",
                service=app_id,
                pt=f"O servico {app_id} esta ligado mas nao esta a funcionar.",
                en=f"The {app_id} service is turned on but is not working.",
            )


def _backups(state: ApplianceState, now: datetime) -> Iterator[Alert]:
    backup = state.backup
    if backup.retention_damaged:
        yield Alert(
            code="retention_damaged",
            severity="warning",
            pt="A caixa nao consegue ler quantas copias antigas deve guardar: nao apaga nenhuma.",
            en="The box cannot read how many old backups to keep: it removes none.",
        )
    last = backup.last_snapshot_at
    if last is None:
        # Before the setup ends there is nothing to keep yet.
        if state.wizard_completed and not backup.running:
            yield Alert(
                code="backup_missing",
                severity="warning",
                pt="Ainda nao ha nenhuma copia de seguranca.",
                en="There is no backup yet.",
            )
    elif backup.overdue:
        age = now - (last if last.tzinfo else last.replace(tzinfo=UTC))
        if age.days >= 0:
            yield Alert(
                code="backup_overdue",
                severity="warning",
                value=age.days,
                pt=f"A ultima copia de seguranca tem {age.days} dias.",
                en=f"The last backup is {age.days} days old.",
            )
        else:
            yield Alert(
                code="backup_overdue",
                severity="warning",
                pt="A ultima copia de seguranca tem uma data errada: nao se sabe de quando e.",
                en="The last backup has a wrong date: nobody knows how old it is.",
            )


def _checked_backups(state: ApplianceState) -> Iterator[Alert]:
    backup = state.backup
    if backup.last_verify_status == "damaged":
        yield Alert(
            code="verify_damaged",
            severity="critical",
            pt="A ultima verificacao encontrou problemas nas copias de seguranca.",
            en="The last check found problems in the backups.",
        )
    elif backup.verify_running:
        return  # the answer is on its way
    elif backup.last_verify_status == "error":
        yield Alert(
            code="verify_unfinished",
            severity="warning",
            pt="A ultima verificacao das copias de seguranca nao chegou ao fim.",
            en="The last check of the backups was not completed.",
        )
    elif backup.last_verify_status == "never" and backup.snapshots_count > 0:
        yield Alert(
            code="verify_never",
            severity="info",
            pt="As copias de seguranca ainda nunca foram verificadas.",
            en="The backups were never checked.",
        )
