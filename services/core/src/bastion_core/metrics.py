"""The figures of the box for a monitor, in the text format of Prometheus.

A closed list of names, with labels from closed lists too, and finite numbers. No text of the box
gets in here, so there is no name, address, path, key or code to take out.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import get_args

from bastion_core.alerts import WORST_FIRST, cpu_temp, disk_percent, ram_percent, usb_percent
from bastion_core.diagnostics import AgentReport, _count, _number
from bastion_core.models import ApplianceState, AppStatus, AuditVerification, ServiceId

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

# Every name there is, with what it means. Those of 1.11.0 stay: somebody may be watching them.
METRICS = {
    "bastion_audit_chain_valid": "1 if persisted audit chain is valid, 0 otherwise.",
    "bastion_audit_entries_total": "Entries verified in the persisted audit chain.",
    "bastion_apps_total": "Total certified apps tracked by the appliance.",
    "bastion_apps_running": "Number of certified apps currently running.",
    "bastion_service_enabled": "1 if the owner turned the service on, 0 otherwise.",
    "bastion_service_up": "1 if the service is running and passes its own check, 0 otherwise.",
    "bastion_pending_approvals": "Number of pending user action approvals.",
    "bastion_paired_devices": "Number of paired control devices.",
    "bastion_backup_snapshots_total": "Total recorded encrypted backup snapshots.",
    "bastion_backup_age_seconds": "Seconds since the last good backup.",
    "bastion_backup_verify_status": (
        "Last check of the backups: 0 never made, 1 good, 2 not completed, 3 damaged."
    ),
    "bastion_alerts": "Number of current alerts of each severity, as in /api/alerts.",
    "bastion_telemetry_waiting": "1 while a live box has no agent snapshot.",
    "bastion_snapshot_age_seconds": "Seconds since the agent took the readings.",
    "bastion_uptime_seconds": "Seconds since the box started.",
    "bastion_ram_used_mb": "Current appliance RAM usage in MiB.",
    "bastion_ram_total_mb": "Total appliance RAM capacity in MiB.",
    "bastion_ram_percent": "Share of the RAM in use.",
    "bastion_cpu_percent": "Current appliance CPU utilization percentage.",
    "bastion_cpu_temp_celsius": "Temperature of the processor, from its own sensor.",
    "bastion_disk_used_percent": "Share of what the apps can write on each disk that is in use.",
    "bastion_service_disk_bytes": "What the files of the service take, in steps of 1 MiB.",
    "bastion_backup_usb_used_percent": "Share of the USB drive of the backups that is in use.",
}
VERIFY_STATUS = {"never": 0, "ok": 1, "error": 2, "damaged": 3}
MAX_DISKS = 16

Sample = tuple[str, str, float | None]


def render(
    state: ApplianceState, agent: AgentReport, audit: AuditVerification, *, now: datetime
) -> str:
    """One line for each figure. An unknown one is left out: a 0 would be read as a measurement.

    So is a negative one, which none of them can be.
    """
    lines: dict[str, list[str]] = {name: [] for name in METRICS}
    for name, label, value in (*_always(state, audit), *_measured(state, agent, now)):
        if value is not None and value >= 0:
            lines[name].append(f"{name}{label} {int(value) if value == int(value) else value}")
    return "".join(
        f"# HELP {name} {METRICS[name]}\n# TYPE {name} gauge\n" + "\n".join(samples) + "\n"
        for name, samples in lines.items()
        if samples
    )


def _always(state: ApplianceState, audit: AuditVerification) -> Iterator[Sample]:
    """What the core knows by itself."""
    running = sum(app.status == AppStatus.RUNNING for app in state.apps.values())
    yield "bastion_audit_chain_valid", "", int(audit.valid)
    yield "bastion_audit_entries_total", "", audit.entries_checked
    yield "bastion_apps_total", "", len(state.apps)
    yield "bastion_apps_running", "", running
    yield "bastion_pending_approvals", "", len(state.pending_actions)
    yield "bastion_paired_devices", "", len(state.paired_devices)
    yield "bastion_backup_snapshots_total", "", _count(state.backup.snapshots_count)
    yield "bastion_backup_verify_status", "", VERIFY_STATUS[state.backup.last_verify_status]
    yield "bastion_telemetry_waiting", "", int(state.telemetry == "waiting")
    for severity in WORST_FIRST:
        count = sum(alert.severity == severity for alert in state.alerts)
        yield "bastion_alerts", f'{{severity="{severity}"}}', count


def _measured(state: ApplianceState, agent: AgentReport, now: datetime) -> Iterator[Sample]:
    """What only a snapshot can tell."""
    if state.telemetry == "waiting":
        return
    hardware = state.hardware
    for app_id in get_args(ServiceId):
        if app := state.apps.get(app_id):
            label = f'{{service="{app_id}"}}'
            yield "bastion_service_enabled", label, int(app.enabled)
            yield "bastion_service_up", label, int(app.status == AppStatus.RUNNING)
            yield "bastion_service_disk_bytes", label, app.disk_bytes
    yield "bastion_backup_age_seconds", "", _age(state.backup.last_snapshot_at, now)
    yield "bastion_snapshot_age_seconds", "", _age(agent.collected_at, now)
    yield "bastion_uptime_seconds", "", agent.uptime_seconds
    yield "bastion_ram_used_mb", "", _count(hardware.ram_used_mb)
    yield "bastion_ram_total_mb", "", _count(hardware.ram_total_mb)
    yield "bastion_ram_percent", "", _number(ram_percent(state))
    yield "bastion_cpu_percent", "", _number(hardware.cpu_percent)
    yield "bastion_cpu_temp_celsius", "", cpu_temp(state)
    for position, disk in enumerate(hardware.disks[:MAX_DISKS]):
        label = f'{{disk="{position}"}}'
        yield "bastion_disk_used_percent", label, _number(disk_percent(disk))
    yield "bastion_backup_usb_used_percent", "", _number(usb_percent(state))


def _age(moment: datetime | None, now: datetime) -> int | None:
    """Seconds since a moment, or None when it is still to come: then nobody knows its age."""
    if moment is None:
        return None
    age = now - (moment if moment.tzinfo else moment.replace(tzinfo=UTC))
    # The same day of grace that the backups have, for a clock that is only a little off.
    return max(0, int(age.total_seconds())) if age >= timedelta(days=-1) else None
