"""The figures of the box for a monitor, in the text format of Prometheus."""

from __future__ import annotations

from bastion_core.models import ApplianceState, AppStatus, AuditVerification

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

# Every name there is, with what it means. Those of 1.11.0 stay: somebody may be watching them.
METRICS = {
    "bastion_audit_chain_valid": "1 if persisted audit chain is valid, 0 otherwise.",
    "bastion_audit_entries_total": "Entries verified in the persisted audit chain.",
    "bastion_apps_total": "Total certified apps tracked by the appliance.",
    "bastion_apps_running": "Number of certified apps currently running.",
    "bastion_pending_approvals": "Number of pending user action approvals.",
    "bastion_paired_devices": "Number of paired control devices.",
    "bastion_backup_snapshots_total": "Total recorded encrypted backup snapshots.",
    "bastion_telemetry_waiting": "1 while a live box has no agent snapshot.",
    "bastion_ram_used_mb": "Current appliance RAM usage in MiB.",
    "bastion_ram_total_mb": "Total appliance RAM capacity in MiB.",
    "bastion_cpu_percent": "Current appliance CPU utilization percentage.",
}


def render(state: ApplianceState, audit: AuditVerification) -> str:
    """One line for each figure. An unknown one is left out: a 0 would be read as a measurement."""
    hardware, measured = state.hardware, state.telemetry != "waiting"
    values: dict[str, object] = {
        "bastion_audit_chain_valid": int(audit.valid),
        "bastion_audit_entries_total": audit.entries_checked,
        "bastion_apps_total": len(state.apps),
        "bastion_apps_running": sum(app.status == AppStatus.RUNNING for app in state.apps.values()),
        "bastion_pending_approvals": len(state.pending_actions),
        "bastion_paired_devices": len(state.paired_devices),
        "bastion_backup_snapshots_total": state.backup.snapshots_count,
        "bastion_telemetry_waiting": int(not measured),
        "bastion_ram_used_mb": hardware.ram_used_mb if measured else None,
        "bastion_ram_total_mb": hardware.ram_total_mb if measured else None,
        "bastion_cpu_percent": (
            None if hardware.cpu_percent is None else f"{hardware.cpu_percent:.2f}"
        ),
    }
    lines = []
    for name, meaning in METRICS.items():
        if values[name] is not None:
            lines += [f"# HELP {name} {meaning}", f"# TYPE {name} gauge", f"{name} {values[name]}"]
    return "\n".join(lines) + "\n"
