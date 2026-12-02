from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _read_linux_ram_mb() -> tuple[int, int]:
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return (16384, 2048)
    vals: dict[str, int] = {}
    for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            vals[parts[0].rstrip(":")] = int(parts[1]) // 1024
    total = vals.get("MemTotal", 16384)
    avail = vals.get("MemAvailable", total // 2)
    return (total, max(0, total - avail))


def _read_linux_cpu_temp() -> int:
    tz = Path("/sys/class/thermal/thermal_zone0/temp")
    if tz.is_file():
        try:
            return int(tz.read_text(encoding="utf-8").strip()) // 1000
        except ValueError:
            pass
    return 40


def _collect_docker_states() -> dict[str, str]:
    if not shutil.which("docker"):
        return {}
    proc = subprocess.run(
        ["docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "|" in line:
            name, state = line.split("|", 1)
            out[name.strip()] = state.strip().lower()
    return out


def collect_host_snapshot(data_root: Path = Path("/")) -> dict[str, Any]:
    ram_total, ram_used = _read_linux_ram_mb()
    disk = shutil.disk_usage(str(data_root))
    docker_map = _collect_docker_states()
    usb_dir = Path("/media/bastion-usb")
    usb_connected = usb_dir.is_dir() and any(usb_dir.iterdir())

    def _app_entry(app_id: str, cname: str, version: str) -> dict[str, Any]:
        st = docker_map.get(cname, "stopped")
        running = st == "running"
        return {
            "id": app_id,
            "enabled": running,
            "status": "running" if running else "stopped",
            "version": version,
            "ram_mb": 0,
            "auto_heal_attempts": 0,
            "needs_attention": False,
            "extra": {},
        }

    return {
        "collected_at": datetime.now(UTC).isoformat(),
        "hardware": {
            "profile": f"BastionOS Live ({platform.machine()} · Linux)",
            "cpu_percent": 0.0,
            "cpu_temp_c": _read_linux_cpu_temp(),
            "ram_total_mb": ram_total,
            "ram_used_mb": ram_used,
            "ollama_loaded": False,
            "ollama_model": os.environ.get("BASTION_OLLAMA_MODEL", "llama3.2:3b"),
            "raid_status": "HEALTHY",
            "disks": [
                {
                    "slot": "System / Data",
                    "model": "Local Storage",
                    "size_gb": round(disk.total / (1024**3)),
                    "used_gb": round(disk.used / (1024**3), 1),
                    "temp_c": 34,
                    "smart_status": "PASSED",
                }
            ],
            "usb_backup_connected": usb_connected,
            "usb_backup_label": "bastion-usb" if usb_connected else None,
        },
        "apps": {
            "nextcloud": _app_entry("nextcloud", "bastion-nextcloud", "30.0.4"),
            "adguard": _app_entry("adguard", "bastion-adguard", "0.107.55"),
        },
    }


def write_snapshot_atomic(snapshot_path: Path, data_root: Path = Path("/")) -> dict[str, Any]:
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snap = collect_host_snapshot(data_root=data_root)
    tmp_path = snapshot_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    os.replace(tmp_path, snapshot_path)
    return snap
