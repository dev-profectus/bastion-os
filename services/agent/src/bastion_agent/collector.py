from __future__ import annotations

import base64
import http.client
import json
import os
import platform
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from bastion_agent import __version__
from bastion_agent.executor import find_compose_guard

MEDIA_EXTS = {".jpg", ".jpeg", ".png", ".heic", ".webp", ".mp4", ".mov"}


def _read_linux_ram_mb(meminfo: Path = Path("/proc/meminfo")) -> tuple[int | None, int | None]:
    """(total, used) in MiB; None for any value /proc/meminfo does not give reliably.

    Never guesses: a missing, unreadable or malformed file reports unknown RAM.
    """
    try:
        text = meminfo.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return (None, None)
    vals: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            vals[parts[0].rstrip(":")] = int(parts[1]) // 1024
    total = vals.get("MemTotal") or None  # 0 MiB is not a real reading either
    avail = vals.get("MemAvailable")
    if total is None or avail is None or avail > total:
        return (total, None)
    return (total, total - avail)


def _read_linux_cpu_temp() -> int | None:
    tz = Path("/sys/class/thermal/thermal_zone0/temp")
    if tz.is_file():
        try:
            return int(tz.read_text(encoding="utf-8").strip()) // 1000
        except (OSError, ValueError):
            pass
    return None


def _read_linux_uptime_seconds() -> int | None:
    try:
        return int(float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def _collect_docker_states() -> dict[str, str]:
    if not shutil.which("docker"):
        return {}
    try:
        proc = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        # A hung or vanished Docker daemon must not stop the rest of the snapshot.
        return {}
    if proc.returncode != 0:
        return {}
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "|" in line:
            name, state = line.split("|", 1)
            out[name.strip()] = state.strip().lower()
    return out


def _adguard_get_json(path: str) -> dict[str, Any] | None:
    base = os.environ.get("BASTION_ADGUARD_URL", "http://127.0.0.1:8080")
    parsed = urlparse(base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8080
    headers: dict[str, str] = {}
    auth = os.environ.get("BASTION_ADGUARD_AUTH", "").strip()
    if auth:
        encoded = base64.b64encode(auth.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"
    conn = http.client.HTTPConnection(host, port, timeout=1.5)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None
    finally:
        conn.close()


def collect_nextcloud_metrics(apps_root: Path) -> dict[str, Any]:
    data_dir = apps_root / "nextcloud" / "data"
    total_bytes = 0
    photos = 0
    if data_dir.is_dir():
        for root_dir, _dirs, files in os.walk(data_dir):
            for fname in files:
                fpath = Path(root_dir) / fname
                try:
                    total_bytes += fpath.stat().st_size
                    if fpath.suffix.lower() in MEDIA_EXTS:
                        photos += 1
                except OSError:
                    continue
    return {
        "files_gb": round(total_bytes / (1024**3), 2),
        "photos_synced": photos,
        "explorer_path": r"\\bastion.local\Ficheiros",
    }


def _count(value: Any) -> int:
    """A non-negative counter from AdGuard JSON, 0 when it is missing or not a number."""
    if isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def collect_adguard_metrics() -> dict[str, Any]:
    stats = _adguard_get_json("/control/stats") or {}
    status = _adguard_get_json("/control/status") or {}
    filtering = _adguard_get_json("/control/filtering/status") or {}
    allowed: list[str] = []
    rules = filtering.get("user_rules")
    for rule in rules if isinstance(rules, list) else []:
        r = str(rule).strip()
        if r.startswith("@@||") and r.endswith("^"):
            allowed.append(r[4:-1])
    paused = status.get("protection_enabled") is False
    return {
        "queries_today": _count(stats.get("num_dns_queries")),
        "blocked_today": _count(stats.get("num_blocked_filtering")),
        "paused_until": "paused" if paused else None,
        "allowed_domains": allowed,
    }


def collect_backup_status(state_dir: Path) -> dict[str, Any] | None:
    status_file = state_dir / "backup-status.json"
    if not status_file.is_file():
        return None
    try:
        data = json.loads(status_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def automatic_backups(units: Path = Path("/etc/systemd/system")) -> bool | None:
    """Whether the nightly timer is on, or None when this box does not have it."""
    if not (units / "bastion-backup.timer").is_file():
        return None
    return (units / "timers.target.wants" / "bastion-backup.timer").is_symlink()


def collect_host_snapshot(
    data_root: Path = Path("/"),
    *,
    apps_root: Path | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    ram_total, ram_used = _read_linux_ram_mb()
    disk = shutil.disk_usage(str(data_root))
    docker_map = _collect_docker_states()
    resolved_apps = apps_root or Path(os.environ.get("BASTION_APPS_ROOT", "/srv/bastion/apps"))
    resolved_state = state_dir or Path("/var/lib/bastion")
    # A folder with something in it is still the disk of the box: only a mounted drive counts.
    usb_connected = os.path.ismount("/media/bastion-usb")

    nc_running = docker_map.get("bastion-nextcloud", "stopped") == "running"
    ag_running = docker_map.get("bastion-adguard", "stopped") == "running"
    vw_running = docker_map.get("bastion-vaultwarden", "stopped") == "running"
    uk_running = docker_map.get("bastion-uptime-kuma", "stopped") == "running"
    st_running = docker_map.get("bastion-syncthing", "stopped") == "running"

    snap: dict[str, Any] = {
        "agent_version": __version__,
        "collected_at": datetime.now(UTC).isoformat(),
        "compose_guard_available": find_compose_guard() is not None,
        "uptime_seconds": _read_linux_uptime_seconds(),
        "automatic_backups": automatic_backups(),
        "hardware": {
            "profile": f"BastionOS Live ({platform.machine()} · Linux)",
            # Not measured yet: report unknown rather than a healthy-looking value.
            "cpu_percent": None,
            "cpu_temp_c": _read_linux_cpu_temp(),
            "ram_total_mb": ram_total,
            "ram_used_mb": ram_used,
            "ollama_loaded": False,
            "ollama_model": os.environ.get("BASTION_OLLAMA_MODEL", "llama3.2:3b"),
            "raid_status": "UNKNOWN",
            "disks": [
                {
                    "slot": "System / Data",
                    "model": "Local Storage",
                    "size_gb": round(disk.total / (1024**3)),
                    "used_gb": round(disk.used / (1024**3), 1),
                    "temp_c": None,
                    "smart_status": "UNKNOWN",
                }
            ],
            "usb_backup_connected": usb_connected,
            "usb_backup_label": "bastion-usb" if usb_connected else None,
        },
        "apps": {
            "nextcloud": {
                "id": "nextcloud",
                "enabled": nc_running,
                "status": "running" if nc_running else "stopped",
                "version": "30.0.4",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": collect_nextcloud_metrics(resolved_apps),
            },
            "adguard": {
                "id": "adguard",
                "enabled": ag_running,
                "status": "running" if ag_running else "stopped",
                "version": "0.107.55",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": collect_adguard_metrics() if ag_running else {},
            },
            "vaultwarden": {
                "id": "vaultwarden",
                "enabled": vw_running,
                "status": "running" if vw_running else "stopped",
                "version": "1.38.0",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
            "uptime-kuma": {
                "id": "uptime-kuma",
                "enabled": uk_running,
                "status": "running" if uk_running else "stopped",
                "version": "2.5.14",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
            "syncthing": {
                "id": "syncthing",
                "enabled": st_running,
                "status": "running" if st_running else "stopped",
                "version": "2.2.0",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
        },
    }
    backup_info = collect_backup_status(resolved_state)
    if backup_info:
        snap["backup"] = backup_info
    return snap


def write_snapshot_atomic(
    snapshot_path: Path,
    data_root: Path = Path("/"),
    *,
    apps_root: Path | None = None,
) -> dict[str, Any]:
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snap = collect_host_snapshot(
        data_root=data_root,
        apps_root=apps_root,
        state_dir=snapshot_path.parent,
    )
    # The core can write to this folder and the agent is root, so a fixed temporary name could be
    # a link to any file. mkstemp only ever creates, and the rest goes through its descriptor.
    fd, tmp_name = tempfile.mkstemp(prefix=".snapshot-", dir=snapshot_path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            os.fchmod(tmp.fileno(), 0o644)
            json.dump(snap, tmp, indent=2)
        os.replace(tmp_name, snapshot_path)
    except BaseException:
        os.unlink(tmp_name)
        raise
    return snap
