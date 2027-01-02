from __future__ import annotations

import base64
import http.client
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from bastion_agent import __version__
from bastion_agent.backup_policy import policy_path, read_policy, script_reads_it
from bastion_agent.executor import BACKUP_SCRIPT, find_compose_guard
from bastion_agent.state_files import read_state
from bastion_agent.templates import CERTIFIED_TEMPLATES

# What bastion-backup.sh writes, and the core reads.
BACKUP_REPORT = (
    "target",
    "last_snapshot_at",
    "last_status",
    "encrypted_aes256",
    "snapshots_count",
)
# Which sensors are the processor. Others, such as "acpitz" or that of the Wi-Fi, tell the heat of
# something else, and some of them always say the same.
CPU_ZONE = re.compile(
    r"x86_pkg_temp|TCPU(_PCI)?|coretemp|k10temp|(cpu|soc|bigcore|littlecore)[\w-]*"
)
MAX_CPU_TEMP = 125  # no processor works above this: it is not a reading
USB_DRIVE = Path("/media/bastion-usb")
MIB = 1024**2
# An app decides how many files it has, so what counts them has an end: in seconds, for each one.
APP_SIZE_LIMIT = 60.0
APP_SIZES_EVERY = 600.0
MAX_DEPTH = 200
FILES_PLACE = {"explorer_path": r"\\bastion.local\Ficheiros"}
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


def _read_linux_cpu_times(stat: Path = Path("/proc/stat")) -> dict[str, int] | None:
    """The time that all the processors spent idle, and in total, since the box started."""
    try:
        name, *fields = stat.read_text(encoding="utf-8", errors="replace").split("\n", 1)[0].split()
        # user nice system idle iowait irq softirq steal. What follows is already in "user".
        times = [int(field) for field in fields[:8]]
    except (OSError, ValueError):
        return None
    if name != "cpu" or len(times) < 5:
        return None
    return {"idle": times[3] + times[4], "total": sum(times)}


def _cpu_percent(before: dict[str, int] | None, now: dict[str, int] | None) -> float | None:
    """How busy the processors were between two snapshots; the first one cannot tell."""
    if not before or not now:
        return None
    idle, total = now["idle"] - before["idle"], now["total"] - before["total"]
    if total <= 0 or not 0 <= idle <= total:  # Linux warns that these may go backwards
        return None
    return round((1 - idle / total) * 100, 1)


def _read_linux_cpu_temp(root: Path = Path("/sys/class/thermal")) -> int | None:
    """The hottest sensor of the processor in degrees Celsius, or None when none of them tells.

    Most virtual machines have no sensor. One that fails does not hide the others.
    """
    found = []
    for zone in root.glob("thermal_zone*"):
        try:
            if not CPU_ZONE.fullmatch((zone / "type").read_text(encoding="ascii").strip()):
                continue
            said = (zone / "temp").read_text(encoding="ascii").strip()
        except (OSError, ValueError):
            continue
        if re.fullmatch(r"[0-9]{1,7}", said, re.ASCII):  # thousandths; below zero is a broken one
            degrees = round(int(said) / 1000)
            if 0 < degrees <= MAX_CPU_TEMP:
                found.append(degrees)
    return max(found, default=None)


def _read_linux_uptime_seconds() -> int | None:
    try:
        return int(float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def _collect_docker_states() -> dict[str, str] | None:
    """The state of each container there is, or None when Docker does not say."""
    if not shutil.which("docker"):
        return None
    try:
        proc = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}|{{.Status}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        # A hung or vanished Docker daemon must not stop the rest of the snapshot.
        return None
    if proc.returncode != 0:
        return None
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "|" in line:
            name, state, status = (*line.lower().split("|", 2), "")[:3]
            # Its own check failed several times: it runs, but it does not do its work.
            out[name.strip()] = "unhealthy" if "(unhealthy)" in status else state.strip()
    return out


def _app_status(states: dict[str, str] | None, app_id: str, was_on: bool) -> tuple[bool, str]:
    """Whether an app is turned on, and how it is.

    Turning one off removes its containers. So one that is there and does not run went down, or
    was stopped by hand, and is not an app that nobody wants.
    """
    if states is None:  # without Docker nothing runs, or nobody can tell
        return was_on, "unhealthy" if was_on else "stopped"
    names = re.findall(r"^    container_name: (\S+)$", CERTIFIED_TEMPLATES[app_id], re.MULTILINE)
    found = [states[name] for name in names if name in states]
    if not found:
        return False, "stopped"
    works = states.get(f"bastion-{app_id}") == "running" and set(found) == {"running"}
    return True, "running" if works else "unhealthy"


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


def _walk(top: Path) -> Iterator[tuple[str, list[str], int | None]]:
    """Each folder, its files and its descriptor: one that turns into a link is not followed."""
    if hasattr(os, "fwalk"):
        for folder, _folders, files, fd in os.fwalk(top, follow_symlinks=False):
            yield folder, files, fd
    else:  # Windows, where only the tests run
        for folder, _folders, files in os.walk(top):
            yield folder, files, None


def collect_nextcloud_metrics(apps_root: Path, limit: float = APP_SIZE_LIMIT) -> dict[str, Any]:
    """Without the figures when not all the files were seen: half of them are no count."""
    data_dir = apps_root / "nextcloud" / "data"
    try:
        return _count_files(data_dir, limit) if data_dir.is_dir() else _files_shown(0, 0)
    except OSError:  # it went away, or the disk cannot be read
        return dict(FILES_PLACE)


def _files_shown(total_bytes: int, photos: int) -> dict[str, Any]:
    gigabytes = round(total_bytes / (1024**3), 2)
    return {"files_gb": gigabytes, "photos_synced": photos, **FILES_PLACE}


def _count_files(data_dir: Path, limit: float) -> dict[str, Any]:
    give_up = time.monotonic() + limit
    total_bytes = 0
    photos = 0
    for folder, files, fd in _walk(data_dir):
        # Each level holds a descriptor open, and the agent needs some for its own files.
        if len(Path(folder).relative_to(data_dir).parts) > MAX_DEPTH:
            return dict(FILES_PLACE)
        for name in (None, *files):  # a folder without files takes its time too
            if time.monotonic() > give_up:
                return dict(FILES_PLACE)
            if name is None:
                continue
            try:
                # Of a link, the link: where it leads to is not a file of this app.
                place = name if fd is not None else Path(folder) / name
                total_bytes += os.stat(place, dir_fd=fd, follow_symlinks=False).st_size
                if Path(name).suffix.lower() in MEDIA_EXTS:
                    photos += 1
            except OSError:
                continue
    return _files_shown(total_bytes, photos)


def app_bytes(folder: Path, limit: float = APP_SIZE_LIMIT) -> int | None:
    """What an app takes on the disk, or None when there is no such folder or no time to tell.

    The containers can change their files meanwhile. du follows no link, stays on the disk of the
    folder and counts a file with two names once. In steps of 1 MiB, because anyone on the network
    can read it, and the exact figure of the vault would tell when somebody saves a password.
    """
    if folder.is_symlink() or not folder.is_dir():
        return None
    try:
        said = subprocess.run(
            ["nice", "-n", "19", "du", "-s", "-x", "--block-size=1", "--", str(folder)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,  # the names of the files that went away meanwhile
            timeout=limit,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    figure = re.match(rb"([0-9]{1,15})\t", said)
    return -(-int(figure[1]) // MIB) * MIB if figure else None


class AppSizes:
    """Counts the files of the apps on the side: what the owner asked for does not wait for it."""

    def __init__(self, apps_root: Path) -> None:
        self.apps_root = apps_root
        self.disk_bytes: dict[str, int | None] = {}
        self.nextcloud: dict[str, Any] = dict(FILES_PLACE)
        self._wanted = threading.Event()

    def measure(self) -> None:
        for app_id in CERTIFIED_TEMPLATES:
            size = app_bytes(self.apps_root / app_id)
            self.disk_bytes = {**self.disk_bytes, app_id: size}
        self.nextcloud = collect_nextcloud_metrics(self.apps_root)

    def look_again(self) -> None:
        self._wanted.set()

    def start(self) -> None:
        threading.Thread(target=self._go_on, name="app-sizes", daemon=True).start()

    def _go_on(self) -> None:
        while True:
            self._wanted.clear()
            try:
                self.measure()
            except Exception as exc:
                print(f"bastion-agent sizes error: {exc}", file=sys.stderr, flush=True)
            self._wanted.wait(APP_SIZES_EVERY)


def usb_room(drive: Path = USB_DRIVE) -> tuple[int, int] | None:
    """(used, free) in bytes of the drive of the backups, or None without one.

    Through one descriptor: a drive that is pulled out meanwhile leaves a folder of the box at its
    place, and the figures would be those of the disk of the box.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(drive, flags)
    except OSError:
        return None
    try:
        if os.fstat(fd).st_dev == os.stat(drive.parent).st_dev:
            return None
        room = os.fstatvfs(fd)
    except OSError:
        return None
    finally:
        os.close(fd)
    return (room.f_blocks - room.f_bfree) * room.f_frsize, room.f_bavail * room.f_frsize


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
    """What the backup script says of the last backup, and nothing else that is in that file."""
    said = read_state(state_dir / "backup-status.json") or {}
    return {name: said[name] for name in BACKUP_REPORT if name in said} or None


def last_seen(snapshot_path: Path) -> dict[str, Any]:
    """Which apps were on in the snapshot that a previous agent left, as `before` takes it.

    Without this, an agent that starts while Docker is down takes all of them for turned off.
    """
    apps = (read_state(snapshot_path) or {}).get("apps")
    apps = apps if isinstance(apps, dict) else {}
    return {
        "apps": {
            app_id: {"enabled": isinstance(app, dict) and app.get("enabled") is True}
            for app_id in CERTIFIED_TEMPLATES
            for app in [apps.get(app_id)]
        }
    }


def automatic_backups(units: Path = Path("/etc/systemd/system")) -> bool | None:
    """Whether the nightly timer is on, or None when this box does not have it."""
    if not (units / "bastion-backup.timer").is_file():
        return None
    return (units / "timers.target.wants" / "bastion-backup.timer").is_symlink()


def _disks(data_root: Path, apps_root: Path) -> list[dict[str, Any]]:
    """The disk of the system, and the one of the apps when they have their own."""
    places = {"System / Data": data_root}
    try:
        if os.stat(apps_root).st_dev != os.stat(data_root).st_dev:
            places["Apps"] = apps_root
    except OSError:
        pass  # there is no folder of the apps yet
    disks = []
    for slot, place in places.items():
        disk = shutil.disk_usage(str(place))
        disks.append(
            {
                "slot": slot,
                "model": "Local Storage",
                "size_gb": round(disk.total / (1024**3)),
                "used_gb": round(disk.used / (1024**3), 1),
                "free_gb": round(disk.free / (1024**3), 1),
                "temp_c": None,
                "smart_status": "UNKNOWN",
            }
        )
    return disks


def collect_host_snapshot(
    data_root: Path = Path("/"),
    *,
    apps_root: Path | None = None,
    state_dir: Path | None = None,
    before: dict[str, Any] | None = None,
    sizes: AppSizes | None = None,
) -> dict[str, Any]:
    """What the box is doing now. `before` is the last snapshot, for what Docker does not say.

    Without `sizes`, which the daemon fills on the side, the files of the apps are counted here.
    """
    ram_total, ram_used = _read_linux_ram_mb()
    docker_map = _collect_docker_states()
    resolved_apps = apps_root or Path(os.environ.get("BASTION_APPS_ROOT", "/srv/bastion/apps"))
    resolved_state = state_dir or Path("/var/lib/bastion")
    # A folder with something in it is still the disk of the box: only a mounted drive counts.
    usb_connected = os.path.ismount(USB_DRIVE.as_posix())
    usb_used, usb_free = (usb_connected and usb_room()) or (None, None)
    if sizes is None:
        sizes = AppSizes(resolved_apps)
        sizes.measure()

    cpu_times = _read_linux_cpu_times()
    last = before["apps"] if before else {}
    on, status = {}, {}
    for app_id in CERTIFIED_TEMPLATES:
        was_on = bool(last.get(app_id, {}).get("enabled"))
        on[app_id], status[app_id] = _app_status(docker_map, app_id, was_on)

    snap: dict[str, Any] = {
        "agent_version": __version__,
        "collected_at": datetime.now(UTC).isoformat(),
        "compose_guard_available": find_compose_guard() is not None,
        "uptime_seconds": _read_linux_uptime_seconds(),
        "cpu_times": cpu_times,
        "automatic_backups": automatic_backups(),
        "hardware": {
            "profile": f"BastionOS Live ({platform.machine()} · Linux)",
            "cpu_percent": _cpu_percent(before.get("cpu_times") if before else None, cpu_times),
            "cpu_temp_c": _read_linux_cpu_temp(),
            "ram_total_mb": ram_total,
            "ram_used_mb": ram_used,
            "ollama_loaded": False,
            "ollama_model": os.environ.get("BASTION_OLLAMA_MODEL", "llama3.2:3b"),
            "raid_status": "UNKNOWN",
            "disks": _disks(data_root, resolved_apps),
            "usb_backup_connected": usb_connected,
            "usb_backup_label": "bastion-usb" if usb_connected else None,
            "usb_backup_used_bytes": usb_used,
            "usb_backup_free_bytes": usb_free,
        },
        "apps": {
            "nextcloud": {
                "id": "nextcloud",
                "enabled": on["nextcloud"],
                "status": status["nextcloud"],
                "version": "30.0.4",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": sizes.nextcloud,
            },
            "adguard": {
                "id": "adguard",
                "enabled": on["adguard"],
                "status": status["adguard"],
                "version": "0.107.55",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": collect_adguard_metrics() if status["adguard"] == "running" else {},
            },
            "vaultwarden": {
                "id": "vaultwarden",
                "enabled": on["vaultwarden"],
                "status": status["vaultwarden"],
                "version": "1.38.0",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
            "uptime-kuma": {
                "id": "uptime-kuma",
                "enabled": on["uptime-kuma"],
                "status": status["uptime-kuma"],
                "version": "2.5.14",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
            "syncthing": {
                "id": "syncthing",
                "enabled": on["syncthing"],
                "status": status["syncthing"],
                "version": "2.2.0",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
            "actual-budget": {
                "id": "actual-budget",
                "enabled": on["actual-budget"],
                "status": status["actual-budget"],
                "version": "26.12.0",
                "ram_mb": 0,
                "auto_heal_attempts": 0,
                "needs_attention": False,
                "extra": {},
            },
        },
    }
    for app_id, app in snap["apps"].items():
        app["disk_bytes"] = sizes.disk_bytes.get(app_id)
    if script_reads_it(Path(BACKUP_SCRIPT)):
        snap["backup_policy"] = read_policy(policy_path())  # None: there is one, and it is damaged
    backup_info = collect_backup_status(resolved_state)
    if backup_info:
        snap["backup"] = backup_info
    return snap


def write_snapshot_atomic(
    snapshot_path: Path,
    data_root: Path = Path("/"),
    *,
    apps_root: Path | None = None,
    before: dict[str, Any] | None = None,
    sizes: AppSizes | None = None,
) -> dict[str, Any]:
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snap = collect_host_snapshot(
        data_root=data_root,
        apps_root=apps_root,
        state_dir=snapshot_path.parent,
        before=before,
        sizes=sizes,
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
