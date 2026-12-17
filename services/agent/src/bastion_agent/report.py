"""Pure Markdown summary of an appliance ``snapshot.json``.

Only fields the agent actually measures are printed. App ``extra`` data (allowed
domains, share paths) is never included. SMART, RAID and CPU usage are not measured
by the collector yet, so they are left out, as are temperatures.
"""

from __future__ import annotations

from typing import Any

_ESCAPES = str.maketrans(
    {c: f"\\{c}" for c in "\\`*_[]|~#"} | {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
)


def _text(value: Any, default: str = "unknown") -> str:
    if not isinstance(value, str):
        return default
    flat = " ".join("".join(ch if ch.isprintable() else " " for ch in value).split())
    return flat.translate(_ESCAPES).replace("@", "@​") or default


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if 0 <= value < float("inf") else None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _uptime(value: Any) -> str:
    seconds = _number(value)
    if seconds is None:
        return "unknown"
    days, rest = divmod(int(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    return f"{days}d {hours}h {rest // 60}m"


def _ram(hardware: dict[str, Any]) -> str:
    used, total = _number(hardware.get("ram_used_mb")), _number(hardware.get("ram_total_mb"))
    if used is None or not total:
        return "unknown"
    return f"{used / 1024:.1f} / {total / 1024:.1f} GiB ({used / total * 100:.0f}%)"


def _disk(disk: dict[str, Any]) -> str:
    name = _text(disk.get("slot"), "disk")
    used, size = _number(disk.get("used_gb")), _number(disk.get("size_gb"))
    if used is None or not size:
        return f"- {name}: usage unknown"
    return f"- {name}: {used:.1f} of {size:.0f} GiB ({used / size * 100:.0f}%)"


def format_snapshot_markdown(snapshot: dict[str, Any]) -> str:
    """Render services, compose-guard availability, disks, RAM and uptime."""
    data = _dict(snapshot)
    hardware = _dict(data.get("hardware"))
    guard = data.get("compose_guard_available")
    lines = [
        "# BastionOS appliance status",
        "",
        f"Collected: {_text(data.get('collected_at'))}",
        "",
        f"- Uptime: {_uptime(data.get('uptime_seconds'))}",
        f"- RAM: {_ram(hardware)}",
        f"- compose-guard: {'available' if guard is True else 'NOT AVAILABLE'}",
        "",
        "## Services",
    ]
    apps = _dict(data.get("apps"))
    for app_id, raw in sorted(apps.items(), key=lambda item: str(item[0])):
        app = _dict(raw)
        attention = " (needs attention)" if app.get("needs_attention") is True else ""
        lines.append(f"- {_text(str(app_id))}: {_text(app.get('status'))}{attention}")
    if not apps:
        lines.append("- None reported")

    lines += ["", "## Disks"]
    disks = hardware.get("disks")
    rows = [_disk(d) for d in disks if isinstance(d, dict)] if isinstance(disks, list) else []
    lines += rows or ["- None reported"]
    return "\n".join(lines) + "\n"
