"""The Markdown status formatter for appliance snapshots."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from bastion_agent import collector
from bastion_agent.report import format_snapshot_markdown

SNAPSHOT = {
    "collected_at": "2026-12-16T10:00:00+00:00",
    "compose_guard_available": True,
    "uptime_seconds": 90061,
    "hardware": {
        "ram_total_mb": 16384,
        "ram_used_mb": 4096,
        "disks": [{"slot": "System / Data", "size_gb": 500, "used_gb": 125.0}],
    },
    "apps": {
        "nextcloud": {"status": "running", "needs_attention": False},
        "adguard": {
            "status": "stopped",
            "needs_attention": True,
            "extra": {"allowed_domains": ["private.example.com"]},
        },
    },
}


def test_formats_services_guard_disks_ram_and_uptime() -> None:
    original = copy.deepcopy(SNAPSHOT)
    text = format_snapshot_markdown(SNAPSHOT)
    assert "Collected: 2026-12-16T10:00:00+00:00" in text
    assert "- Uptime: 1d 1h 1m" in text
    assert "- RAM: 4.0 / 16.0 GiB (25%)" in text
    assert "- compose-guard: available" in text
    assert "- adguard: stopped (needs attention)\n- nextcloud: running\n" in text
    assert "- System / Data: 125.0 of 500 GiB (25%)" in text
    assert "private.example.com" not in text
    assert SNAPSHOT == original


@pytest.mark.parametrize("value", [False, None, "yes"])
def test_guard_is_only_available_when_explicitly_true(value: object) -> None:
    text = format_snapshot_markdown({**SNAPSHOT, "compose_guard_available": value})
    assert "- compose-guard: NOT AVAILABLE" in text


@pytest.mark.parametrize(
    "snapshot",
    [
        {},
        None,
        {"hardware": "x", "apps": [], "uptime_seconds": -1},
        {"hardware": {"ram_total_mb": 0, "ram_used_mb": True, "disks": "x"}},
    ],
)
def test_missing_or_malformed_data_is_reported_as_unknown(snapshot: object) -> None:
    text = format_snapshot_markdown(snapshot)  # type: ignore[arg-type]
    assert "- Uptime: unknown" in text
    assert "- RAM: unknown" in text
    assert "## Services\n- None reported" in text
    assert "## Disks\n- None reported" in text


def test_text_from_the_snapshot_cannot_inject_markdown() -> None:
    hostile = {"apps": {"a\n## Fake": {"status": "<img src=x> [x](http://example.com) @someone"}}}
    text = format_snapshot_markdown(hostile)
    assert "\n## Fake" not in text
    assert "<img" not in text
    assert "[x](" not in text
    assert "@someone" not in text


def test_collected_snapshot_carries_uptime(tmp_path: Path) -> None:
    snap = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)
    assert "- Uptime: " in format_snapshot_markdown(snap)
    assert snap["uptime_seconds"] is None or snap["uptime_seconds"] >= 0


def test_collector_does_not_invent_hardware_health(tmp_path: Path) -> None:
    snap = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)
    hardware = snap["hardware"]
    assert hardware["cpu_percent"] is None
    assert hardware["raid_status"] == "UNKNOWN"
    assert hardware["disks"][0]["smart_status"] == "UNKNOWN"
    assert hardware["disks"][0]["temp_c"] is None
