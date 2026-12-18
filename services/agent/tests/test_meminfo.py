"""RAM comes from /proc/meminfo or is reported unknown (None); it is never invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from bastion_agent import collector
from bastion_agent.report import format_snapshot_markdown

GOOD = "MemTotal:        8000000 kB\nMemFree:          500000 kB\nMemAvailable:    6000000 kB\n"


def _meminfo(tmp_path: Path, content: str | bytes) -> Path:
    path = tmp_path / "meminfo"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def test_reads_total_and_used(tmp_path: Path) -> None:
    assert collector._read_linux_ram_mb(_meminfo(tmp_path, GOOD)) == (7812, 1953)


def test_missing_file_is_unknown(tmp_path: Path) -> None:
    assert collector._read_linux_ram_mb(tmp_path / "missing") == (None, None)


def test_unreadable_path_is_unknown(tmp_path: Path) -> None:
    # A directory raises IsADirectoryError/PermissionError on read: an OSError like EACCES.
    assert collector._read_linux_ram_mb(tmp_path) == (None, None)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("", (None, None)),
        (b"\xff\xfe\x00garbage\n", (None, None)),
        ("MemTotal: lots kB\nMemAvailable: 10 kB\n", (None, None)),
        ("MemTotal: 0 kB\nMemAvailable: 0 kB\n", (None, None)),
        ("MemAvailable: 6000000 kB\n", (None, None)),
        ("MemTotal: 8000000 kB\n", (7812, None)),
        ("MemTotal: 8000000 kB\nMemAvailable: -5 kB\n", (7812, None)),
        ("MemTotal: 8000000 kB\nMemAvailable: 9000000 kB\n", (7812, None)),
    ],
    ids=[
        "empty",
        "binary",
        "non-numeric-total",
        "zero-total",
        "no-total",
        "no-available",
        "negative-available",
        "available-above-total",
    ],
)
def test_malformed_meminfo_never_yields_guessed_values(
    tmp_path: Path, content: str | bytes, expected: tuple
) -> None:
    assert collector._read_linux_ram_mb(_meminfo(tmp_path, content)) == expected


def test_snapshot_and_report_carry_unknown_ram(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing"
    reader = collector._read_linux_ram_mb
    monkeypatch.setattr(collector, "_read_linux_ram_mb", lambda: reader(missing))
    monkeypatch.setattr(collector, "_collect_docker_states", dict)
    snap = collector.collect_host_snapshot(
        tmp_path, apps_root=tmp_path / "apps", state_dir=tmp_path / "state"
    )
    assert snap["hardware"]["ram_total_mb"] is None
    assert snap["hardware"]["ram_used_mb"] is None
    assert "- RAM: unknown" in format_snapshot_markdown(snap)
