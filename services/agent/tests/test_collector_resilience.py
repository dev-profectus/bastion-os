"""The snapshot keeps flowing when Docker or AdGuard Home misbehave."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bastion_agent import collector


@pytest.mark.parametrize(
    "error",
    [
        subprocess.TimeoutExpired(cmd="docker ps", timeout=10),
        FileNotFoundError("docker"),
        PermissionError("docker.sock"),
    ],
    ids=["timeout", "missing-binary", "permission"],
)
def test_docker_failures_yield_no_states(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    monkeypatch.setattr(collector.shutil, "which", lambda _name: "/usr/bin/docker")

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise error

    monkeypatch.setattr(collector.subprocess, "run", boom)
    assert collector._collect_docker_states() == {}


@pytest.mark.parametrize(
    ("stats", "filtering", "expected"),
    [
        ({"num_dns_queries": None, "num_blocked_filtering": "n/a"}, {}, (0, 0, [])),
        ({"num_dns_queries": "120", "num_blocked_filtering": 7.9}, {}, (120, 7, [])),
        ({"num_dns_queries": -5, "num_blocked_filtering": True}, {}, (0, 0, [])),
        ({}, {"user_rules": "@@||example.org^"}, (0, 0, [])),
        ({}, {"user_rules": ["@@||example.org^", 42, "||ads.example^"]}, (0, 0, ["example.org"])),
    ],
)
def test_odd_adguard_values_never_raise(
    monkeypatch: pytest.MonkeyPatch,
    stats: dict[str, Any],
    filtering: dict[str, Any],
    expected: tuple[int, int, list[str]],
) -> None:
    replies = {
        "/control/stats": stats,
        "/control/status": {},
        "/control/filtering/status": filtering,
    }
    monkeypatch.setattr(collector, "_adguard_get_json", lambda path: replies[path])
    metrics = collector.collect_adguard_metrics()
    assert (
        metrics["queries_today"],
        metrics["blocked_today"],
        metrics["allowed_domains"],
    ) == expected


def test_snapshot_is_written_while_docker_hangs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(collector.shutil, "which", lambda _name: "/usr/bin/docker")

    def hang(*_args: Any, **_kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="docker ps", timeout=10)

    monkeypatch.setattr(collector.subprocess, "run", hang)
    target = tmp_path / "state" / "snapshot.json"
    collector.write_snapshot_atomic(target, tmp_path, apps_root=tmp_path / "apps")
    snap = json.loads(target.read_text(encoding="utf-8"))
    assert "hardware" in snap
    assert not (tmp_path / "state" / "snapshot.json.tmp").exists()
