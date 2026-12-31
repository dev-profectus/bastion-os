"""Backups, restores and image pulls outlast a normal command."""

from __future__ import annotations

import subprocess

import pytest

from bastion_agent import executor


@pytest.mark.parametrize(
    "command, seconds",
    [
        (["/usr/local/sbin/bastion-backup.sh"], 6 * 3600),
        (["/usr/local/sbin/bastion-restore.sh"], 6 * 3600),
        (["docker", "compose", "pull"], 1800),
        (["docker", "compose", "up", "-d"], 1800),  # the first one downloads the image
        (["docker", "compose", "down"], 180),
        (["docker", "inspect", "bastion-adguard"], 180),
    ],
)
def test_each_command_gets_the_time_it_needs(
    monkeypatch: pytest.MonkeyPatch, command: list[str], seconds: int
) -> None:
    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)

    executor.default_runner(command, None)

    assert seen["timeout"] == seconds
