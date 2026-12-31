"""Backups, restores and image pulls outlast a normal command."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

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
    seen: list[object] = []
    real = executor.subprocess.Popen

    class Quick(real):
        def __init__(self, _cmd: list[str], **kwargs: object) -> None:
            super().__init__([sys.executable, "-c", "print('done')"], **kwargs)

        def communicate(self, *args: object, timeout: float | None = None) -> tuple[str, str]:
            seen.append(timeout)
            return super().communicate(*args, timeout=timeout)

    monkeypatch.setattr(executor.subprocess, "Popen", Quick)

    result = executor.default_runner(command, None)

    assert seen == [seconds]
    assert (result.returncode, result.stdout.strip(), result.stderr) == (0, "done", "")


@pytest.mark.skipif(sys.platform == "win32", reason="needs groups of processes")
def test_a_command_that_takes_too_long_leaves_nothing_running(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """What a script had started went on with its lock, and the next backups waited for it."""
    monkeypatch.setattr(executor, "command_timeout", lambda _cmd: 1)
    child = tmp_path / "child"
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        script = f"timeout --foreground 60 sleep 60 & echo $! > '{child}'; wait"
        executor.default_runner(["bash", "-c", script], None)
    assert time.monotonic() - start < 10

    pid = int(child.read_text(encoding="utf-8"))
    for _ in range(100):
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True).stdout
        if not state.strip() or state.strip().startswith(b"Z"):
            break
        time.sleep(0.05)
    else:
        os.kill(pid, 9)
        pytest.fail("it is still running")
