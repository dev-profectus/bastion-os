"""The CPU is measured between two snapshots, and unknown is never reported as idle."""

from __future__ import annotations

from pathlib import Path

import pytest

from bastion_agent import collector

# A processor with an idle time of 700 (idle and iowait) in 1000. The last two are already in user.
STAT = "cpu  200 10 60 690 10 5 15 10 150 9\ncpu0 200 10 60 690 10 5 15 10 150 9\nintr 1\n"


def times(tmp_path: Path, text: str) -> dict[str, int] | None:
    stat = tmp_path / "stat"
    stat.write_text(text, encoding="utf-8")
    return collector._read_linux_cpu_times(stat)


def test_the_times_of_all_the_processors(tmp_path: Path) -> None:
    assert times(tmp_path, STAT) == {"idle": 700, "total": 1000}


@pytest.mark.parametrize("text", ["", "cpu", "cpu a b c d e", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2 3"])
def test_what_is_not_the_expected_file_is_unknown(tmp_path: Path, text: str) -> None:
    assert times(tmp_path, text) is None
    assert collector._read_linux_cpu_times(tmp_path / "missing") is None


@pytest.mark.parametrize(
    "idle, total, expected",
    [
        (700 + 75, 1000 + 100, 25.0),
        (700 + 100, 1000 + 100, 0.0),
        (700, 1000 + 100, 100.0),
        (700 + 2, 1000 + 3, 33.3),
        (700, 1000, None),  # no time went by
        (690, 1000 + 100, None),  # the counters went back
        (900, 1000 + 100, None),
        (5, 10, None),  # the box was restarted
    ],
)
def test_the_percentage_between_two_snapshots(
    idle: int, total: int, expected: float | None
) -> None:
    before = {"idle": 700, "total": 1000}
    assert collector._cpu_percent(before, {"idle": idle, "total": total}) == expected


def test_the_first_snapshot_does_not_know_and_the_next_one_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    readings = iter([{"idle": 0, "total": 0}, {"idle": 60, "total": 100}, None, None])
    monkeypatch.setattr(collector, "_read_linux_cpu_times", lambda: next(readings))
    target, snap, seen = tmp_path / "snapshot.json", None, []
    for _ in range(4):
        snap = collector.write_snapshot_atomic(target, tmp_path, apps_root=tmp_path, before=snap)
        seen.append(snap["hardware"]["cpu_percent"])
    assert seen == [None, 40.0, None, None]


@pytest.mark.skipif(not Path("/proc/stat").is_file(), reason="needs Linux")
def test_on_a_real_linux(tmp_path: Path) -> None:
    before = {"cpu_times": {"idle": 0, "total": 0}, "apps": {}}  # since the box started
    snap = collector.collect_host_snapshot(
        tmp_path, apps_root=tmp_path, state_dir=tmp_path, before=before
    )
    assert 0 <= snap["hardware"]["cpu_percent"] <= 100
