"""The heat of the processor comes from its own sensor, or is unknown: never a guess."""

from __future__ import annotations

from pathlib import Path

import pytest

from bastion_agent import collector


def zones(root: Path, *sensors: tuple[str, str | bytes | None]) -> int | None:
    for number, (kind, said) in enumerate(sensors):
        zone = root / f"thermal_zone{number}"
        zone.mkdir()
        (zone / "type").write_text(f"{kind}\n", encoding="utf-8")
        if said is not None:
            raw = said if isinstance(said, bytes) else said.encode()
            (zone / "temp").write_bytes(raw)
    return collector._read_linux_cpu_temp(root)


def test_the_processor_is_found_wherever_its_sensor_is(tmp_path: Path) -> None:
    sensors = [("acpitz", "27800\n"), ("iwlwifi_1", "99000\n"), ("x86_pkg_temp", "46000\n")]
    assert zones(tmp_path, *sensors) == 46


@pytest.mark.parametrize("kind", ["cpu-thermal", "cpu_thermal", "soc-thermal", "TCPU", "k10temp"])
def test_the_names_that_other_boards_give_it(tmp_path: Path, kind: str) -> None:
    assert zones(tmp_path, (kind, "51499")) == 51


def test_the_hottest_one_counts_and_a_broken_one_does_not_hide_it(tmp_path: Path) -> None:
    sensors = [("cpu0-thermal", "61000"), ("cpu1-thermal", "83000"), ("cpu2-thermal", None)]
    assert zones(tmp_path, *sensors, ("cpu3-thermal", "-274000")) == 83


@pytest.mark.parametrize(
    "said",
    [
        "", "hot", "0", "400", "-5000", "125600", "9" * 30, "4_5000", "46000.5", "nan",
        "\u0664\u0666\u0660\u0660\u0660", b"\xff\xfe", "46000\n47000",
    ],
)  # fmt: skip
def test_what_is_not_a_reading_is_unknown(tmp_path: Path, said: str | bytes) -> None:
    assert zones(tmp_path, ("x86_pkg_temp", said)) is None


def test_the_sensor_of_something_else_is_not_the_processor(tmp_path: Path) -> None:
    assert zones(tmp_path, ("acpitz", "27800"), ("pch_cannonlake", "55000"), ("", "50000")) is None


def test_a_box_without_sensors(tmp_path: Path) -> None:
    assert zones(tmp_path) is None
    assert collector._read_linux_cpu_temp(tmp_path / "missing") is None
