"""The processor, the memory and the fullest disk over the last 24 hours.

A ring of 288 places in the database, one for each five minutes of a day. A place is used again the
next day, so the table cannot grow, whatever the clock of the box does. It only holds numbers.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel

from bastion_core.alerts import STALE_AFTER, disk_percent, ram_percent
from bastion_core.diagnostics import AgentReport, _number
from bastion_core.models import ApplianceState

logger = logging.getLogger(__name__)

INTERVAL_SECONDS = 300
MAX_HOURS = 24
PLACES = MAX_HOURS * 3600 // INTERVAL_SECONDS
# More often than it keeps one, so that a box that has just started does not wait for the first.
LOOK_EVERY_SECONDS = 30.0


class HistorySample(BaseModel):
    """What was not measured is None here, and is left out of the answer."""

    at: datetime
    cpu_percent: float | None = None
    ram_percent: float | None = None
    disk_percent: float | None = None


class MetricsHistory(BaseModel):
    generated_at: datetime
    hours: int
    interval_seconds: int = INTERVAL_SECONDS
    samples: list[HistorySample]


def percent(value: object) -> float | None:
    """A share between 0 and 100, or None for anything else: NaN, infinity and text too."""
    number = _number(value)
    return number if number is not None and 0 <= number <= 100 else None


def take(state: ApplianceState, agent: AgentReport, *, now: datetime) -> HistorySample | None:
    """One sample of a fresh reading, or None when there is none to keep.

    The last snapshot of an agent that stopped would draw a flat line that nobody measured.
    """
    if state.telemetry == "waiting":
        return None
    taken_at = now
    if state.telemetry == "live":
        if agent.collected_at is None:
            return None
        if not timedelta(minutes=-1) <= now - agent.collected_at <= STALE_AFTER:
            return None
        taken_at = agent.collected_at
    disks = [p for disk in state.hardware.disks if (p := disk_percent(disk)) is not None]
    sample = HistorySample(
        at=taken_at.replace(microsecond=0),
        cpu_percent=percent(state.hardware.cpu_percent),
        ram_percent=percent(ram_percent(state)),
        disk_percent=percent(max(disks, default=None)),
    )
    measured = (sample.cpu_percent, sample.ram_percent, sample.disk_percent)
    return sample if any(value is not None for value in measured) else None


def period(moment: datetime) -> int:
    """The five minutes that a moment belongs to, counted since 1970."""
    return int(moment.timestamp()) // INTERVAL_SECONDS


def report(
    rows: list[tuple[int, object, object, object]], *, hours: int, now: datetime
) -> MetricsHistory:
    """The rows are checked again: the database is a file that others on the box may have edited."""
    samples = []
    for taken_at, *values in rows:
        cpu, ram, disk = (percent(value) for value in values)
        if (cpu, ram, disk) != (None, None, None):
            at = datetime.fromtimestamp(taken_at, UTC)
            samples.append(
                HistorySample(at=at, cpu_percent=cpu, ram_percent=ram, disk_percent=disk)
            )
    return MetricsHistory(generated_at=now.replace(microsecond=0), hours=hours, samples=samples)


async def keep_looking(look: Callable[[], object]) -> None:
    """Runs beside the API, so that there is a history of when nobody had the app open."""
    while True:
        try:
            await asyncio.to_thread(look)
        except Exception as exc:  # a full disk, or a locked database: the next time, then
            logger.warning("No sample was kept for the history: %s", exc)
        await asyncio.sleep(LOOK_EVERY_SECONDS)
