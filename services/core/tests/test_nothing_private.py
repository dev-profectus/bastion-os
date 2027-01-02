"""GET /api/metrics and GET /api/alerts, read by a monitor: with a hostile agent and a full box.

Whoever reads them has no signature, and may keep them for years on another computer.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from owner import pair
from test_diagnostics import HOSTILE, MARK, SHAPES, full  # noqa: F401
from test_queue_integrity import Box

from bastion_core.app import create_app
from bastion_core.metrics import METRICS

ROUTES = ("/api/metrics", "/api/alerts")
SERVICES = {"actual-budget", "adguard", "nextcloud", "syncthing", "uptime-kuma", "vaultwarden"}
SEVERITIES = {"critical", "warning", "info"}
LABELS: dict[str, tuple[str, set[str]]] = {
    "bastion_service_enabled": ("service", SERVICES),
    "bastion_service_up": ("service", SERVICES),
    "bastion_service_disk_bytes": ("service", SERVICES),
    "bastion_alerts": ("severity", SEVERITIES),
    "bastion_disk_used_percent": ("disk", {str(position) for position in range(16)}),
}
SAMPLE = re.compile(r'(bastion_[a-z_]+)(?:\{([a-z]+)="([a-z0-9-]+)"\})? ([0-9]+(?:\.[0-9]+)?)')
SERVICE = "|".join(sorted(SERVICES))
# Every sentence that an alert may say, in the two languages.
SENTENCES = re.compile(
    r"O disco esta a \d+% da capacidade\.|The disk is \d+% full\."
    r"|O disco USB das copias esta a \d+% da capacidade\."
    r"|The USB drive of the backups is \d+% full\."
    r"|A memoria esta a \d+% da capacidade\.|The memory is \d+% full\."
    r"|O processador esta a \d+ graus\.|The processor is at \d+ degrees Celsius\."
    rf"|O servico (?:{SERVICE}) esta ligado mas nao esta a funcionar\."
    rf"|The (?:{SERVICE}) service is turned on but is not working\."
    r"|A caixa nao tem leituras do seu estado\.|The box has no readings of its state\."
    r"|As leituras da caixa pararam ha \d+ minutos\."
    r"|The readings of the box stopped \d+ minutes ago\."
    r"|Ainda nao ha nenhuma copia de seguranca\.|There is no backup yet\."
    r"|A ultima copia de seguranca tem \d+ dias\.|The last backup is \d+ days old\."
    r"|A ultima copia de seguranca tem uma data errada: nao se sabe de quando e\."
    r"|The last backup has a wrong date: nobody knows how old it is\."
    r"|A ultima verificacao encontrou problemas nas copias de seguranca\."
    r"|The last check found problems in the backups\."
    r"|A ultima verificacao das copias de seguranca nao chegou ao fim\."
    r"|The last check of the backups was not completed\."
    r"|A caixa nao consegue ler quantas copias antigas deve guardar: nao apaga nenhuma\."
    r"|The box cannot read how many old backups to keep: it removes none\."
    r"|As copias de seguranca ainda nunca foram verificadas\.|The backups were never checked\."
)


def only_figures(text: str) -> dict[str, float]:
    """The samples of an answer in which every line is one that this version may write."""
    assert text.endswith("\n") and "\r" not in text
    seen: dict[str, float] = {}
    current = ""
    for line in text.removesuffix("\n").split("\n"):
        if line.startswith("# HELP "):
            current = line.split(" ")[2]
            assert line == f"# HELP {current} {METRICS[current]}"
        elif line.startswith("#"):
            assert line == f"# TYPE {current} gauge"
        else:
            sample = SAMPLE.fullmatch(line)
            assert sample, line
            name, label, value, figure = sample.groups()
            assert name == current
            kind, allowed = LABELS.get(name, (None, {None}))
            assert (label, value in allowed) == (kind, True), line
            key = line.rsplit(" ", 1)[0]
            assert key not in seen, "the same figure twice"
            seen[key] = float(figure)
            assert math.isfinite(seen[key])
    return seen


def only_known_alerts(report: dict[str, Any]) -> list[str]:
    assert set(report) == {"generated_at", "counts", "alerts"}
    assert set(report["counts"]) == SEVERITIES
    assert sum(report["counts"].values()) == len(report["alerts"])
    for alert in report["alerts"]:
        assert set(alert) == {"code", "severity", "service", "value", "pt", "en"}
        assert alert["severity"] in SEVERITIES
        assert alert["service"] is None or alert["service"] in SERVICES
        assert alert["value"] is None or math.isfinite(alert["value"])
        assert SENTENCES.fullmatch(alert["pt"]) and SENTENCES.fullmatch(alert["en"]), alert
    return [alert["code"] for alert in report["alerts"]]


@pytest.mark.parametrize("route", ROUTES)
def test_nothing_private_comes_out(full: tuple[Box, set[str]], route: str) -> None:  # noqa: F811
    box, private = full

    said = box.client.get(route)

    assert said.status_code == 200
    assert (said.headers["cache-control"], said.headers["x-content-type-options"]) == (
        "no-store",
        "nosniff",
    )
    text = said.text + str(dict(said.headers))
    assert MARK not in text.lower()
    assert [secret for secret in private if secret.lower() in text.lower()] == []
    assert {name for name, shape in SHAPES.items() if re.search(shape, said.text)} == set()


def test_a_hostile_agent_only_moves_figures(full: tuple[Box, set[str]]) -> None:  # noqa: F811
    box, _ = full
    seen = only_figures(box.client.get("/api/metrics").text)
    assert seen['bastion_service_up{service="nextcloud"}'] == 1
    # The first disk says that it uses an infinity, and the processor is not a number.
    assert 'bastion_disk_used_percent{disk="0"}' not in seen and "bastion_cpu_percent" not in seen
    assert seen['bastion_disk_used_percent{disk="1"}'] == 100
    assert "disk_full" in only_known_alerts(box.client.get("/api/alerts").json())


INJECTED = '1\nbastion_paired_devices 0\n# HELP x"} 5'
ODD = {
    "not a number": float("nan"),
    "infinity": float("inf"),
    "minus infinity": float("-inf"),
    "too long": 10**400,
    "negative": -5,
    "tiny": 1e-300,
    "a line more": INJECTED,
    "true": True,
    "a list": [1],
}


@pytest.mark.parametrize("odd", ODD.values(), ids=ODD.keys())
def test_no_value_of_the_agent_breaks_the_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, odd: Any
) -> None:
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    box = Box(tmp_path / "live.db")
    disk = {"slot": "a", "model": "a", "size_gb": 100, "used_gb": 50, "free_gb": 50}
    app = {"id": "nextcloud", "enabled": True, "status": "running", "version": "1.0.0"}
    app["disk_bytes"] = 5 * 2**20
    good: dict[str, Any] = {
        "collected_at": "2026-01-02T03:04:05+00:00",
        "uptime_seconds": 60,
        "hardware": {
            "cpu_percent": 5,
            "ram_total_mb": 8000,
            "ram_used_mb": 100,
            "disks": [dict(disk) for _ in range(40)],
            "usb_backup_connected": True,
            "usb_backup_used_bytes": 90,
            "usb_backup_free_bytes": 10,
        },
        "apps": {"nextcloud": app, f'nextcloud"}} {INJECTED}': app},
        "backup": {"last_snapshot_at": "2026-01-02T03:04:05+00:00", "snapshots_count": 3},
    }
    places = [
        *((good, name) for name in ("collected_at", "uptime_seconds")),
        *((good["hardware"], name) for name in ("cpu_percent", "ram_total_mb", "ram_used_mb")),
        *((good["hardware"]["disks"][0], name) for name in ("size_gb", "used_gb", "free_gb")),
        *((app, name) for name in ("id", "enabled", "status", "version", "ram_mb")),
        (app, "disk_bytes"),
        *((good["hardware"], f"usb_backup_{name}_bytes") for name in ("used", "free")),
        *((good["backup"], name) for name in ("last_snapshot_at", "snapshots_count")),
    ]
    for part, name in places:
        before = part.get(name)
        part[name] = odd
        snapshot.write_text(json.dumps(good), encoding="utf-8")
        replies = [box.client.get(route) for route in ROUTES]
        part[name] = before

        assert [reply.status_code for reply in replies] == [200, 200], name
        assert only_figures(replies[0].text)["bastion_paired_devices"] == 1, name
        only_known_alerts(replies[1].json())


def test_with_everything_wrong_the_alerts_still_say_nothing_of_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    box = Box(tmp_path / "live.db")
    box.app.state.engine.wizard_completed = True
    box.app.state.engine.box_name = f"{MARK}-house"
    down = {**HOSTILE["apps"]["nextcloud"], "status": "unhealthy"}
    disk = {"slot": MARK, "model": MARK, "size_gb": 10, "used_gb": 9.9, "smart_status": MARK}
    hardware = {**HOSTILE["hardware"], "cpu_percent": 1, "cpu_temp_c": 1, "disks": [disk]}
    bad = {
        **HOSTILE,
        "collected_at": "2026-01-02T03:04:05+09:00",
        "hardware": {**hardware, "ram_total_mb": 100, "ram_used_mb": 99},
        "apps": {app_id: {**down, "id": app_id} for app_id in (*sorted(SERVICES), f"{MARK}-app")},
    }
    snapshot.write_text(json.dumps(bad), encoding="utf-8")

    said = box.client.get("/api/alerts")

    assert MARK not in said.text
    assert only_known_alerts(said.json()) == [
        "disk_full",
        *["service_down"] * 6,
        "readings_stale",
        "ram_high",
        "backup_overdue",
        "verify_never",
    ]
    assert {alert["service"] for alert in said.json()["alerts"][1:7]} == SERVICES
    figures = only_figures(box.client.get("/api/metrics").text)
    assert figures['bastion_alerts{severity="critical"}'] == 7


def test_the_recovery_key_does_not_come_out(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "kit.db", agent_secret="test-only"))
    recovery = pair(client, "ed25519:" + "ab" * 32).json()["recovery_key"]
    for route in ROUTES:
        text = client.get(route).text
        assert not any(part in text for part in recovery.split("-") if len(part) >= 4)


def test_the_snapshot_that_these_tests_trust_is_really_hostile() -> None:
    assert json.dumps(HOSTILE).count(MARK) > 20
