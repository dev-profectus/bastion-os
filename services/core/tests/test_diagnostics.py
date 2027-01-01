"""GET /api/diagnostics: the owner may hand it to a stranger, so nothing of theirs is in it."""

from __future__ import annotations

import hashlib
import json
import re
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import get_args

import httpx
import pytest
from fastapi.testclient import TestClient
from home_network import running
from owner import pair
from test_queue_integrity import Box

from bastion_core import __version__
from bastion_core.app import create_app
from bastion_core.crypto import response_signing_message, verify_ed25519
from bastion_core.diagnostics import ServiceId, to_markdown
from bastion_core.models import ActionTier
from bastion_core.serve import publish_certificate
from bastion_core.tls import CERT_NAME

MARK = "canary"
# Every place in the snapshot that holds text, written by an agent that wants to be read outside.
HOSTILE = {
    "agent_version": f"1.10.1\n{MARK}-agent",
    "collected_at": f"{MARK}-moment",
    "uptime_seconds": f"{MARK}-uptime",
    "compose_guard_available": f"{MARK}-guard",
    f"{MARK}-key": f"{MARK}-value",
    "hardware": {
        "profile": f"{MARK}-profile",
        "cpu_percent": float("nan"),
        "cpu_temp_c": 10**400,
        "ram_total_mb": 10**30,
        "ram_used_mb": 5,
        "ollama_model": f"{MARK}-model",
        "raid_status": f"HEALTHY ({MARK}-raid)",
        "disks": [
            {
                "slot": f"{MARK}-slot",
                "model": f"{MARK}-serial",
                "size_gb": 500,
                "used_gb": float("inf"),
                "smart_status": f"PASSED {MARK}-smart",
            },
            {"slot": "b", "model": "b", "size_gb": 1, "used_gb": 1, "smart_status": MARK},
        ],
        "usb_backup_label": f"{MARK}-label",
    },
    "apps": {
        "nextcloud": {
            "id": "nextcloud",
            "enabled": True,
            "status": "running",
            "version": f"30.0.4 {MARK}-version",
            "health_message_pt": f"{MARK}-mensagem",
            "health_message_en": f"{MARK}-message",
            "extra": {"url": f"https://{MARK}-app.example.org", "admin_password": f"{MARK}-extra"},
        },
        f"{MARK}-app": {"id": f"{MARK}-app", "enabled": True, "status": "running"},
    },
    "backup": {
        "target": "cloud",
        "last_status": f"{MARK}-status",
        "last_snapshot_at": "2026-01-02T03:04:05+09:00",
        "snapshots_count": 3,
        "restic_password": f"{MARK}-restic",
    },
}
# What gives away a key, a code, an address or a place on the disk, whatever it is called.
SHAPES = {
    "hex of a key or a hash": r"[0-9a-fA-F]{16}",
    "public key": r"ed25519:",
    "pairing or Kit code": r"BSTN|\b[A-Z2-9]{4,5}(-[A-Z2-9]{4,5}){2,}\b",
    "PEM": r"-----",
    "email": r"@",
    "IPv4": r"\b\d{1,3}(\.\d{1,3}){3}\b",
    "IPv6 or MAC": r"(?i)([0-9a-f]{1,4}:){3}",
    "address": r"://",
    "path": r"/(var|opt|etc|home|mnt|run|usr)\b|[A-Z]:\\",
    "base64": r"[A-Za-z0-9+/_]{32}",
}


@pytest.fixture
def full(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Box, set[str]]:
    """A live box with something private everywhere, and all of it that must not come out."""
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    monkeypatch.setenv("BASTION_OLLAMA_URL", f"http://{MARK}-ollama:11434")
    monkeypatch.setenv("BASTION_ALLOWED_HOSTS", f"{MARK}-host.example.org")
    box = Box(tmp_path / "core.db")
    # The snapshot comes later: the box is already set up when somebody asks for help.
    snapshot.write_text(json.dumps(HOSTILE), encoding="utf-8")
    engine = box.app.state.engine
    engine.box_name = f"{MARK}-house"
    for device in engine.paired_devices:
        device.device_name = f"{MARK}-computer"
    box.propose("app.restart", {"app_id": "nextcloud", "note": f"{MARK}-param"})
    engine.audit.record(
        actor=f"{MARK}-actor",
        action=f"{MARK}.action",
        tier=ActionTier.GREEN,
        status=f"{MARK}-status",
        summary_pt=f"{MARK}-resumo",
        summary_en=f"{MARK}-summary",
        details={"path": f"/home/{MARK}"},
    )
    box.sql("UPDATE action_queue SET result_message = ?", f"{MARK}-result")
    state = box.client.get("/api/state").json()
    private = {
        "queue-test-secret",
        "BSTN-4829-K7Q2",
        box.public,
        box.device_id,
        engine.identity.public_key,
        engine.identity.public_key.removeprefix("ed25519:"),
        state["box_fingerprint"],
        state["recovery_kit"],
        state["paired_devices"][0]["public_key_fingerprint"],
        state["pending_actions"][0]["id"],
        box.client.get("/api/audit/verify").json()["head_hash"],
        str(tmp_path),
        tmp_path.name,
    }
    assert None not in private and "" not in private
    assert MARK in json.dumps(state), "the snapshot was not read, so this proves nothing"
    return box, private


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_nothing_private_comes_out(full: tuple[Box, set[str]], fmt: str) -> None:
    box, private = full

    said = box.client.get("/api/diagnostics", params={"format": fmt})

    assert said.status_code == 200
    text = said.text + str(dict(said.headers))
    assert MARK not in text.lower()
    assert [secret for secret in private if secret.lower() in text.lower()] == []
    assert {name for name, shape in SHAPES.items() if re.search(shape, said.text)} == set()


def test_the_recovery_key_and_the_kit_do_not_come_out(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "kit.db", agent_secret="test-only"))
    recovery = pair(client, "ed25519:" + "ab" * 32).json()["recovery_key"]

    for fmt in ("md", "json"):
        text = client.get("/api/diagnostics", params={"format": fmt}).text
        assert recovery not in text
        assert not any(part in text for part in recovery.split("-") if len(part) >= 4)


def test_what_cannot_be_trusted_is_said_to_be_unknown(full: tuple[Box, set[str]]) -> None:
    box, _ = full

    report = box.client.get("/api/diagnostics", params={"format": "json"}).json()

    assert report["versions"] == {"core": __version__, "agent": None}
    assert report["system"] == {
        "uptime_seconds": None,
        "snapshot_age_seconds": None,
        "compose_guard_available": None,
        "cpu_percent": None,
        "cpu_temp_c": None,
        "ram_used_mb": 5,
        "ram_total_mb": None,
        "raid": "HEALTHY",
        "usb_backup_connected": False,
        "disks": [
            {"size_gb": 500.0, "used_gb": None, "health": "PASSED"},
            {"size_gb": 1.0, "used_gb": 1.0, "health": "UNKNOWN"},
        ],
    }
    assert [s["id"] for s in report["services"]] == sorted(get_args(ServiceId))
    nextcloud = next(s for s in report["services"] if s["id"] == "nextcloud")
    assert (nextcloud["version"], nextcloud["status"]) == (None, "running")
    assert report["backup"]["last_status"] == "other"
    assert report["backup"]["last_snapshot_at"] == "2026-01-01T18:04:05Z"
    assert (report["paired_devices"], report["pending_actions"]) == (1, 1)


def _keys(value: object, path: str = "") -> set[str]:
    if isinstance(value, dict):
        return {p for key, item in value.items() for p in _keys(item, f"{path}.{key}".lstrip("."))}
    if isinstance(value, list) and value:
        return {p for item in value for p in _keys(item, f"{path}[]")}
    return {path}


def test_a_new_field_has_to_be_added_here_too(tmp_path: Path) -> None:
    """On purpose: whoever adds one has to say that it is fit to be read by a stranger."""
    client = TestClient(create_app(db_path=tmp_path / "core.db", agent_secret="test-only"))
    pair(client, "ed25519-pub-sandbox-123456")
    client.post("/api/wizard/complete", json={"backup_target": "usb"})
    for action in ("backup.run_now", "backup.verify"):
        proposal = client.post("/api/actions/propose", json={"action": action}).json()
        client.post(f"/api/actions/{proposal['id']}/approve", json={})
    report = client.get("/api/diagnostics", params={"format": "json"}).json()
    assert len(report["backup"]["verify_history"]) == 1

    assert _keys(report) == {
        "report",
        "format_version",
        "generated_at",
        "mode",
        "telemetry",
        "versions.core",
        "versions.agent",
        "services[].id",
        "services[].version",
        "services[].enabled",
        "services[].status",
        "services[].needs_attention",
        "services[].auto_heal_attempts",
        "audit.valid",
        "audit.entries_checked",
        "audit.total_entries",
        "audit.broken_at",
        "audit.head",
        "backup.target",
        "backup.last_snapshot_at",
        "backup.last_status",
        "backup.snapshots_count",
        "backup.last_target",
        "backup.last_run.finished_at",
        "backup.last_run.outcome",
        "backup.last_run.scheduled",
        "backup.running",
        "backup.overdue",
        "backup.automatic",
        "backup.retention_damaged",
        "backup.last_verify_status",
        "backup.last_verified_at",
        "backup.verify_running",
        "backup.verify_history[].finished_at",
        "backup.verify_history[].outcome",
        "backup.verify_history[].scheduled",
        "system.uptime_seconds",
        "system.snapshot_age_seconds",
        "system.compose_guard_available",
        "system.cpu_percent",
        "system.cpu_temp_c",
        "system.ram_used_mb",
        "system.ram_total_mb",
        "system.raid",
        "system.usb_backup_connected",
        "system.disks[].size_gb",
        "system.disks[].used_gb",
        "system.disks[].health",
        "pending_actions",
        "paired_devices",
    }


def test_every_app_of_the_catalogue_is_in_it() -> None:
    engine = create_app(agent_secret="test-only").state.engine

    assert set(engine.manifests) == set(engine.apps) == set(get_args(ServiceId))


def test_a_healthy_agent_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    # Another time zone would say where the box is.
    here = datetime.now(UTC).astimezone(datetime.now().astimezone().tzinfo) - timedelta(seconds=60)
    snapshot.write_text(
        json.dumps(
            {
                "agent_version": "1.10.1",
                "collected_at": here.isoformat(),
                "uptime_seconds": 86400,
                "compose_guard_available": True,
                "hardware": {
                    "cpu_percent": 12.34,
                    "ram_total_mb": 16000,
                    "ram_used_mb": 4000,
                    "disks": [],
                },
                "automatic_backups": True,
                "backup": {
                    "target": "usb",
                    "last_status": "healthy",
                    "last_snapshot_at": "2026-01-02T03:04:05+09:00",
                },
            }
        ),
        encoding="utf-8",
    )
    client = Box(tmp_path / "core.db").client
    report = client.get("/api/diagnostics", params={"format": "json"}).json()
    text = client.get("/api/diagnostics").text

    assert report["versions"]["agent"] == "1.10.1"
    assert report["system"]["uptime_seconds"] == 86400
    assert 55 <= report["system"]["snapshot_age_seconds"] <= 90
    assert report["system"]["compose_guard_available"] is True
    assert report["backup"]["last_snapshot_at"] == "2026-01-01T18:04:05Z"
    assert "- bastion-agent: 1.10.1\n" in text
    assert "- Last backup: 2026-01-01 18:04 UTC (healthy), to usb\n" in text
    assert "- Older than 7 days: yes\n" in text
    assert "- Last one asked for: none\n" in text
    assert "- Every night: yes\n" in text
    assert "- RAM: 4000 of 16000 MiB\n" in text


def test_a_broken_chain_is_in_the_report_without_its_hash(tmp_path: Path) -> None:
    box = Box(tmp_path / "core.db")
    box.propose("app.restart", {"app_id": "nextcloud"})
    whole = box.client.get("/api/diagnostics", params={"format": "json"}).json()["audit"]
    box.sql("UPDATE audit_log SET actor = 'someone' WHERE seq = 1")

    broken = box.client.get("/api/diagnostics", params={"format": "json"}).json()["audit"]

    head = box.client.get("/api/audit").json()["events"][0]["entry_hash"]
    assert (whole["valid"], whole["head"]) == (True, head[:12])
    assert (broken["valid"], broken["broken_at"], broken["head"]) == (False, 1, None)
    assert "BROKEN at entry 1 of" in box.client.get("/api/diagnostics").text


def test_the_sandbox_says_its_figures_are_simulated() -> None:
    client = TestClient(create_app(agent_secret="test-only"))

    assert "- Mode: sandbox (simulated figures)\n" in client.get("/api/diagnostics").text
    assert client.get("/api/diagnostics", params={"format": "html"}).status_code == 422


def test_the_markdown_has_no_way_to_carry_markup() -> None:
    """Every line of it is known, so it cannot bring a link or an image to who opens it."""
    text = TestClient(create_app(agent_secret="test-only")).get("/api/diagnostics").text

    assert re.search(r"[<>\[\]!`]", text) is None
    assert text.isascii()


def test_it_is_a_download_that_is_not_kept() -> None:
    client = TestClient(create_app(agent_secret="test-only"))
    for fmt, kind in (("md", "text/markdown; charset=utf-8"), ("json", "application/json")):
        headers = client.get("/api/diagnostics", params={"format": fmt}).headers
        assert headers["content-type"] == kind
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["content-disposition"] == (
            f'attachment; filename="bastion-diagnostics.{fmt}"'
        )


def test_it_changes_nothing(tmp_path: Path) -> None:
    box = Box(tmp_path / "core.db")
    before = box.client.get("/api/audit/verify").json()

    box.client.get("/api/diagnostics")

    assert box.client.get("/api/audit/verify").json() == before


def test_it_shares_the_limit_of_what_walks_the_chain() -> None:
    client = TestClient(create_app(agent_secret="test-only"))
    answers = [client.get("/api/diagnostics").status_code for _ in range(200)]

    assert answers[0] == 200
    assert answers[-1] == 429
    assert client.get("/api/audit/verify").status_code == 429


def test_the_box_signs_it_over_tls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BASTION_PAIRING_CODE", "BSTN-4829-K7Q2")
    db = tmp_path / "core.db"
    app = create_app(db_path=db, mode="live", agent_secret="tls-test-secret")
    identity = app.state.engine.identity
    nonce, path = "ab" * 16, "/api/diagnostics?format=json"
    with running(app, identity) as port:
        trust = ssl.create_default_context(cafile=str(publish_certificate(identity, str(db))))
        with httpx.Client(verify=trust) as client:
            said = client.get(
                f"https://127.0.0.1:{port}{path}",
                headers={"X-Bastion-Nonce": nonce},
                extensions={"sni_hostname": CERT_NAME},
            )
            assert said.extensions["network_stream"].get_extra_info("ssl_object").version() == (
                "TLSv1.3"
            )

    assert said.json()["report"] == "bastionos-diagnostics"
    message = response_signing_message(
        method="GET",
        target=path,
        nonce=nonce,
        request_sha256=hashlib.sha256(b"").hexdigest(),
        status=200,
        body=said.content,
    )
    signature = said.headers["x-bastion-signature"]
    assert verify_ed25519(identity.public_key, message, signature)
    assert not verify_ed25519(identity.public_key, message.replace(b"json", b"md"), signature)


def test_the_report_reads_the_same_in_both_formats() -> None:
    engine = create_app(agent_secret="test-only").state.engine
    report = engine.diagnostics()

    for service in report.services:
        assert f"| {service.id} | {service.version} |" in to_markdown(report)
