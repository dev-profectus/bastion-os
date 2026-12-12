"""Edge cases for the closed certified catalog and backup-status parsing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bastion_agent.collector import collect_backup_status
from bastion_agent.templates import CERTIFIED_TEMPLATES, render_certified_compose


@pytest.mark.parametrize(
    "app_id", ["", "unknown", "../nextcloud", "nextcloud/../../etc", "NEXTCLOUD"]
)
def test_render_rejects_ids_outside_closed_catalog(tmp_path: Path, app_id: str) -> None:
    with pytest.raises(ValueError, match="certified catalog"):
        render_certified_compose(app_id, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_rerender_keeps_existing_nextcloud_secrets(tmp_path: Path) -> None:
    render_certified_compose("nextcloud", tmp_path)
    secret = tmp_path / "nextcloud" / "secrets" / "nc_db_pass"
    first = secret.read_text(encoding="utf-8")
    render_certified_compose("nextcloud", tmp_path)
    assert secret.read_text(encoding="utf-8") == first
    assert len(first.strip()) >= 32


def test_generated_nextcloud_secrets_are_distinct(tmp_path: Path) -> None:
    render_certified_compose("nextcloud", tmp_path)
    sec_dir = tmp_path / "nextcloud" / "secrets"
    assert (sec_dir / "nc_db_pass").read_text() != (sec_dir / "nc_root_pass").read_text()


@pytest.mark.parametrize("app_id", sorted(CERTIFIED_TEMPLATES))
def test_certified_templates_pin_images_and_avoid_inline_passwords(app_id: str) -> None:
    body = CERTIFIED_TEMPLATES[app_id]
    images = [line.split("image:", 1)[1].strip() for line in body.splitlines() if "image:" in line]
    assert images
    for image in images:
        assert ":" in image and not image.endswith(":latest")
    assert "PASSWORD:" not in body  # only *_PASSWORD_FILE references are allowed


@pytest.mark.parametrize("app_id", sorted(CERTIFIED_TEMPLATES))
def test_certified_templates_limit_pids_and_drop_all_capabilities(app_id: str) -> None:
    body = CERTIFIED_TEMPLATES[app_id]
    services = body.count("    image:")
    assert body.count("    pids_limit:") == services
    assert body.count("    cap_drop:\n      - ALL\n") == services
    assert "privileged" not in body.replace("no-new-privileges", "")
    assert "DAC_OVERRIDE" not in body


def test_render_creates_data_dirs_for_non_root_containers(tmp_path: Path) -> None:
    body = render_certified_compose("nextcloud", tmp_path).read_text(encoding="utf-8")
    assert 'user: "999:999"' in body and 'user: "33:33"' in body
    assert (tmp_path / "nextcloud" / "db").is_dir()
    assert (tmp_path / "nextcloud" / "data").is_dir()


@pytest.mark.parametrize(
    "content",
    ["", "not json", "[1, 2, 3]", '"just a string"', "null", '{"status": "ok"'],
)
def test_backup_status_ignores_malformed_files(tmp_path: Path, content: str) -> None:
    (tmp_path / "backup-status.json").write_text(content, encoding="utf-8")
    assert collect_backup_status(tmp_path) is None


def test_backup_status_missing_file_and_valid_object(tmp_path: Path) -> None:
    assert collect_backup_status(tmp_path) is None
    payload = {"status": "ok", "last_snapshot_at": "2026-12-06T03:10:00Z"}
    (tmp_path / "backup-status.json").write_text(json.dumps(payload), encoding="utf-8")
    assert collect_backup_status(tmp_path) == payload
