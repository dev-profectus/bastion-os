"""Edge cases for the closed certified catalog and backup-status parsing."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from bastion_agent.collector import collect_backup_status, collect_host_snapshot
from bastion_agent.templates import (
    CERTIFIED_TEMPLATES,
    _chown_if_needed,
    render_certified_compose,
)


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


def test_the_vault_takes_no_sign_ups_and_has_no_admin_page(tmp_path: Path) -> None:
    body = render_certified_compose("vaultwarden", tmp_path).read_text(encoding="utf-8")
    assert 'SIGNUPS_ALLOWED: "false"' in body and 'INVITATIONS_ALLOWED: "false"' in body
    assert "ADMIN_TOKEN:" not in body
    assert 'user: "10001:10001"' in body and "    read_only: true\n" in body
    assert "    security_opt:\n      - no-new-privileges:true\n" in body
    assert "mem_limit: 256m" in body
    # Only reachable from the box itself.
    assert body.count("    ports:\n") == 1 and '      - "127.0.0.1:8083:8080"\n' in body
    assert (tmp_path / "vaultwarden" / "data").is_dir()


CATALOG = Path(__file__).resolve().parents[3] / "catalog"


@pytest.mark.parametrize("app_id", sorted(CERTIFIED_TEMPLATES))
def test_the_catalogue_the_template_and_the_telemetry_agree(tmp_path: Path, app_id: str) -> None:
    manifest = json.loads((CATALOG / f"{app_id}.json").read_text(encoding="utf-8"))
    assert manifest["version"] in CERTIFIED_TEMPLATES[app_id]
    apps = collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)["apps"]
    assert apps[app_id]["version"] == manifest["version"]
    assert {p.stem for p in CATALOG.glob("*.json")} == set(CERTIFIED_TEMPLATES) == set(apps)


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


def test_render_migrates_preexisting_nextcloud_data_ownership_as_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate an existing v1.1.0 Nextcloud stack with pre-existing nested files.
    nc_dir = tmp_path / "nextcloud"
    db_sub = nc_dir / "db" / "mysql"
    data_sub = nc_dir / "data" / "config"
    db_sub.mkdir(parents=True)
    data_sub.mkdir(parents=True)
    db_file = db_sub / "ibdata1"
    data_file = data_sub / "config.php"
    db_file.write_text("db-bytes", encoding="utf-8")
    data_file.write_text("<?php", encoding="utf-8")

    chowned: list[tuple[Path, int, int]] = []

    def fake_chown(path: Path | str, uid: int, gid: int) -> None:
        chowned.append((Path(path), uid, gid))

    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(os, "chown", fake_chown, raising=False)

    render_certified_compose("nextcloud", tmp_path)

    by_path = {p: (u, g) for p, u, g in chowned}
    assert by_path[nc_dir / "db"] == (999, 999)
    assert by_path[db_sub] == (999, 999)
    assert by_path[db_file] == (999, 999)
    assert by_path[nc_dir / "data"] == (33, 33)
    assert by_path[data_sub] == (33, 33)
    assert by_path[data_file] == (33, 33)


def test_ownership_migration_skips_non_root_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nc_dir = tmp_path / "nextcloud"
    (nc_dir / "data").mkdir(parents=True)
    (nc_dir / "data" / "keep.txt").write_text("ok", encoding="utf-8")

    chowned: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(
        os, "chown", lambda p, u, g: chowned.append((Path(p), u, g)), raising=False
    )

    render_certified_compose("nextcloud", tmp_path)
    assert chowned == []

    # Symlink guard: _chown_if_needed must never call chown on symlinks.
    fake_link = nc_dir / "data" / "link"
    monkeypatch.setattr(
        Path,
        "lstat",
        lambda self: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_gid=0),
    )
    _chown_if_needed(fake_link, 33, 33)
    assert chowned == []
