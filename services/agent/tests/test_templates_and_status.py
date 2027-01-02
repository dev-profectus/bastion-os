"""Edge cases for the closed certified catalog and backup-status parsing."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

from bastion_agent.collector import collect_backup_status, collect_host_snapshot
from bastion_agent.templates import CERTIFIED_TEMPLATES, DATA_OWNERS, render_certified_compose

posix = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX owners and links")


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


def test_the_monitor_only_answers_on_the_box_and_never_sees_docker(tmp_path: Path) -> None:
    body = render_certified_compose("uptime-kuma", tmp_path).read_text(encoding="utf-8")
    assert "image: louislam/uptime-kuma:2.5.14-slim-rootless\n" in body
    assert 'user: "10002:10002"' in body and "    read_only: true\n" in body
    assert "    security_opt:\n      - no-new-privileges:true\n" in body
    assert "mem_limit: 512m" in body and 'test: ["CMD", "extra/healthcheck"]' in body
    assert body.count("    ports:\n") == 1 and '      - "127.0.0.1:8084:3001"\n' in body
    assert "docker.sock" not in body and "cap_add" not in body
    assert (tmp_path / "uptime-kuma" / "data").is_dir()


def test_the_sync_only_answers_on_the_box_and_opens_no_port_to_the_network(tmp_path: Path) -> None:
    body = render_certified_compose("syncthing", tmp_path).read_text(encoding="utf-8")
    assert "image: syncthing/syncthing:2.2.0\n" in body
    assert 'user: "10003:10003"' in body and "    read_only: true\n" in body
    assert "    security_opt:\n      - no-new-privileges:true\n" in body
    assert "mem_limit: 512m" in body and "/rest/noauth/health" in body
    # The one port there is: neither the one of the other devices nor that of the local discovery.
    ports = body.split("    ports:\n")[1].split("    volumes:\n")[0]
    assert ports == '      - "127.0.0.1:8384:8384"\n'
    assert "docker.sock" not in body and "cap_add" not in body and "network_mode" not in body
    # All that it writes is in its own folder.
    assert body.count("    volumes:\n      - ./data:/var/syncthing\n") == 1
    assert (tmp_path / "syncthing" / "data").is_dir()


def test_the_budget_only_answers_on_the_box_and_only_takes_a_password(tmp_path: Path) -> None:
    body = render_certified_compose("actual-budget", tmp_path).read_text(encoding="utf-8")
    assert "image: actualbudget/actual-server:26.12.0\n" in body
    assert 'user: "10004:10004"' in body and "    read_only: true\n" in body
    assert "    security_opt:\n      - no-new-privileges:true\n" in body
    assert "    cap_drop:\n      - ALL\n" in body
    assert "mem_limit: 512m" in body and "scripts/health-check.js" in body
    ports = body.split("    ports:\n")[1].split("    environment:\n")[0]
    assert ports == '      - "127.0.0.1:8085:5006"\n'
    assert "ACTUAL_ALLOWED_LOGIN_METHODS: password\n" in body
    assert "ACTUAL_TRUSTED_PROXIES: 127.0.0.1/32\n" in body
    assert "docker.sock" not in body and "cap_add" not in body and "network_mode" not in body
    assert body.count("    volumes:\n      - ./data:/data\n") == 1
    assert (tmp_path / "actual-budget" / "data").is_dir()


def test_no_two_apps_share_a_port_of_the_box_or_a_user() -> None:
    ports = [
        line.split(":")[-2]
        for body in CERTIFIED_TEMPLATES.values()
        for line in re.findall(r'^      - "([\d.:]+)(?:/tcp)?"$', body, re.MULTILINE)
    ]
    assert len(ports) >= 6 and len(ports) == len(set(ports))
    owners = [uid for folders in DATA_OWNERS.values() for uid in folders.values()]
    assert len(owners) == len(set(owners))


CATALOG = Path(__file__).resolve().parents[3] / "catalog"


@pytest.mark.parametrize("app_id", sorted(CERTIFIED_TEMPLATES))
def test_the_catalogue_the_template_and_the_telemetry_agree(tmp_path: Path, app_id: str) -> None:
    manifest = json.loads((CATALOG / f"{app_id}.json").read_text(encoding="utf-8"))
    assert manifest["version"] in CERTIFIED_TEMPLATES[app_id]
    apps = collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)["apps"]
    assert apps[app_id]["version"] == manifest["version"]
    assert {p.stem for p in CATALOG.glob("*.json")} == set(CERTIFIED_TEMPLATES) == set(apps)


def test_the_box_gets_the_compose_guard_that_ci_checks_the_stacks_with() -> None:
    root = CATALOG.parent
    box = (root / "deploy" / "provision-appliance.sh").read_text(encoding="utf-8")
    ci = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    [version] = re.findall(r'^COMPOSE_GUARD_VERSION="([\d.]+)"$', box, re.MULTILINE)

    # CI uses the action by commit, with the release it is in a comment, and its default image.
    used = re.findall(r"dev-profectus/compose-guard@[0-9a-f]{40} # v([\d.]+)", ci)
    assert set(used) == {version}


def test_an_update_replaces_the_services_that_are_running() -> None:
    script = (CATALOG.parent / "deploy" / "provision-appliance.sh").read_text(encoding="utf-8")

    assert "\nsystemctl restart bastion-agent bastion-core\n" in script


@pytest.mark.parametrize(
    "content",
    ["", "not json", "[1, 2, 3]", '"just a string"', "null", '{"status": "ok"'],
)
def test_backup_status_ignores_malformed_files(tmp_path: Path, content: str) -> None:
    (tmp_path / "backup-status.json").write_text(content, encoding="utf-8")
    assert collect_backup_status(tmp_path) is None


def test_backup_status_missing_file_and_valid_object(tmp_path: Path) -> None:
    assert collect_backup_status(tmp_path) is None
    payload = {"last_status": "healthy", "last_snapshot_at": "2026-12-06T03:10:00Z"}
    (tmp_path / "backup-status.json").write_text(json.dumps(payload), encoding="utf-8")
    assert collect_backup_status(tmp_path) == payload


class Chowns:
    """Stands in for os.chown, which only root may use, and notes the file each call would reach."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, euid: int = 0) -> None:
        self.reached: dict[int, tuple[int, int]] = {}
        self.before = lambda name: None
        monkeypatch.setattr(os, "geteuid", lambda: euid)
        monkeypatch.setattr(os, "chown", self)

    def __call__(
        self,
        path: str | Path,
        uid: int,
        gid: int,
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> None:
        self.before(Path(path).name)
        found = os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        self.reached[found.st_ino] = (uid, gid)

    def of(self, path: Path) -> tuple[int, int] | None:
        return self.reached.get(path.lstat().st_ino)


@posix
def test_render_migrates_preexisting_nextcloud_data_ownership_as_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulate an existing v1.1.0 Nextcloud stack with pre-existing nested files.
    owners = {"db": (999, 999), "data": (33, 33)}
    made: dict[Path, tuple[int, int]] = {}
    for name, owner in owners.items():
        folder = tmp_path / "nextcloud" / name
        (folder / "inner").mkdir(parents=True)
        (folder / "inner" / "file").write_text("x", encoding="utf-8")
        for path in (folder, folder / "inner", folder / "inner" / "file"):
            made[path] = owner
    chowns = Chowns(monkeypatch)

    render_certified_compose("nextcloud", tmp_path)

    assert {path: chowns.of(path) for path in made} == made


@posix
def test_ownership_migration_skips_non_root_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.write_text("root only", encoding="utf-8")
    link = tmp_path / "vaultwarden" / "data" / "link"
    link.parent.mkdir(parents=True)
    link.symlink_to(outside)

    chowns = Chowns(monkeypatch, euid=1000)
    render_certified_compose("vaultwarden", tmp_path)
    assert chowns.reached == {}

    chowns = Chowns(monkeypatch)
    render_certified_compose("vaultwarden", tmp_path)
    assert chowns.of(link.parent) == (10001, 10001)
    assert chowns.of(link) is None and chowns.of(outside) is None


@posix
@pytest.mark.parametrize("swapped", ["folder", "file"])
def test_a_container_that_swaps_its_files_for_links_gets_nothing_of_the_box(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swapped: str
) -> None:
    """An update prepares the folders while the old container is still running."""
    outside = tmp_path / "etc"
    folder = tmp_path / "vaultwarden" / "data" / "sends"
    for place in (outside, folder):
        place.mkdir(parents=True)
        for name in ("a", "b"):
            (place / name).write_text("x", encoding="utf-8")
    chowns = Chowns(monkeypatch)

    def swap(name: str) -> None:
        if name not in ("a", "b"):
            return
        chowns.before = lambda name: None
        if swapped == "folder":  # with one of its files still to come
            folder.rename(folder.with_name("moved"))
            folder.symlink_to(outside)
        else:  # the very one about to change hands
            (folder / name).unlink()
            (folder / name).symlink_to(outside / name)

    chowns.before = swap
    render_certified_compose("vaultwarden", tmp_path)

    assert chowns.reached
    assert [chowns.of(path) for path in (outside, outside / "a", outside / "b")] == [None] * 3
