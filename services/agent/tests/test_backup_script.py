"""The backup scripts run as root next to files that the unprivileged core can change."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[3] / "deploy" / "scripts"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("flock"), reason="needs a Linux shell"
)

# Stands in for docker: lists the database container and dumps, failing half way if told to.
DOCKER = """#!/bin/sh
if [ "$1" = ps ]; then echo bastion-nextcloud-db; exit 0; fi
printf 'CREATE TABLE %s;' "$DUMP_CONTENT"
exit "${DUMP_EXIT:-0}"
"""
RESTIC = """#!/bin/sh
case "$1" in
  snapshots) echo '[{"short_id": "0a1b2c3d", "time": "2026-01-02T03:04:05Z"}]';;
  stats) echo '{"total_size": 10}';;
  restore) echo secret > "$4/config.php";;
esac
"""
FINDMNT = "#!/bin/sh\necho rw,nosuid,nodev,noexec,nosymfollow\n"


def _box(root: Path, name: str = "bastion-backup.sh") -> Path:
    """The script with its fixed paths moved under root, and stub tools beside it."""
    text = (SCRIPTS / name).read_text(encoding="utf-8")
    places = {"/var/lib/bastion": "state", "/media/": "media/", "/srv/": "srv/", "/run/": "run/"}
    for fixed, moved in places.items():
        text = text.replace(fixed, f"{root}/{moved}")
    (root / "run").mkdir()
    script = root / name
    script.write_text(text, encoding="utf-8")
    secret = root / "apps" / "nextcloud" / "secrets"
    secret.mkdir(parents=True)
    (secret / "nc_db_pass").write_text("test-only", encoding="utf-8")
    (root / "bin").mkdir()
    for name, body in (("docker", DOCKER), ("restic", RESTIC), ("findmnt", FINDMNT)):
        (root / "bin" / name).write_text(body, encoding="utf-8")
        (root / "bin" / name).chmod(0o755)
    return script


def _env(root: Path, content: str, code: int) -> dict[str, str]:
    return {
        **os.environ,
        "PATH": f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "BASTION_APPS_ROOT": str(root / "apps"),
        "RESTIC_PASSWORD_FILE": str(root / "key"),
        "DUMP_CONTENT": content,
        "DUMP_EXIT": str(code),
    }


def _run(root: Path, script: Path, content: str, code: int, *place: str, **extra: str) -> int:
    place = place or (("local",) if script.name == "bastion-backup.sh" else ())
    return subprocess.run(  # nosec B603
        ["bash", str(script), *place],
        env={**_env(root, content, code), **extra},
        capture_output=True,
        timeout=60,
        check=False,
    ).returncode


def test_a_failed_dump_keeps_the_last_good_one(tmp_path: Path) -> None:
    script = _box(tmp_path)
    dumps = tmp_path / "state" / "backups" / "dumps"

    assert _run(tmp_path, script, "good", 0) == 0
    assert _run(tmp_path, script, "half", 1) != 0

    assert gzip.decompress((dumps / "nextcloud-db.sql.gz").read_bytes()) == b"CREATE TABLE good;"
    assert [p.name for p in dumps.iterdir()] == ["nextcloud-db.sql.gz"]


def test_a_running_vault_is_copied_whole(tmp_path: Path) -> None:
    script = _box(tmp_path)
    log = tmp_path / "log"
    docker = f"""#!/bin/sh
if [ "$1" = ps ]; then [ -z "$VAULT_OFF" ] && echo bastion-vaultwarden; exit 0; fi
echo "docker $*" >> "{log}"
exit "$DUMP_EXIT"
"""
    (tmp_path / "bin" / "docker").write_text(docker, encoding="utf-8")
    restic = f'#!/bin/sh\necho "restic $*" >> "{log}"\ncase "$*" in *--json*) echo "[1]";; esac\n'
    (tmp_path / "bin" / "restic").write_text(restic, encoding="utf-8")
    live = f"--exclude {tmp_path}/apps/vaultwarden/data/db.sqlite3*"

    assert _run(tmp_path, script, "", 0) == 0
    calls = log.read_text(encoding="utf-8").splitlines()
    copied = next(i for i, c in enumerate(calls) if c.startswith("docker exec bastion-vaultwarden"))
    saved = next(i for i, c in enumerate(calls) if c.startswith("restic backup"))
    assert calls[copied].endswith("/vaultwarden backup") and copied < saved
    assert live in calls[saved]

    # Without that copy the file itself goes in, and the backup is not called good.
    log.unlink()
    assert _run(tmp_path, script, "", 1) == 6
    [saved] = [c for c in log.read_text(encoding="utf-8").splitlines() if "restic backup" in c]
    assert live not in saved and "--tag incomplete" in saved

    # Stopped, the file itself is whole, so it is the one that goes in.
    log.unlink()
    script.write_text("export VAULT_OFF=1\n" + script.read_text(encoding="utf-8"), "utf-8")
    assert _run(tmp_path, script, "", 0) == 0
    calls = log.read_text(encoding="utf-8").splitlines()
    assert not any(c.startswith("docker exec") for c in calls)
    assert live not in next(c for c in calls if c.startswith("restic backup"))


@pytest.mark.skipif(not shutil.which("sqlite3"), reason="needs the sqlite3 command")
def test_a_running_monitor_is_copied_whole(tmp_path: Path) -> None:
    script = _box(tmp_path)
    data = tmp_path / "apps" / "uptime-kuma" / "data"
    data.mkdir(parents=True)
    log = tmp_path / "log"
    # Runs what the script asks for, with the folder of the container where the test keeps it.
    docker = f"""#!/bin/sh
if [ "$1" = ps ]; then echo bastion-uptime-kuma; exit 0; fi
[ "$1 $2 $3 $4" = "exec bastion-uptime-kuma sh -c" ] || exit 9
[ "$DUMP_EXIT" = 0 ] || exit "$DUMP_EXIT"
asked=$(printf %s "$5" | sed "s|/app/data|{data}|")
shift 5
exec sh -c "$asked" "$@"
"""
    (tmp_path / "bin" / "docker").write_text(docker, encoding="utf-8")
    restic = f'#!/bin/sh\necho "restic $*" >> "{log}"\ncase "$*" in *--json*) echo "[1]";; esac\n'
    (tmp_path / "bin" / "restic").write_text(restic, encoding="utf-8")

    # Just installed: it has not made its database yet, and none may be made in its place.
    assert _run(tmp_path, script, "", 0) == 0
    assert list(data.iterdir()) == []

    live = sqlite3.connect(data / "kuma.db")
    live.execute("PRAGMA journal_mode = WAL")
    live.execute("CREATE TABLE monitor (name TEXT)")
    for name in ("first", "second"):
        live.execute("INSERT INTO monitor VALUES (?)", (name,))
        live.commit()
        log.unlink()
        assert _run(tmp_path, script, "", 0) == 0  # with the database open and in use
        copy = sqlite3.connect(data / "kuma-backup.db")
        assert copy.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert copy.execute("SELECT name FROM monitor ORDER BY rowid DESC").fetchone() == (name,)
        copy.close()
    live.close()
    saved = next(c for c in log.read_text(encoding="utf-8").splitlines() if "restic backup" in c)
    assert f"--exclude {data}/kuma.db*" in saved

    log.unlink()
    assert _run(tmp_path, script, "", 1) == 6
    [saved] = [c for c in log.read_text(encoding="utf-8").splitlines() if "restic backup" in c]
    assert "kuma.db*" not in saved and "--tag incomplete" in saved


def test_a_backup_waits_for_the_check_that_is_reading(tmp_path: Path) -> None:
    import fcntl

    script = _box(tmp_path)
    status = tmp_path / "state" / "backup-status.json"

    with (tmp_path / "run" / "bastion-backup.lock").open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        backup = subprocess.Popen(  # nosec B603
            ["bash", str(script), "local"],
            env=_env(tmp_path, "good", 0),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert "Waiting" in backup.stderr.readline()
        assert not (tmp_path / "state").exists()  # nothing was touched yet
    backup.communicate(timeout=60)

    assert backup.returncode == 0
    assert json.loads(status.read_text(encoding="utf-8"))["last_status"] == "healthy"


def test_the_status_never_follows_a_link_left_by_the_core(tmp_path: Path) -> None:
    script = _box(tmp_path)
    victim = tmp_path / "victim"
    victim.write_text("untouched", encoding="utf-8")
    victim.chmod(0o600)
    state = tmp_path / "state"
    state.mkdir()
    status = state / "backup-status.json"
    for link in (status, state / "backup-status.json.tmp"):
        link.symlink_to(victim)

    assert _run(tmp_path, script, "good", 0) == 0

    assert victim.read_text(encoding="utf-8") == "untouched"
    assert victim.stat().st_mode & 0o777 == 0o600
    assert not status.is_symlink()
    assert status.stat().st_mode & 0o777 == 0o644
    assert json.loads(status.read_text(encoding="utf-8"))["last_status"] == "healthy"


def test_only_root_can_read_the_database_dump(tmp_path: Path) -> None:
    script = _box(tmp_path)
    backups = tmp_path / "state" / "backups"
    # As version 1.6.0 left it.
    (backups / "dumps").mkdir(parents=True)
    (backups / "dumps" / "nextcloud-db.sql.gz").write_bytes(b"old")

    assert _run(tmp_path, script, "good", 0) == 0

    assert backups.stat().st_mode & 0o777 == 0o700
    dump = backups / "dumps" / "nextcloud-db.sql.gz"
    assert gzip.decompress(dump.read_bytes()) == b"CREATE TABLE good;"
    assert dump.stat().st_mode & 0o777 == 0o600


def test_a_backup_folder_that_leads_elsewhere_is_refused(tmp_path: Path) -> None:
    script = _box(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    elsewhere.chmod(0o755)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "backups").symlink_to(elsewhere)

    assert _run(tmp_path, script, "good", 0) != 0

    assert list(elsewhere.iterdir()) == []
    assert elsewhere.stat().st_mode & 0o777 == 0o755


def test_only_root_can_read_restored_files(tmp_path: Path) -> None:
    script = _box(tmp_path, "bastion-restore.sh")
    (tmp_path / "state" / "backups").mkdir(parents=True)

    assert _run(tmp_path, script, "", 0) == 0

    restored = tmp_path / "srv" / "bastion" / "restores" / "latest"
    assert (restored / "config.php").read_text(encoding="utf-8") == "secret\n"
    assert restored.stat().st_mode & 0o777 == 0o700
