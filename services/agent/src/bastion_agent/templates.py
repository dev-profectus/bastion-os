from __future__ import annotations

import logging
import os
import secrets
import stat
from pathlib import Path

logger = logging.getLogger(__name__)

CERTIFIED_TEMPLATES: dict[str, str] = {
    "nextcloud": """services:
  nextcloud-db:
    image: mariadb:10.11
    container_name: bastion-nextcloud-db
    restart: unless-stopped
    mem_limit: 512m
    pids_limit: 512
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    # Built-in mysql user: the root entrypoint step is skipped, so no capabilities at all.
    user: "999:999"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid
      - /run/mysqld:noexec,nosuid
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      MYSQL_DATABASE: nextcloud
      MYSQL_USER: nextcloud
      MYSQL_PASSWORD_FILE: /run/secrets/nc_db_pass
      MYSQL_ROOT_PASSWORD_FILE: /run/secrets/nc_root_pass
    volumes:
      - ./db:/var/lib/mysql
      - ./secrets:/run/secrets:ro
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 30s
      timeout: 5s
      retries: 5
      start_period: 40s

  nextcloud:
    image: nextcloud:30.0.4-apache
    container_name: bastion-nextcloud
    restart: unless-stopped
    depends_on:
      nextcloud-db:
        condition: service_healthy
    mem_limit: 2048m
    pids_limit: 512
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    # www-data: Docker allows non-root processes to bind :80 inside the container.
    user: "33:33"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8082:80"
    environment:
      MYSQL_HOST: nextcloud-db
      MYSQL_DATABASE: nextcloud
      MYSQL_USER: nextcloud
      MYSQL_PASSWORD_FILE: /run/secrets/nc_db_pass
    volumes:
      - ./data:/var/www/html
      - ./secrets:/run/secrets:ro
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1/status.php || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
""",
    "adguard": """services:
  adguardhome:
    image: adguard/adguardhome:v0.107.55
    container_name: bastion-adguard
    restart: unless-stopped
    mem_limit: 350m
    pids_limit: 256
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid
    # Runs as root on root-owned volumes; only needs to bind DNS/HTTP ports.
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    ports:
      - "53:53/tcp"
      - "53:53/udp"
      - "127.0.0.1:8080:80/tcp"
      - "127.0.0.1:3001:3000/tcp"
    volumes:
      - ./work:/opt/adguardhome/work
      - ./conf:/opt/adguardhome/conf
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://localhost:3000/ || wget -qO- http://localhost:80/"]
      interval: 30s
      timeout: 5s
      retries: 3
""",
    "vaultwarden": """services:
  vaultwarden:
    image: vaultwarden/server:1.38.0
    container_name: bastion-vaultwarden
    restart: unless-stopped
    mem_limit: 256m
    pids_limit: 128
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    # An ID that no user of the box has, so nothing else there shares its files.
    user: "10001:10001"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8083:8080"
    environment:
      ROCKET_PORT: "8080"
      DOMAIN: http://localhost:8083
      SIGNUPS_ALLOWED: "false"
      INVITATIONS_ALLOWED: "false"
      SHOW_PASSWORD_HINT: "false"
      # Fetching them would tell each site's server that somebody here has an account.
      DISABLE_ICON_DOWNLOAD: "true"
      # No ADMIN_TOKEN on purpose: without it Vaultwarden does not serve /admin at all.
    volumes:
      - ./data:/data
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8080/alive"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
""",
    "uptime-kuma": """services:
  uptime-kuma:
    # Not an older one: up to 2.5.13 the image has a glibc that lets its user become root.
    image: louislam/uptime-kuma:2.5.14-slim-rootless
    container_name: bastion-uptime-kuma
    restart: unless-stopped
    mem_limit: 512m
    pids_limit: 256
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    # The image's own user is 1000, which on the box is the first person who has an account.
    user: "10002:10002"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8084:3001"
    environment:
      # Otherwise it first asks which database to use, and offers one that this image lacks.
      UPTIME_KUMA_DB_TYPE: sqlite
    volumes:
      - ./data:/app/data
    healthcheck:
      test: ["CMD", "extra/healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 60s
""",
    "syncthing": """services:
  syncthing:
    image: syncthing/syncthing:2.2.0
    container_name: bastion-syncthing
    restart: unless-stopped
    mem_limit: 512m
    pids_limit: 256
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    # The image starts as root and becomes 1000, the first person who has an account on the box.
    user: "10003:10003"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    # Only its page. The port of the other devices (22000) stays closed: the box calls them.
    ports:
      - "127.0.0.1:8384:8384"
    volumes:
      - ./data:/var/syncthing
    healthcheck:
      test: ["CMD", "curl", "-fkLsS", "http://127.0.0.1:8384/rest/noauth/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 30s
""",
    "actual-budget": """services:
  actual-budget:
    # Not an older one: up to 26.10.0 a single request without a password could stop the server.
    image: actualbudget/actual-server:26.12.0
    container_name: bastion-actual-budget
    restart: unless-stopped
    mem_limit: 512m
    pids_limit: 128
    cpus: 1.0
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    # The image runs as root unless it is told otherwise.
    user: "10004:10004"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8085:5006"
    environment:
      ACTUAL_DATA_DIR: /data
      # It also knows how to let people in by a header, or by another server.
      ACTUAL_ALLOWED_LOGIN_METHODS: password
      # What Docker passes on looks like a proxy to it. Believed, each guess of the password could
      # say that it comes from another address, and never reach the limit.
      ACTUAL_TRUSTED_PROXIES: 127.0.0.1/32
    volumes:
      - ./data:/data
    healthcheck:
      test: ["CMD", "node", "scripts/health-check.js"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 30s
""",
}


# Bind-mounted data dirs that must belong to the non-root user of their container.
DATA_OWNERS: dict[str, dict[str, int]] = {
    "nextcloud": {"db": 999, "data": 33},
    "vaultwarden": {"data": 10001},
    "uptime-kuma": {"data": 10002},
    "syncthing": {"data": 10003},
    "actual-budget": {"data": 10004},
}


def _chown_if_needed(name: str, uid: int, gid: int, folder: int) -> None:
    """Chown one entry of an open folder when its owner or group differs, unless it is a link."""
    try:
        st = os.stat(name, dir_fd=folder, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or (st.st_uid, st.st_gid) == (uid, gid):
            return
        # Between the two calls it may have become a link: then only the link changes hands.
        os.chown(name, uid, gid, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return
    except PermissionError:
        logger.warning("Skipping ownership migration for %s (insufficient privileges)", name)


def _ensure_tree_ownership(root: Path, uid: int, gid: int) -> None:
    """Migrate the ownership of a data tree that its container can be changing meanwhile.

    Whoever runs in there could replace a folder by a link and have root give it any file of the
    box. So it works through open folders, never through a path that may lead elsewhere by now.
    """
    for _, dirnames, filenames, folder in os.fwalk(root, follow_symlinks=False):
        for name in (".", *dirnames, *filenames):
            _chown_if_needed(name, uid, gid, folder)


def _prepare_data_dirs(app_id: str, app_dir: Path) -> None:
    """Create data dirs and migrate pre-existing trees to the non-root container UID:GID.

    Upgrading a v1.1.0 stack (which ran as root) leaves root-owned files under db/ and
    data/. Their ownership becomes 999:999 (MariaDB) and 33:33 (Nextcloud) when running as root;
    elsewhere this does nothing.
    """
    can_chown = hasattr(os, "geteuid") and hasattr(os, "chown") and os.geteuid() == 0
    for name, uid in DATA_OWNERS.get(app_id, {}).items():
        data_dir = app_dir / name
        data_dir.mkdir(exist_ok=True)
        if can_chown:
            _ensure_tree_ownership(data_dir, uid, uid)


def render_certified_compose(app_id: str, apps_root: Path) -> Path:
    if app_id not in CERTIFIED_TEMPLATES:
        raise ValueError(f"App '{app_id}' is not in the closed certified catalog")
    app_dir = apps_root / app_id
    app_dir.mkdir(parents=True, exist_ok=True)
    if app_id == "nextcloud":
        sec_dir = app_dir / "secrets"
        sec_dir.mkdir(parents=True, exist_ok=True)
        for name in ("nc_db_pass", "nc_root_pass"):
            sec_file = sec_dir / name
            if not sec_file.is_file():
                sec_file.write_text(secrets.token_urlsafe(24) + "\n", encoding="utf-8")
                sec_file.chmod(0o644)
    _prepare_data_dirs(app_id, app_dir)
    compose_path = app_dir / "docker-compose.yml"
    compose_path.write_text(CERTIFIED_TEMPLATES[app_id], encoding="utf-8")
    return compose_path
