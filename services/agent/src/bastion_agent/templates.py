from __future__ import annotations

import os
import secrets
from pathlib import Path

CERTIFIED_TEMPLATES: dict[str, str] = {
    "nextcloud": """services:
  nextcloud-db:
    image: mariadb:10.11
    container_name: bastion-nextcloud-db
    restart: unless-stopped
    mem_limit: 512m
    pids_limit: 512
    # Built-in mysql user: the root entrypoint step is skipped, so no capabilities at all.
    user: "999:999"
    read_only: true
    tmpfs:
      - /tmp
      - /run/mysqld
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
    read_only: true
    tmpfs:
      - /tmp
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
}


# Bind-mounted data dirs that must belong to the non-root user of their container.
DATA_OWNERS: dict[str, dict[str, int]] = {"nextcloud": {"db": 999, "data": 33}}


def _prepare_data_dirs(app_id: str, app_dir: Path) -> None:
    """Create data dirs before Docker would (as root) and hand them to the container user.

    Only the top-level directory is changed: existing installations already own their
    contents. Changing the owner needs root, which the agent has under systemd.
    """
    for name, uid in DATA_OWNERS.get(app_id, {}).items():
        data_dir = app_dir / name
        data_dir.mkdir(exist_ok=True)
        if hasattr(os, "geteuid") and os.geteuid() == 0 and data_dir.stat().st_uid != uid:
            os.chown(data_dir, uid, uid)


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
