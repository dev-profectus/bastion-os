from __future__ import annotations

from pathlib import Path

CERTIFIED_TEMPLATES: dict[str, str] = {
    "nextcloud": """services:
  nextcloud-db:
    image: mariadb:10.11
    container_name: bastion-nextcloud-db
    restart: unless-stopped
    mem_limit: 512m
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
      retries: 3

  nextcloud:
    image: nextcloud:30.0.4-apache
    container_name: bastion-nextcloud
    restart: unless-stopped
    depends_on:
      nextcloud-db:
        condition: service_healthy
    mem_limit: 2048m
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
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:80/ || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
""",
}


def render_certified_compose(app_id: str, apps_root: Path) -> Path:
    if app_id not in CERTIFIED_TEMPLATES:
        raise ValueError(f"App '{app_id}' is not in the closed certified catalog")
    app_dir = apps_root / app_id
    app_dir.mkdir(parents=True, exist_ok=True)
    compose_path = app_dir / "docker-compose.yml"
    compose_path.write_text(CERTIFIED_TEMPLATES[app_id], encoding="utf-8")
    return compose_path
