#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash /opt/bastion-os/deploy/provision-appliance.sh" >&2
  exit 1
fi

# 1 turns the weekly check of the backups on, 0 turns it off, and without it nothing changes.
WEEKLY_VERIFY="${BASTION_WEEKLY_VERIFY:-}"
if [[ ! "$WEEKLY_VERIFY" =~ ^[01]?$ ]]; then
  echo "BASTION_WEEKLY_VERIFY must be 0 or 1" >&2
  exit 1
fi

REPO_DIR="${BASTION_REPO_DIR:-/opt/bastion-os}"
STATE_DIR="/var/lib/bastion"
ETC_DIR="/etc/bastion"
APPS_DIR="/srv/bastion/apps"
COMPOSE_GUARD_VERSION="1.10.0"

echo "[1/6] Installing base packages (Python, Avahi mDNS, Docker, Restic, UFW)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip avahi-daemon docker.io docker-compose-v2 restic ufw curl

echo "[2/6] Creating unprivileged 'bastion' user and hardened directories..."
if ! id -u bastion >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin bastion
fi
mkdir -p "$STATE_DIR" "$ETC_DIR" "$APPS_DIR"
chown root:bastion "$STATE_DIR" "$ETC_DIR"
chmod 0775 "$STATE_DIR"
chmod 0750 "$ETC_DIR"
# Holds the database passwords, which the containers read through their own mounts.
chmod 0700 "$APPS_DIR"

echo "[3/6] Generating unique factory pairing code and HMAC agent secret..."
if [[ ! -f "$ETC_DIR/agent.key" ]]; then
  python3 -c 'import secrets; print(secrets.token_hex(32))' > "$ETC_DIR/agent.key"
  chown root:bastion "$ETC_DIR/agent.key"
  chmod 0640 "$ETC_DIR/agent.key"
fi
AGENT_SECRET="$(cat "$ETC_DIR/agent.key")"

if [[ ! -f "$ETC_DIR/restic.key" ]]; then
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$ETC_DIR/restic.key"
  chown root:root "$ETC_DIR/restic.key"
  chmod 0600 "$ETC_DIR/restic.key"
fi
install -m 0750 "$REPO_DIR/deploy/scripts/bastion-backup.sh" /usr/local/sbin/bastion-backup.sh
install -m 0750 "$REPO_DIR/deploy/scripts/bastion-restore.sh" /usr/local/sbin/bastion-restore.sh
install -m 0750 "$REPO_DIR/deploy/scripts/bastion-verify.sh" /usr/local/sbin/bastion-verify.sh

if [[ ! -f "$ETC_DIR/core.env" ]]; then
  PAIR_CODE="$(python3 -c 'import secrets; a="ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; print("BSTN-"+"".join(secrets.choice(a) for _ in range(4))+"-"+"".join(secrets.choice(a) for _ in range(4)))')"
  cat > "$ETC_DIR/core.env" <<EOF
BASTION_MODE=live
BASTION_DB_PATH=$STATE_DIR/core.db
BASTION_SNAPSHOT_PATH=$STATE_DIR/snapshot.json
BASTION_CATALOG_DIR=$REPO_DIR/catalog
BASTION_APPS_ROOT=$APPS_DIR
BASTION_AGENT_SECRET=$AGENT_SECRET
BASTION_PAIRING_CODE=$PAIR_CODE
BASTION_OLLAMA_URL=http://127.0.0.1:11434
BASTION_OLLAMA_MODEL=llama3.2:3b
EOF
  chown root:bastion "$ETC_DIR/core.env"
  chmod 0640 "$ETC_DIR/core.env"
fi

echo "[4/6] Installing bastion-core and bastion-agent Python virtualenvs..."
python3 -m venv "$REPO_DIR/services/core/.venv"
"$REPO_DIR/services/core/.venv/bin/pip" install -q --upgrade pip
"$REPO_DIR/services/core/.venv/bin/pip" install -q -e "$REPO_DIR/services/core"

python3 -m venv "$REPO_DIR/services/agent/.venv"
"$REPO_DIR/services/agent/.venv/bin/pip" install -q --upgrade pip
"$REPO_DIR/services/agent/.venv/bin/pip" install -q -e "$REPO_DIR/services/agent"
"$REPO_DIR/services/agent/.venv/bin/pip" install -q \
  "https://github.com/dev-profectus/compose-guard/archive/refs/tags/v${COMPOSE_GUARD_VERSION}.tar.gz"
ln -sf "$REPO_DIR/services/agent/.venv/bin/compose-guard" /usr/local/bin/compose-guard

echo "[5/6] Configuring Avahi mDNS (_bastion._tcp), systemd units, and LAN firewall..."
cp "$REPO_DIR/deploy/avahi/bastion.service" /etc/avahi/services/bastion.service
cp "$REPO_DIR/deploy/systemd/bastion-core.service" /etc/systemd/system/bastion-core.service
cp "$REPO_DIR/deploy/systemd/bastion-agent.service" /etc/systemd/system/bastion-agent.service
cp "$REPO_DIR/deploy/systemd/bastion-verify.service" /etc/systemd/system/bastion-verify.service
cp "$REPO_DIR/deploy/systemd/bastion-verify.timer" /etc/systemd/system/bastion-verify.timer
# Off until the owner turns it on in the app, with a signature.
cp "$REPO_DIR/deploy/systemd/bastion-backup.service" /etc/systemd/system/bastion-backup.service
cp "$REPO_DIR/deploy/systemd/bastion-backup.timer" /etc/systemd/system/bastion-backup.timer
# In this folder, an entry for the same place in /etc/fstab wins over it.
USB_UNIT="$(systemd-escape --path --suffix=mount /media/bastion-usb)"
install -D -m 0644 "$REPO_DIR/deploy/systemd/bastion-usb.mount" "/usr/local/lib/systemd/system/$USB_UNIT"

cp "$REPO_DIR/deploy/systemd/srv-bastion-restores.mount" /etc/systemd/system/srv-bastion-restores.mount

mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/99-bastion.conf
systemctl restart systemd-resolved || true
ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf

systemctl daemon-reload
systemctl enable --now avahi-daemon docker
# Nothing else of the box needs it: without it, only the restore of a chosen backup is refused.
systemctl enable --now srv-bastion-restores.mount || echo "WARNING: /srv/bastion/restores is not protected" >&2
systemctl enable bastion-agent bastion-core
# Not just started: one that is already running would go on with the code from before the update.
systemctl restart bastion-agent bastion-core
# Off until root asks for it here: each of its checks runs without the signature of a computer.
if [[ "$WEEKLY_VERIFY" == "1" ]]; then
  systemctl enable --now bastion-verify.timer
elif [[ "$WEEKLY_VERIFY" == "0" ]]; then
  systemctl disable --now bastion-verify.timer
fi
if ! systemctl enable "$USB_UNIT"; then
  echo "  /etc/fstab already says what goes in /media/bastion-usb: left as it is"
elif [[ -e /dev/disk/by-label/bastion-usb ]] && ! systemctl start "$USB_UNIT"; then
  echo "  The USB drive could not be mounted. See: journalctl -u '$USB_UNIT'" >&2
fi

ufw default deny incoming >/dev/null || true
ufw default allow outgoing >/dev/null || true
ufw allow 5353/udp comment "mDNS LAN" >/dev/null || true
for subnet in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 100.64.0.0/10; do
  ufw allow from "$subnet" to any port 22 proto tcp comment "SSH LAN/Tailscale" >/dev/null || true
  ufw allow from "$subnet" to any port 8420 proto tcp comment "BastionOS Core API LAN" >/dev/null || true
done
ufw --force enable >/dev/null || true

core_answers() {
  curl -fsS --noproxy '*' --max-time 3 "$@" >/dev/null 2>&1
}
TLS_READY=0
for _ in $(seq 30); do
  if core_answers --tlsv1.3 --cacert "$STATE_DIR/box_tls.crt" \
    --resolve bastion.local:8420:127.0.0.1 https://bastion.local:8420/api/health; then
    TLS_READY=1
    break
  fi
  sleep 1
done
if [[ "$TLS_READY" != "1" ]] || core_answers http://127.0.0.1:8420/api/health; then
  echo "bastion-core is not answering over TLS only. See: journalctl -u bastion-core" >&2
  exit 1
fi

echo "[6/6] Optional local Ollama check..."
if [[ "${SKIP_OLLAMA:-0}" != "1" ]] && ! command -v ollama >/dev/null 2>&1; then
  echo "  Tip: install Ollama later with 'curl -fsSL https://ollama.com/install.sh | sh && ollama pull llama3.2:3b'"
fi

DISPLAY_CODE="$(grep '^BASTION_PAIRING_CODE=' "$ETC_DIR/core.env" | cut -d= -f2)"
echo ""
echo "============================================================"
echo " BastionOS Appliance Provisioned Successfully!"
echo " mDNS Service : _bastion._tcp.local. (port 8420, TLS 1.3)"
echo " Factory Code : $DISPLAY_CODE"
echo "============================================================"
