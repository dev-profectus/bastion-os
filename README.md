# BastionOS

[![BastionOS CI](https://github.com/dev-profectus/bastion-os/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-profectus/bastion-os/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-emerald.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/dev-profectus/bastion-os)](https://github.com/dev-profectus/bastion-os/releases)

> **Sovereign Personal Cloud Appliance managed by Local AI — Zero Jargon, Zero Browser, Zero `docker.sock` in API.**  
> *Cloud Pessoal Soberana gerida por IA Local — Zero Jargão, Zero Browser, Soberania Total.*

---

## Why BastionOS?

Self-hosting gives families and small teams true digital sovereignty, but existing tools still expose Docker, YAML, IP addresses, browser TLS warnings, and terminal commands. **BastionOS** turns an affordable, silent Mini-PC (**Intel N100/N150 · 16 GB RAM · CPU-only**) into a closed Apple-style appliance controlled from a lightweight native desktop app (`Bastion`) with a **guardrailed local AI copilot**.

## Screenshots (Real Production & Live VM)

| Live Appliance Dashboard (mDNS Auto-Discovered) | Local AI Guardrails (Ollama Structured Outputs) |
| :---: | :---: |
| ![BastionOS Live Dashboard](docs/dashboard-live-v1.png) | ![BastionOS Local AI Guardrails](docs/ai-guardrails.jpg) |

<details>
<summary>First-Boot Zero-Jargon Wizard (3 Steps + Printable Emergency Kit PDF)</summary>

![BastionOS Welcome Wizard](docs/wizard-v1.png)

</details>

## System Architecture

```mermaid
flowchart LR
    APP["Bastion Desktop App\n(Tauri v2 + React 19 · Rust)\nmDNS Auto-Discovery · Ed25519"]
    CORE["bastion-core (FastAPI)\nUnprivileged · Zero docker.sock\nOllama Local Structured AI"]
    DB[("SQLite WAL\nHMAC-SHA256 Signed Queue\nSHA-256 Audit Chain")]
    AGENT["bastion-agent (systemd)\nVerifies HMAC · compose-guard\nAuto-Rollback · Restic · Telemetry"]
    APPS["Certified Closed Catalog\nNextcloud + AdGuard Home\nVaultwarden + Uptime Kuma + Syncthing + Actual Budget"]

    APP <-->|"LAN · TLS 1.3 pinned to the box key"| CORE
    CORE <--> DB
    AGENT <--> DB
    AGENT --> APPS
    AGENT -.->|"snapshot.json (:ro)"| CORE
```

How each part works, why, and what it costs: [`docs/ARCHITECTURE_DEEP_DIVE.md`](docs/ARCHITECTURE_DEEP_DIVE.md) (in Portuguese).

## Security & AI Guardrails

- **Zero `docker.sock` in Web/AI Layer:** `bastion-core` runs as an unprivileged user (`ProtectSystem=strict`, `NoNewPrivileges=true`) and can only read `:ro` telemetry snapshots and enqueue HMAC-signed jobs.
- **3-Tier Human-in-the-Loop AI:**
  - **Green (Deterministic):** Diagnostics & bounded auto-heal (max 3 retries / 15 min, zero LLM tokens).
  - **Yellow (1-Click Human Approval):** Service toggles, Home Shield pause/allowlist, encrypted backups, their nightly schedule and their verification, updates with automatic rollback.
  - **Red (Ed25519 Signed + Double Confirmation):** Restore of a chosen backup to a folder of its own (`/srv/bastion/restores/<id>`, never over live data), device revocation, backup target change, how many old backups stay, factory reset *(native OS Windows Hello / Touch ID prompt planned)*.
- **Tamper-Evident Audit Log:** Every action, rejection, and blocked prompt-injection attempt is recorded in a SHA-256 hash-chained audit trail (`GET /api/audit`), whose `chain_valid` flag verifies directly against SQLite in read-only mode (matching `GET /api/audit/verify`).
- **Audit Chain Verification:** `GET /api/audit/verify` re-reads the whole chain from SQLite over a read-only connection and returns `{"valid", "entries_checked", "total_entries", "broken_at", "head_hash"}`, pinpointing the first edited or deleted entry. The desktop shows it under **Segurança → Verificar cadeia**. While the core runs it also notices its newest entries being removed or rewritten. The chain is unkeyed: what was cut before the core started, or a full rewrite followed by a restart, is not detectable from the database alone — record `head_hash` and `total_entries` off the box and compare.
- **Audit Export:** save the whole persisted chain away from the box, from **Segurança**, as CSV or JSON. `GET /api/audit/export?format=json|csv` (default `json`, `Cache-Control: no-store`) needs the signature of a paired computer on a real box. Both carry what the SHA-256 check of the chain found: `integrity` in the JSON, beside `valid`, `entries_checked` and `head_hash`, and a last row without `seq` in the CSV. CSV is RFC 4180 with cells defused against spreadsheet formulas (an added `'`), so keep the JSON copy when the hashes must be recomputed.
- **Paired Computers:** **Segurança** lists the computers that can approve actions, and one can revoke another with a signature that names its fingerprint. The only one, and the one in use, cannot be revoked. `GET /api/devices` answers paired computers only. To add one, a paired computer shows a code that works once, for ten minutes, and then approves the fingerprint that the new one shows. A box takes five, all with the same powers, and the Emergency Kit replaces them all.
- **Health Alerts:** `GET /api/alerts` says what is wrong right now, the worst first (`critical`, `warning` or `info`), and the app shows it on its first page: a disk above 85%, memory above 90%, a processor above 80 °C, no backup or one older than 7 days, a check of the backups that found problems or did not end, a service that is on but not working, and readings that stopped. Fixed rules and fixed sentences, with no LLM. It does not send messages.
- **Prometheus Metrics:** `GET /api/metrics` exposes read-only, zero-PII operational gauges (`bastion_audit_chain_valid`, `bastion_audit_entries_total`, each service, pending approvals, paired devices, uptime, CPU/RAM/disk, what the files of each service take, how full the USB drive of the backups is, the temperature of the processor, the age of the last backup and how its last check ended, and the number of alerts) in Prometheus text format (`Cache-Control: no-store`). What is not known is left out, never sent as 0. From another computer it needs the certificate of the box, copied from `/var/lib/bastion/box_tls.crt`: `curl --cacert box_tls.crt --resolve bastion.local:8420:<address> https://bastion.local:8420/api/metrics`.
- **The Last 24 Hours:** `GET /api/metrics/history?hours=24` (1 to 24) returns the share of the processor, the memory and the fullest disk in use, one sample for each five minutes, with its date in UTC. What was not measured is left out. The app draws them on its first page. They are kept in 288 places that are written over, so they never grow.
- **App Logs Without Secrets:** `GET /api/apps/{service}/logs` returns the last 200 lines of a certified app at most, with passwords, tokens, keys, e-mails and IP addresses replaced by `[redacted]`. `bastion-agent` collects them once a minute and the core never touches Docker. On a real box only a paired computer can read them, with a signature, so use **Ver registos** on the card of the app. What it does and does not promise is in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#what-the-logs-of-the-apps-say).
- **Hardened Certified Stacks:** every container drops all capabilities and has a `pids_limit`, a `cpus: 1.0` limit, `noexec,nosuid` `tmpfs` mounts and rotated logs (3 × 10 MB); Nextcloud (`33:33`) and MariaDB (`999:999`) run as non-root users (with safe symlink-free data-directory ownership migration on upgrades from `1.1.0`) Vaultwarden (`10001:10001`), Uptime Kuma (`10002:10002`) and Syncthing (`10003:10003`) also have a read-only root, and only AdGuard Home re-adds `NET_BIND_SERVICE`. `provision-appliance.sh` installs pinned [`compose-guard`](https://github.com/dev-profectus/compose-guard) `1.10.0` on the appliance, `bastion-agent` surfaces gate availability via `compose_guard_available` in telemetry (warning explicitly if missing in `live` mode), and CI scores each stack (37 CIS/CWE rules; Vaultwarden, Uptime Kuma and Syncthing 100/100, the others 92/100) and boots it.
- **Backups every night, to the place you chose:** `backup.schedule`, approved with a signature, turns a nightly `restic` backup on or off. It goes to the USB drive or to the disk of the box, whichever was signed for, and never to the other one instead. The app says when the last one failed and why, when it is more than 7 days old and when nobody turned them on. [How to prepare the drive](#5-back-up-every-night).
- **As many old backups as you choose:** 3 to 30 daily, 1 to 12 weekly and 1 to 12 monthly (7, 4 and 6 if you say nothing), from the backups card. Those of the last 14 days stay in any case. The current week and month count, so 1 weekly and 1 monthly keep nothing from a month ago. `backup.policy` is a red action, because fewer of them means that older ones are removed for good after the next one. The three signed numbers go to a file that only root writes, and the backup script accepts nothing else from it. What was weighed is in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#the-nightly-backup).
- **Backups that are read back:** `backup.verify`, approved with a signature like any other action, runs `restic check` over the structure and a random 5% of the data, without writing to the repository. The app shows the result, its date and the last ten checks, warns when there is none or it failed, and the audit log keeps them. Root can also have it [run every week](#6-check-the-backups-every-week). A good result means that no problem was found in what was read, not that every file was.
- **Diagnostics fit to share:** `GET /api/diagnostics?format=md|json` (default `md`) describes versions, services, the audit chain, backups and resources for whoever helps the owner. It is built from a closed list of numbers, dates and fixed words, so it has no names, addresses, paths, keys or codes, and the desktop saves it from **Segurança**. What it does and does not promise is in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#what-the-diagnostics-say).
- **Encrypted LAN, no certificate warnings:** the desktop talks to a real box only over TLS 1.3, with the Ed25519 key it kept when it paired. No authority or internet is involved, and there is no fallback to plain HTTP, which remains only inside one computer, for the sandbox. Details in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#how-the-desktop-knows-its-box).
- **Bounded LAN API:** requests are answered only when addressed to an IP address, a name without a dot or a `.local` name; to use a domain of your own, list it in `BASTION_ALLOWED_HOSTS` (comma-separated, in `/etc/bastion/core.env`). Bodies stop at 64 KiB, and each address gets 30 proposals or chats and 30 decisions a minute.
- **Emergency Kit that recovers the box:** a printable PDF, generated in memory and opened natively on the desktop. If the only computer is lost, its key hands the box over to a new one without being sent, revokes the earlier computers and is replaced by a new Kit. Kits printed before `1.9.0` do not recover the box. Details in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#how-the-emergency-kit-works).

## Quickstart

### 1. Run Locally in Sandbox Mode (No Linux VM Required)
```powershell
# Terminal 1 — Core API + Intel N100 Simulator
cd services/core
python -m venv .venv
.\.venv\Scripts\pip install -e ".[dev]"
.\.venv\Scripts\uvicorn bastion_core.app:app --host 127.0.0.1 --port 8420

# Terminal 2 — Native Desktop App (Tauri v2 + React)
cd apps/desktop
npm install
npm run tauri dev
```

### 2. Provision a Real Ubuntu Server Appliance / VM (2 Commands)
```bash
sudo git clone https://github.com/dev-profectus/bastion-os.git /opt/bastion-os
sudo bash /opt/bastion-os/deploy/provision-appliance.sh
```
Open the `Bastion` desktop app on any PC in the same LAN — it automatically discovers `_bastion._tcp.local.` via mDNS and prompts for the printed factory pairing code. The code is never sent: both sides prove that they know it, and from then on the app only talks to that box, over TLS.

### 3. Use the Password Vault
Turn it on in the setup or on the first page of the app. It takes no sign-ups, so the owner creates the first account from a computer with SSH access to the box. Open the way to it, and keep this window open:
```bash
ssh -L 8083:127.0.0.1:8083 <user>@bastion.local
```
There, start the vault with sign-ups open, only for as long as this command runs. Create the account at `http://localhost:8083` on the computer, then press `Ctrl+C`:
```bash
F=/srv/bastion/apps/vaultwarden/docker-compose.yml
sudo docker compose -f $F stop
sudo docker compose -f $F run --rm --service-ports -e SIGNUPS_ALLOWED=true vaultwarden
```
Start it again as it was, closed to new accounts:
```bash
sudo docker compose -f $F up -d
```
Until then the app says that the vault is not working, because it was stopped by hand. The vault only answers on the box itself, so the same `ssh -L` opens it later. Phones cannot reach it: that needs an HTTPS address, which BastionOS does not set up. **Nobody can recover a forgotten master password.** A restored backup has the database as `data/db_<date>.sqlite3`: with the vault stopped, rename it to `db.sqlite3`.

### 4. Use the Service Monitor
Install it in the setup or on the first page of the app. **Create its account right away:** Uptime Kuma gives it to whoever opens its page first. The page only opens on the box itself, so go there from a computer with SSH access, and keep this window open:
```bash
ssh -L 8084:127.0.0.1:8084 <user>@bastion.local
```
Then open `http://localhost:8084` on the computer.

It watches websites and devices of the home by their address. It does **not** see the other services of the box, which only listen inside it or in networks of their own; the first page of the app shows those. Three kinds of monitor do not work:
- **Ping:** it needs a capability that the container does not have. For a device, use "TCP Port" or "HTTP(s)" instead.
- **Docker Container:** it has no access to Docker, and never will.
- **Browser Engine:** this smaller image has no browser. It has no MariaDB of its own either, and uses SQLite.

**Stop and Remove** in the app removes the container and keeps the data and the image. To delete those too, after removing it in the app:
```bash
sudo rm -r /srv/bastion/apps/uptime-kuma/data
sudo docker image rm louislam/uptime-kuma:2.5.14-slim-rootless
```
A backup made while it runs has the database as `data/kuma-backup.db`. If the restored folder has no `kuma.db`, rename it to that, with the monitor stopped.

### 5. Back Up Every Night
A backup on a separate drive survives the disk of the box. Name the drive `bastion-usb` and the box mounts it whenever it is connected. In Windows, format it as exFAT and rename it. On the box, this **erases** the partition that you give it, so look at the list first:
```bash
lsblk -o NAME,SIZE,LABEL,MODEL
sudo mkfs.ext4 -L bastion-usb /dev/sdX1
```
FAT32 does not work: it changes the name to capitals. If `/etc/fstab` already mounts something in `/media/bastion-usb`, the box leaves it as it is.

Then, in the app, choose the place under **Cópias de Segurança Encriptadas** and press **Ligar Cópias Automáticas**. Each change asks for your confirmation. The box makes a backup at about 2:00, or within an hour of being turned on if it was off at that time, and keeps the last 7 days, 4 weeks and 6 months.

- Without the drive there is no backup that night, and the app says so. It does not use the disk of the box instead.
- If the data of one service cannot be copied, the rest is copied anyway and the app says so. That night does not count as a good backup.
- The disk of the box is good for a deleted file, not for a broken disk, a theft or a fire. Neither is a drive that is always connected good for the last two.
- The key of the backups is `/etc/bastion/restic.key`. **Keep a copy of it outside the box: without it nobody opens them.**
- By hand, on the box: `sudo bastion-backup.sh usb` or `sudo bastion-backup.sh local`.

**To get something back,** open **Ver e restaurar cópias** in the same card, choose one and approve it. It goes to `/srv/bastion/restores/<id>` on the box, and the data of the apps stays as it is. Only root opens that folder. To put a file back, stop the app first, copy only what you need and keep its owner. **The second command must print nothing.** What it prints are links that the app has in its data, and one of them could take your copy, made as root, to another place of the box: do not copy to a folder in that list.
```bash
sudo docker stop bastion-vaultwarden
sudo find /srv/bastion/apps/vaultwarden/data -type l
sudo cp -p --remove-destination /srv/bastion/restores/<id>/srv/bastion/apps/vaultwarden/data/<file> /srv/bastion/apps/vaultwarden/data/
sudo docker start bastion-vaultwarden
sudo rm -r /srv/bastion/restores/<id>
```
The last line matters: what was restored is not encrypted, and it stays there until you delete it.

### 6. Check the Backups Every Week
The box can check its backups by itself, every Sunday at about 4:00. Nobody approves each of those checks, so only root can turn it on, on the box:
```bash
sudo systemctl enable --now bastion-verify.timer
```
`BASTION_WEEKLY_VERIFY=1` does the same when the provisioner runs, and `0` turns it off. The app marks these checks as weekly. The check reads the last backup that was made, however old.

### 7. Keep Folders in Sync
[Syncthing](https://syncthing.net) keeps the same folders alike on your computers and phones, with a copy on the box. Install it in the setup or on the first page of the app. **Set a password right away,** with no other web page open: until then its page asks for none. It only opens on the box itself, so go there from a computer with SSH access, and keep this window open:
```bash
ssh -L 8384:127.0.0.1:8384 <user>@bastion.local
```
Then open `http://localhost:8384` on the computer, set the user and the password under **Actions → Settings → GUI**, and add the other devices, each with Syncthing installed and by its device ID. Create the folders on the box inside `/var/syncthing`, such as `/var/syncthing/Photos`. They are in `/srv/bastion/apps/syncthing/data`, with the same names.

- **It is not a backup.** A file deleted on one device disappears from all of them. The [nightly backup](#5-back-up-every-night) of the box keeps the folders, the configuration and the keys. It leaves out the index, which Syncthing makes again by itself. A file that disappears while the backup reads it can make that night count as incomplete; the earlier backups stay.
- **The box calls the others.** Its sync port is not open to your network, so the other devices cannot start the connection. It finds them through the public servers of the Syncthing project, which see the device IDs and the addresses. When there is no direct way, the data goes through a public relay, always encrypted between the devices.
- **To keep it at home,** give each device a fixed address in the page of the box, under **Edit → Advanced → Addresses**, such as `tcp://<address>:22000`. Then turn off **Global Discovery** and **Enable Relaying** under **Actions → Settings → Connections**. The reports of crashes to the project are on until you turn them off, in **Actions → Advanced → Options**.

**Remove** in the app removes the container and keeps the folders, and so does a factory reset. Installed again, it goes on with the same devices. To delete the folders and forget the devices, after removing it in the app:
```bash
sudo rm -r /srv/bastion/apps/syncthing/data
sudo docker image rm syncthing/syncthing:2.2.0
```

### 8. Keep the Household Budget
[Actual Budget](https://actualbudget.org) keeps the accounts of the house on the box. Install it in the setup or on the first page of the app. **Set its password right away,** with no other web page open: whoever opens its page first chooses it. It only opens on the box itself, so go there from a computer with SSH access, and keep this window open:
```bash
ssh -L 8085:127.0.0.1:8085 <user>@bastion.local
```
Then open `http://localhost:8085` on the computer. Use that address: the page does not work over plain HTTP with any other. Turn on the end-to-end encryption in its settings: without it, whoever has root on the box can read the budget.

A backup made while it runs has the databases in `data/backup/server-files` and `data/backup/user-files`. If the restored `data/server-files` has no `account.sqlite`, copy what is in those two folders to `data/server-files` and `data/user-files`, with the budget stopped and with the same two commands as [above](#5-back-up-every-night).

**Remove** in the app removes the container and keeps the data and the image. To delete those too, after removing it in the app:
```bash
sudo rm -r /srv/bastion/apps/actual-budget/data
sudo docker image rm actualbudget/actual-server:26.12.0
```

To update an installed appliance, follow the steps at the end of [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#after-updating-an-installed-box).

## Roadmap

- [x] **`v0.1.0`** — Native Tauri v2 desktop app (`PT-PT`/`EN`), Intel N100 sandbox, 3-tier AI guardrails (Ollama JSON Schema), SHA-256 audit log, native Emergency Kit PDF.
- [x] **`v0.2.0`** — SQLite WAL persistence, HMAC-SHA256 signed queue, isolated `bastion-agent` (Docker + `compose-guard` + rollback), real Rust `mdns-sd` discovery & Ed25519 identity, 1-command Ubuntu LTS factory provisioner validated live on VM.
- [x] **`v1.0.0`** — End-to-end Ed25519 cryptographic approval verification (Rust ↔ FastAPI), real AdGuard Home & Nextcloud telemetry/control, Restic AES-256 backup/restore automation, and automated Windows `.msi`/`.exe` installer releases.
- [x] **`v1.1.0`** — Security hardening release: fail-closed Ed25519 approvals bound to `id+action+sha256(params)`, effective RED actions in `live` mode, WYSIWYS approval cards, atomic `running` job claiming with exception-safe rollback in `bastion-agent`, `ufw` default-deny in the provisioner, and a corrected desktop CSP.
- [x] **`v1.2.0`** — On-disk audit chain verification (`GET /api/audit/verify`) and certified stacks aligned with `compose-guard` 1.2.0 (CG018–CG020), now verified by a CI boot test.
- [x] **`v1.3.0`** — Audit chain export (`GET /api/audit/export`, JSON/CSV) and certified stacks with CPU limits and log rotation, aligned with `compose-guard` 1.3.0 (CG021–CG023).
- [x] **`v1.4.0`** — Read-only Prometheus metrics (`GET /api/metrics`) and certified stacks with `noexec,nosuid` `tmpfs` mounts, aligned with `compose-guard` 1.4.0 (CG024–CG025).
- [x] **`v1.5.0`** — Honest live telemetry (no invented RAM, disk or SMART/RAID health; `waiting` until the first agent snapshot), recovery from corrupt queue rows and interrupted jobs, security headers on every API response, and certified stacks gated by `compose-guard` 1.5.0 (CG026–CG027).
- [x] **`v1.6.0`** — Approvals only of an unaltered queued action and never twice, backups and restores no longer cut at 180 s, database dumps written atomically, and certified stacks checked with `compose-guard` 1.6.0 (CG001–CG033).
- [x] **`v1.6.1`** — Security release: no restart, approval or pairing without the owner's own key or code, approval cards that do not depend on the box, bounded requests, and no root writes through paths the core controls (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md)).
- [x] **`v1.7.0`** — The desktop knows its box: signed answers, pairing that never sends the factory code, and the owner's signature to finish the setup or reject a proposal (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#how-the-desktop-knows-its-box)).
- [x] **`v1.8.0`** — The audit check sees the newest entries removed from a running box, a **Verify chain** button in the desktop, and certified stacks checked with `compose-guard` 1.7.0 (CG001–CG035).
- [x] **`v1.9.0`** — TLS 1.3 between the desktop and the box, pinned to the box's own key, and an Emergency Kit that really recovers the box. **Apps up to `1.8.0` do not open an updated box, and Kits printed before do not recover it** (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#after-updating-an-installed-box)).
- [x] **`v1.10.0`** — A password vault (Vaultwarden) in the certified catalogue, and `backup.verify`, which reads the backups back with `restic check` after a signed approval.
- [x] **`v1.10.1`** — Security release: no root writes through links swapped by an app, changes of the box kept whole or not at all, idle connections closed, and approvals that name the box (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B14–B23).
- [x] **`v1.11.0`** — Backups every night, turned on by the owner with a signature, a USB drive that the box mounts by itself, failures that show in the app, a service monitor (Uptime Kuma) and diagnostics to share (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B24–B32).
- [x] **`v1.12.0`** — Folder sync (Syncthing), what is wrong with the box in one place (`GET /api/alerts` and a panel in the app), more figures in `GET /api/metrics`, and the processor measured (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B33–B41).
- [x] **`v1.13.0`** — The last 24 hours of the box in the app, and the last lines of each app without the secrets in them, for paired computers only (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B42–B50).
- [x] **`v1.14.0`** — Up to five paired computers, each let in with a code and the approval of another, and taken out again, and the audit log saved by paired computers only (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B51–B57).
- [x] **`v1.15.0`** — The temperature of the processor, with an alert and a metric, and how many old backups stay, signed by a paired computer, with those of the last 14 days always kept (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B58–B62).
- [x] **`v1.16.0`** — The list of the backups and the restore of a chosen one to a folder of its own, signed by a paired computer, and the household budget (Actual Budget) as an optional app (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md), B63–B64).
- [x] **`v1.17.0`** — What each app takes on the disk and the room on the USB drive of the backups, with an alert and two metrics, and the fixes B65 to B71 (see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md)).

## License

Licensed under the [Apache License 2.0](LICENSE).
