# Changelog

All notable changes to BastionOS will be documented in this file.

## [0.2.0] - 2026-12-02

### Added
- **SQLite WAL Persistence & HMAC-SHA256 Signed Action Queue (`bastion-core`):**
  - Persistent appliance state, paired devices, and tamper-evident SHA-256 audit log across restarts.
  - Dual `sandbox` / `live` mode reading read-only `/var/lib/bastion/snapshot.json` with zero `docker.sock` exposure.
- **Isolated Host Agent (`services/agent` — `bastion-agent`):**
  - Verifies HMAC-SHA256 signatures on approved queue jobs before execution and blocks tampered rows.
  - Deterministic certified Compose templates (`nextcloud` + `mariadb`, `adguard`) with auto-generated secrets, `compose-guard` precheck, and automatic rollback on failed healthchecks.
  - Atomic host telemetry collector (`snapshot.json`).
- **Real mDNS Auto-Discovery & Ed25519 Identity (`apps/desktop` — Tauri v2):**
  - Native Rust `mdns-sd` discovery of `_bastion._tcp.local.` appliances on the LAN with zero IP entry.
  - Persistent local Ed25519 keypair (`ed25519-dalek`) and real device hostname pairing.
  - Native Ollama JSON Schema structured outputs + non-blocking 30s TTL status cache.
- **Factory Appliance Provisioning (`deploy/`):**
  - 1-command Ubuntu LTS provisioner (`provision-appliance.sh`), Avahi mDNS manifest, hardened `systemd` units, and declarative Ansible playbook — validated end-to-end on Ubuntu 26.04.1 LTS VM.
## [0.1.0] - 2026-12-02

### Added
- **Native Desktop App (`Bastion` — Tauri v2 + React 19 + TypeScript + Tailwind v4):**
  - Zero-browser desktop experience with bilingual `PT-PT` / `EN` zero-jargon UI.
  - 3-Step First-Boot Wizard (LAN discovery, factory pairing code, OS biometric binding, printable Emergency Kit PDF saved & opened natively via Rust).
  - Integrated Files view + 1-click native Windows Explorer folder command.
  - Home Shield controls (pause, resume, allow website) and Sandbox Lab fault simulator.
- **Unprivileged Core API (`bastion-core` — FastAPI):**
  - Closed certified catalog loader (`nextcloud`, `adguard`) with security score enforcement.
  - Intel N100 (16 GB RAM CPU-only) hardware & deterministic auto-heal simulator (bounded 3x/15m).
  - 3-tier action guardrail engine (Green auto-exec, Yellow 1-click approval, Red biometrics + double confirmation).
  - Tamper-evident SHA-256 hash-chained Audit Log (`GET /api/audit`).
  - On-demand Local AI Copilot (Ollama auto-detection + structured JSON guardrails + bilingual deterministic fallback).
- **DevSecOps CI Pipeline:** Python pytest/ruff, Vitest/TypeScript build, Rust `cargo check`, catalog verification, Bandit, and Gitleaks.
