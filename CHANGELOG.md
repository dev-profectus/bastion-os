# Changelog

All notable changes to BastionOS will be documented in this file.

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
