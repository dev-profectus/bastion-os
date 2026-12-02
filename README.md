# BastionOS

> **Sovereign Personal Cloud Appliance managed by Local AI — Zero Jargon, Zero Browser, Zero Cloud Lock-In.**  
> *Cloud Pessoal Soberana gerida por IA Local — Zero Jargão, Zero Browser, Soberania Total.*

## Architecture Overview (v0.1 Sandbox -> v1.0 Appliance)

- **Target Hardware:** Silent, low-power Mini-PC (Intel N100/N150, 16 GB RAM, 100% CPU-only).
- **Desktop Client (`apps/desktop`):** Native **Tauri v2 + React** app (`Bastion`) with LAN mDNS auto-discovery, OS biometric auth (Windows Hello / Touch ID + Ed25519), zero browser warnings, bilingual `PT-PT` / `EN`.
- **Core API & Local AI (`services/core`):** Unprivileged FastAPI service with deterministic N100 simulator (v0.1), on-demand local Ollama 3B copilot with strict JSON-schema action guardrails, and immutable audit log.
- **Closed Certified Catalog (`catalog/`):**
  1. **My Files & Photos** (`Nextcloud` — integrated view + 1-click Explorer folder)
  2. **Home Shield** (`AdGuard Home` — simplified ad/phishing protection UI)
- **Backups & Recovery:** Automated AES-256 Restic backups (External USB auto-detect or Zero-Knowledge Cloud) + printable **Emergency Kit PDF**.

## License

Licensed under the [Apache License 2.0](LICENSE).
