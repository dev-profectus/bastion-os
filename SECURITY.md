# Security Policy — BastionOS

## Architectural Security Guarantees

1. **Zero `docker.sock` in API / AI layers:** `bastion-core` runs unprivileged and never executes shell commands or raw Docker calls.
2. **Closed Certified Catalog:** Only pre-audited app manifests (`catalog/*.json`, validated with `compose-guard`) can be managed — no arbitrary user containers or web terminal.
3. **3-Tier Local AI Guardrails:**
   - **Green (Deterministic):** Read-only diagnostics and bounded auto-heal.
   - **Yellow (1-Click Human Approval):** Service toggles, backups, safe updates with automatic rollback.
   - **Red (Biometrics + Double Confirmation):** Restore, device revocation, recovery key rotation, factory reset.
4. **Zero-Knowledge Design:** Encryption keys and device credentials are generated locally on the appliance and never leave the user's home network.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `dev-profectus/bastion-os` rather than opening public issues.
