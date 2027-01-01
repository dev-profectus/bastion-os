# Security Policy — BastionOS

## Architectural Security Guarantees

1. **Zero `docker.sock` in API / AI layers:** `bastion-core` runs unprivileged and never executes shell commands or raw Docker calls.
2. **Closed Certified Catalog:** Only pre-audited app manifests (`catalog/*.json`, validated with `compose-guard`) can be managed — no arbitrary user containers or web terminal.
3. **3-Tier Local AI Guardrails:**
   - **Green (Deterministic):** Read-only diagnostics and bounded auto-heal.
   - **Yellow (1-Click Human Approval):** Service toggles, backups (which the owner can also approve once for every night) and their verification (which root can also schedule every week), safe updates with automatic rollback.
   - **Red (Ed25519 Device Signature + Double Confirmation):** Staged restore, device revocation, backup target change, how many old backups stay, factory reset *(native OS biometric prompt planned; Restic repository key lives in `/etc/bastion/restic.key`)*.
4. **Authenticated and Encrypted Box:** The desktop only talks to a box over TLS 1.3 with the key it kept when it paired, only uses answers signed by that key, and never sends the factory code. There is no fallback to plain HTTP and no certificate to accept by hand.
5. **Recovery on Paper:** Only the Emergency Kit hands a box over to a new computer. The box makes its key, sends it once over TLS to be printed and does not keep it; recovering does not send it.
6. **Zero-Knowledge Design:** Encryption keys and device credentials are generated locally on the appliance and never leave the user's home network.

## Audits

[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) lists the findings of the latest internal review, their fixes and the known limits.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `dev-profectus/bastion-os` rather than opening public issues.
