# Security audit, 2026-12-24

Internal red-team review of `bastion-core`, `bastion-agent`, the deployment scripts and the desktop app, starting from
version 1.6.0. It looked for authentication and authorization bypasses, injection, path traversal, race conditions,
denial of service, leaks in errors and logs, and flaws in the signed queue and the audit chain.

**Versions up to and including 1.6.0 are affected by every finding below.** All of them are fixed in 1.6.1, each with a
test that fails without the fix. The first two can be used by any device on the same network, without credentials.

| Id | Severity | Finding | Fix |
| :- | :------: | :------ | :-- |
| B1 | P1 | Services could be restarted without a signature | Only the internal watchdog may queue an auto-heal |
| B2 | P1 | One proposal could make the state and the audit log answer 500 | Parameters are checked before they are stored |
| B3 | P1 | The approval card trusted the title and tier sent by the box | The desktop uses its own catalogue |
| B4 | P2 | No bound on body size, proposals or model calls | 64 KiB, 30 requests a minute, one model call at a time |
| B5 | P2 | Any `Host` was accepted (DNS rebinding) | Only addresses and local names, plus an allow list |
| B6 | P2 | Root wrote through paths the unprivileged core controls | Exclusive temporary files in folders only root can change |
| B7 | P3 | A stored origin replaced the signature of an approval | The exemption is an argument, not a database value |
| B8 | P3 | A live box without its own code used the published demo code | Such a box refuses to start |

## Findings

### B1 · P1 · Services could be restarted without a signature
- **Where:** `services/core/src/bastion_core/simulator.py`, `propose_action`.
- **Effect:** `app.auto_heal` is a green action, so it runs without approval, but it is the same restart as `app.restart`, which needs
  an Ed25519 signature. Anyone on the network could propose it without the watchdog's limit of three in fifteen minutes and keep DNS
  and files unavailable.
- **Fix:** the action is refused unless the core's own watchdog asks for it. The language model is no longer told that it exists.

### B2 · P1 · One proposal could make the state and the audit log answer 500
- **Where:** `models.py`, `simulator.py`, `store.py`, `app.py`, `audit_export.py`.
- **Effect:** action parameters were stored without checks. Some values cannot be written back as JSON, so `/api/state` and
  `/api/audit` failed from then on and the desktop could not open the box. One variant broke the JSON export of the audit log for good.
- **Fix:** parameters must be plain, finite, valid text and at most 1 KiB, otherwise the answer is 400 and nothing is stored. Rows
  stored by older versions no longer break those answers: the proposal is skipped, and the audit entry stays without its details.

### B3 · P1 · The approval card trusted the title and tier sent by the box
- **Where:** `apps/desktop/src/App.tsx`, `ai_copilot.py`.
- **Effect:** the signature covers the action and its parameters, but the title, the reason and the tier came from the box over plain
  HTTP. A fake box on the network could present a factory reset as a one-click restart and use the signature on the real box. In a
  smaller variant, the text written by the language model became the reason shown on the card.
- **Fix:** title and tier come from a catalogue inside the desktop, which a test keeps equal to the core's. The card always shows the
  action and its parameters, and an action the desktop does not know cannot be approved. The model's text stays in the chat.

### B4 · P2 · No bound on body size, proposals or model calls
- **Where:** `app.py`, `ai_copilot.py`.
- **Effect:** without credentials, a caller could store megabytes that every later state request returned, add rows without end, and
  hold every worker thread with chat requests.
- **Fix:** bodies over 64 KiB get 413. Each address gets 30 proposals or chats and, counted apart, 30 decisions a minute, then 429.
  While the model is busy the assistant uses its fixed answers. The health endpoint no longer waits for a worker thread.

### B5 · P2 · Any `Host` was accepted
- **Where:** `app.py`, `hosts.py`.
- **Effect:** a web page open on a computer at home could point its own domain at the box and then use the API as if it were on the
  network, because the box has no login for reading or proposing.
- **Fix:** only addresses, names without a dot, `.local` names and the ones listed in `BASTION_ALLOWED_HOSTS` are answered.

### B6 · P2 · Root wrote through paths the unprivileged core controls
- **Where:** `services/agent/src/bastion_agent/collector.py`, `deploy/scripts/`, `deploy/provision-appliance.sh`.
- **Effect:** the agent and the backup script, both root, used predictable temporary names in a folder the core can write to. A
  compromised core could use a link to make root overwrite any file. The database dump, the restored files and the service passwords
  could also be read by every local user.
- **Fix:** the agent creates its temporary file exclusively and writes through the open descriptor. The backup script works inside a
  folder that it checks and closes to others, and refuses one that is a link or belongs to someone else. Dumps, restores and the
  applications folder are readable by root only.

### B7 · P3 · A stored origin replaced the signature of an approval
- **Where:** `simulator.py`, `approve_action`.
- **Effect:** the setup wizard may enable the chosen services without a signature. That was decided by a column of the queue which the
  queue signature does not cover, so whoever could write to the database could approve any action.
- **Fix:** the wizard passes the exemption in its own call.

### B8 · P3 · A live box without its own code used the published demo code
- **Where:** `simulator.py`.
- **Effect:** the provisioner always writes a random code, so only hand-made installations were affected.
- **Fix:** in live mode the core refuses to start without `BASTION_PAIRING_CODE`. The sandbox is unchanged.

## Known limits

These need a change of protocol and are not fixed:

- The desktop and the box talk over plain HTTP on the home network, and the desktop does not pin the identity of the box.
- Rejecting a proposal needs no signature. Neither does finishing the wizard, between pairing and the end of the setup.
- The core holds the secret that signs the queue, so a compromised core can ask the agent for any action of the closed catalogue.
- The limits per minute are kept in memory and count addresses. They restart with the service.

## After updating an installed box

1. Update the checkout and run the provisioner again: it installs the new backup scripts and closes the applications folder.
2. Restart `bastion-agent` and `bastion-core`, then run one backup, which closes the folder of the earlier dumps.
3. Install the desktop app 1.6.1 on every paired computer: B3 is fixed there.
4. If the box is reached by a domain name of your own, add it to `BASTION_ALLOWED_HOSTS` in `/etc/bastion/core.env`.
