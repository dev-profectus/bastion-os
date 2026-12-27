# Security audit, 2026-12-24

Internal red-team review of `bastion-core`, `bastion-agent`, the deployment scripts and the desktop app, starting from
version 1.6.0. It looked for authentication and authorization bypasses, injection, path traversal, race conditions,
denial of service, leaks in errors and logs, and flaws in the signed queue and the audit chain.

**Versions up to and including 1.6.0 are affected by every finding below.** B1 to B8 are fixed in 1.6.1. B9 to B11 needed a
change of protocol: they were known limits of 1.6.1 and are fixed in 1.7.0. B12 was a known limit until 1.8.0, and B13 was found
while fixing it; both fixes are in `main` and will be in 1.9.0. Each fix has a test that fails without it.
B1, B2, B10 and B11 can be used by any device on the same network, without credentials.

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
| B9 | P1 | A fake box could pass for the real one and collect the pairing code | The box signs its answers; the code is never sent |
| B10 | P2 | Anyone on the network could finish the setup | It needs the signature of the paired computer |
| B11 | P2 | Anyone on the network could reject pending proposals | It needs the signature of a paired computer |
| B12 | P2 | The traffic could be read on the network, recovery key included | TLS 1.3 with the key of the box, and nothing else |
| B13 | P2 | The Emergency Kit promised a recovery that did not exist | The Kit signs for a new computer, without being sent |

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

### B9 · P1 · A fake box could pass for the real one and collect the pairing code
- **Where:** `apps/desktop/src/App.tsx`, `api.ts`; `simulator.py`, `pair_device`.
- **Effect:** the desktop opened the first box announced by mDNS and believed what it said. The factory code was sent to it as typed, so
  a fake box could keep it and pair with the real one first.
- **Fix:** see [How the desktop knows its box](#how-the-desktop-knows-its-box).

### B10 · P2 · Anyone on the network could finish the setup
- **Where:** `simulator.py`, `complete_wizard`.
- **Effect:** between pairing and the end of the setup, any device could choose the services and the backup destination, and close the
  setup before the owner did. A name outside the catalogue was accepted and written to the audit log.
- **Fix:** a live box needs an Ed25519 signature of the paired computer over the box, that pairing and every choice, so a recorded one is
  worthless after a factory reset. Only certified services are accepted. Refusals are audited and limited per minute.

### B11 · P2 · Anyone on the network could reject pending proposals
- **Where:** `simulator.py`, `reject_action`.
- **Effect:** any device could cancel each proposal before the owner approved it, such as a backup or an update, and the audit log
  named a person as the author.
- **Fix:** a live box needs the signature of a paired computer over the box and the proposal.

### B12 · P2 · The traffic could be read on the network
- **Where:** `deploy/systemd/bastion-core.service`, `apps/desktop/src/api.ts`.
- **Effect:** answers were signed but travelled in plain HTTP. Whoever could record the home network read the state of the box, and also
  the recovery key at the end of the pairing and when the PDF was made.
- **Fix:** a box only speaks TLS 1.3, with a certificate that holds its own key and that no authority signs. The desktop's native side
  (`src-tauri/src/tls.rs`) compares that key before it sends anything. The window itself can no longer reach the network. A live core
  started without TLS refuses every other computer. See [below](#how-the-desktop-knows-its-box).

### B13 · P2 · The Emergency Kit could not recover the box
- **Where:** `emergency_kit.py`, `simulator.py`, `pair_device`; `apps/desktop/src/App.tsx`.
- **Effect:** the printed Kit told the owner to recover the box from a new computer with its key. The app had no such option, and the
  box kept a hash of the key that nothing read. Whoever lost their only computer lost control of the box, except through SSH.
- **Fix:** see [How the Emergency Kit works](#how-the-emergency-kit-works). The old hash is deleted, because those keys crossed the
  network in the clear (B12): **Kits printed before 1.9.0 do not recover the box**, and the app asks for a new one.

## How the desktop knows its box

1. On its first start the box makes an Ed25519 key, in a file that only the core can read (`box_ed25519.key`, beside the database). If the
   file is damaged the core does not start, instead of quietly becoming another box.
2. To pair, each side shows that it knows the factory code without sending it: an HMAC over both public keys, the names and a random
   value, with a key derived from the code and the key of the box (scrypt, 32 MiB). A fake box can neither answer nor use what it received.
   Trying every code against a recorded pairing costs about 0.1 s for each of 2^40, and a code pairs once.
3. The desktop then keeps the key of the box. The box signs every answer together with the request it answers and a random value from the
   desktop. An answer that was changed, repeated or signed by another key is not used.
4. All of it travels over TLS 1.3 with that same key. Names, dates and authorities are ignored: only the key counts, and every
   connection proves it again, because none is resumed. Nothing is sent to whoever does not hold it. A computer that kept the key
   before there was TLS needs no code. To learn the key of a new box the desktop only makes the handshake, and the pairing is then
   bound to that key: someone in the middle has to show another one, and the box refuses what was made for it.
5. The rule depends on the address and not on what the box says: only this computer itself, where the sandbox runs, is exempt. Among
   several boxes the desktop opens the one it knows. For an unknown box it only shows the pairing step, with a warning if it has another.

A computer that is already paired types the code once more to confirm its box. Nothing changes on the box.

## How the Emergency Kit works

1. The key on paper has 100 random bits. From it and the key of the box, both sides derive an Ed25519 key and a proof key. The box keeps
   the public half and the proof key, so reading its database is not enough to recover it. The paper only works for that box.
2. A new computer signs its own public key, its name and a random value with the Kit. The key itself is not sent. Someone in the middle
   shows another box key, and what was signed for it is refused by the real box. Each signature is accepted once.
3. The box answers with a proof made with the Kit, and only then does the computer keep its key, as when pairing.
4. The new computer takes the place of all the earlier ones, which may have been stolen: their signatures are refused from then on.
5. A new Kit comes with the answer. The one that was used stops working when the owner confirms that the new one is saved, so an
   interruption in between does not lock the owner out. Until then both work.
6. A paired computer makes a new Kit at any time, under **Segurança**. Making and confirming one take its signature over the box and
   the last Kit, so neither can be repeated.
7. Five attempts a minute for each address, counted apart from the pairing. The box audits each one it checks, never with the key.

## Known limits

- TLS hides what is said, not that it is said: addresses, times and sizes can still be seen on the network.
- A recording made before the update still shows what it showed, such as the recovery key of a pairing done over plain HTTP.
- Whoever holds the paper and is on the network can take the box over, and whoever controls a paired computer can replace the Kit. The
  other computers are told that they lost the box, but only when their app is opened.
- The Kit does not recover a setup that was never finished, or a computer lost before a new Kit was made. Both still need SSH.
- The Kit does not decrypt the backups: their key is `/etc/bastion/restic.key`, and a copy of it belongs outside the box.
- The key exchange only resists future quantum computers when the box has OpenSSL 3.5 or later.
- Reading the state, proposing an action and asking the assistant need no signature. They are limited per minute.
- A device on the network can still get in the way: block traffic, or use up the five pairing attempts of each five minutes.
- The core holds the secret that signs the queue, so a compromised core can ask the agent for any action of the closed catalogue.
- The limits per minute are kept in memory and count addresses. They restart with the service.

## After updating an installed box

1. Update the checkout and run the provisioner again: it installs the new backup scripts and closes the applications folder.
2. Restart `bastion-agent` and `bastion-core`, then run one backup, which closes the folder of the earlier dumps.
3. Install the desktop app of the same version on every paired computer, after the box. From 1.9.0 on the box only speaks TLS: **an older
   app does not open it at all**, and a newer app does not open an older box. It says so, and sends nothing.
4. A computer that has not confirmed its box since 1.7.0 asks for the factory code once. The provisioner prints it, and it is kept in
   `/etc/bastion/core.env`. The others open the box as before.
5. Make a new Emergency Kit: the app asks for it on its first page. **Until then, losing the paired computer still locks you out.**
   Destroy the old sheet.
6. If the box is reached by a domain name of your own, add it to `BASTION_ALLOWED_HOSTS` in `/etc/bastion/core.env`. A proxy that
   ends the TLS itself does not work with the desktop.
7. Whatever else reads the API over the network, such as the monitoring, has to use `https` with the certificate of the box, which the
   core writes to `/var/lib/bastion/box_tls.crt`. The name in it is `bastion.local`.
