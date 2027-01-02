# Security audit, 2026-12-24

Internal red-team review of `bastion-core`, `bastion-agent`, the deployment scripts and the desktop app, starting from
version 1.6.0. It looked for authentication and authorization bypasses, injection, path traversal, race conditions,
denial of service, leaks in errors and logs, and flaws in the signed queue and the audit chain.

**Versions up to and including 1.6.0 are affected by every finding below.** B1 to B8 are fixed in 1.6.1. B9 to B11 needed a
change of protocol: they were known limits of 1.6.1 and are fixed in 1.7.0. B12 was a known limit until 1.8.0, and B13 was found
while fixing it; both are fixed in 1.9.0. Each fix has a test that fails without it.
B1, B2, B10 and B11 can be used by any device on the same network, without credentials.

A second review, on 2026-12-29, covered only what 1.9.0 and 1.10.0 added: TLS with the key of the box, the recovery with the
Emergency Kit, the password vault and the check of the backups. It found B14 to B23, which affect **versions up to and including
1.10.0** and are fixed in 1.10.1. None of them opens the box to someone without credentials.

A third review, on 2026-12-31, covered what comes after 1.10.1: the backups of every night, the drive that the box mounts, the service
monitor and the diagnostics. It found B24 to B32, fixed before any release with that code. B24 to B26 and B28 to B30 were already in
**versions up to and including 1.10.1**, where backups were only made by hand. None of them opens the box to someone without credentials.

A fourth review, on 2027-01-01, covered what comes after 1.11.0: the folder sync and its backup, the readings of the agent, the alerts, the
metrics and the panel of the app. It found B33 to B41, fixed before any release with that code. B33, B34, B36, B37 and B41, and the order in
Portuguese that B38 tells of, were already in **versions up to and including 1.11.0**. None of them opens the box to someone without credentials.

A fifth review, on 2027-01-01, covered what comes after 1.12.0: the last 24 hours of the box, the logs of the apps and both in the desktop
app. It found B42 to B50, fixed before any release with that code: **no released version has them.** Only a paired computer can read the logs,
so what was not taken out of them reached that computer and nobody else.

A sixth review, on 2027-01-01, covered what comes after 1.13.0: the list of paired computers, how one is added and revoked, and the export of
the audit log. It found B51 to B57, fixed in 1.14.0, the first release with that code. B52 was already in **versions up to and including 1.13.0**, and
so were the cells of B56. None of them gives the box to someone without credentials: B51 takes a computer that was paired.

A seventh review, on 2027-01-01, covered what comes after 1.14.0: the temperature of the processor and how many old backups stay. It found B58 to
B62, fixed before any release with that code: **no released version has them.** B58 takes a paired computer, or a core that somebody else controls.

An eighth review, on 2027-01-02, covered what comes after 1.15.0: the list of the backups, the restore of one of them and the household budget. It
found B63 and B64, fixed before any release with that code: **no released version has them.**

A ninth review, on the same day, went over the restore again and then over what comes after 1.16.0: the room that the apps and the USB drive take. It found B65 to B71.
**Released versions have them:** B65 to B68 are in 1.16.0, and B69 to B71 in earlier ones too. All are fixed in 1.17.0. None can be used from the network alone. B65, B69 and B70 take an app
that somebody else controls; the other three are failures, not attacks.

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
| B14 | P2 | An app could have root hand it files of the box | Root works through open folders and never follows a link |
| B15 | P2 | An interrupted recovery left the box half changed | State, queue and audit entry are kept together, on the disk |
| B16 | P2 | A check with a wrong clock hid later damage in the backups | The last result recorded is the one shown |
| B17 | P2 | Connections that said nothing were never closed | One that spends a minute without progress is closed |
| B18 | P3 | Good backups could be reported as damaged | A lock, and only the verdict of restic counts |
| B19 | P3 | An approval did not name the box it was for | The key of the box is part of what is signed |
| B20 | P3 | An error of the box looked like a fake box | Errors are signed, and refusals do not repeat what was sent |
| B21 | P3 | Anyone could keep the box making PDFs | 30 sheets a minute for each address |
| B22 | P3 | Two requests at once could show a check as never made | The state is read by one request at a time |
| B23 | P3 | An update left the old agent running | The provisioner restarts both services |
| B24 | P2 | A drive that went away left the backup in the box | The drive is held open, and has to be there at the end |
| B25 | P2 | One broken app left the others without a backup | The rest is copied, and the backup counts as failed |
| B26 | P2 | A container that did not answer stopped the box for hours | A limit for each app, and nothing is left running |
| B27 | P3 | Backups refused for lack of room that there was | It is compared with what the data grew |
| B28 | P3 | A result that could not be written stopped later backups | The agent keeps it until the queue takes it |
| B29 | P3 | With the disk full, the state answered 500 | The result waits, and the state is answered |
| B30 | P3 | A click could approve what had just appeared under it | The cards have to be still for a second |
| B31 | P3 | Links on a prepared drive led root out of it | The drive is mounted with `nosymfollow` |
| B32 | P3 | The assistant proposed the opposite of what was asked | It knows more ways of refusing, and asks if unsure |
| B33 | P2 | The core could have root publish a file of the box | Root reads it without following links, and five values only |
| B34 | P2 | After a restart without Docker, nothing was down | The agent starts from its last snapshot |
| B35 | P2 | A factory reset left the folder sync running | It stops, and the folders stay |
| B36 | P2 | The disk of the apps could fill up without an alert | It is measured when it is not that of the system |
| B37 | P3 | An answer could change while it was written | Each answer has its own copy |
| B38 | P3 | The assistant restarted an app that was not installed | It looks at what the box has |
| B39 | P3 | The alerts took sight and colours | The severity is in words, and what is new is announced |
| B40 | P3 | "Try to restart it" had no button | One in the alert, which only proposes |
| B41 | P3 | The assistant did not know words with accents | They are found with and without them |
| B42 | P2 | The logs showed links that open shared folders | The secret part of such an address goes |
| B43 | P2 | The logs showed password hashes and secrets by other names | More names, and the form of a hash |
| B44 | P2 | A secret was shown when its name was on an older line | The oldest line and whole lists are hidden |
| B45 | P3 | Anyone on the network could hide the logs | A key only takes lines that can be part of one |
| B46 | P3 | A quote inside a name ended it in the logs | Quotes written with a backslash are known |
| B47 | P3 | The logs of one app could fill the memory of the agent | It keeps 1 MB of them while it reads |
| B48 | P3 | Odd samples of a box stopped the app | They are checked and counted before they are drawn |
| B49 | P2 | The keyboard could approve what the logs covered | Nothing behind them answers while they are open |
| B50 | P3 | Some letters made the logs hold the core | A line is cut again after it is cleaned |
| B51 | P1 | A revoked computer came back with an Emergency Kit of its own | The Kits that it made go with it |
| B52 | P1 | A flood of requests locked the owner out of the app | At most 100 wait, and the oldest ones go |
| B53 | P2 | Nothing told of the computers that a revoked one had let in | The list says who approved each one |
| B54 | P2 | The audit log could be made too long to save | The app takes 32 MiB of it |
| B55 | P2 | One address could end an invitation in three minutes | It takes a thousand wrong codes |
| B56 | P2 | Formulas in the CSV where it is cut at tabs | A tab counts like a semicolon |
| B57 | P2 | The wait of a new computer had no way out | It can be left, and it shows what fails |
| B58 | P1 | The fewest backups left no good one after three nights | Those of the last 14 days always stay |
| B59 | P2 | 1 weekly and 1 monthly backup kept nothing more | The app says what the numbers keep |
| B60 | P3 | The script took a file that the app called damaged | Both take the same form only |
| B61 | P3 | Nothing told a monitor that the numbers were damaged | An alert, and a line in the diagnostics |
| B62 | P3 | The diagnostics told temperatures that cannot be | The same limits as the alerts |
| B63 | P2 | An older agent restored the newest backup and it passed for the chosen one | Only an agent that reads which one is believed |
| B64 | P3 | The limit to the guesses of the budget password could be avoided | The address that a request claims is not believed |
| B65 | P2 | The commands to put a file back followed a link as root | Links are looked for first, and replaced |
| B66 | P3 | A backup to the other place lost what was known of the earlier ones | Notes for each place |
| B67 | P3 | Data without encryption stayed after a power cut | Removed when the box starts |
| B68 | P3 | The app offered to restore what was already restored | The list is new before the result is |
| B69 | P2 | An app with many files kept the box from doing what the owner asked | Counted on the side, with an end |
| B70 | P3 | The size of files of the box could be read through a link | No link is followed, nor a folder that turns into one |
| B71 | P3 | An incomplete backup could stay in place of the good one of its day | It gets its tag when that is known |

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

### B14 · P2 · An app could have root hand it files of the box
- **Where:** `services/agent/src/bastion_agent/templates.py`, `_ensure_tree_ownership`.
- **Effect:** enabling or updating an app gives its data folder to the user of its container, while the old container may still be
  running. Root looked at each path and then changed its owner by name. A compromised container that replaced a file or a folder by a
  link in between could have root give that user any file of the box, such as `/etc/shadow`.
- **Fix:** the agent works through the folders it has open, and what became a link meanwhile is changed itself, not what it points to.

### B15 · P2 · An interrupted recovery left the box half changed
- **Where:** `simulator.py`, `claim_with_kit`, `pair_device`, `renew_kit`, `confirm_kit`, `complete_wizard`, `approve_action`; `store.py`.
- **Effect:** the memory changed before the database, and the audit entry came after both. With the disk full, the new owner lasted until
  the next restart, or was kept without an audit entry; a revoked computer could come back in the same way. Also, SQLite did not wait
  for the disk: a power cut could undo the last seconds. An owner who had just recovered the box and destroyed the old Kit, as the app
  tells them to, would have been locked out.
- **Fix:** the state, the queue and the audit entry are written in one transaction, and an error puts the memory back as it was. Every
  commit waits for the disk.

### B16 · P2 · A check with a wrong clock hid later damage in the backups
- **Where:** `simulator.py`, `sync_verifications`.
- **Effect:** the app showed the result with the latest date. After one check made while the clock of the box was ahead, every later result
  stayed hidden behind it, "damaged" included.
- **Fix:** the last result recorded in the audit log is shown, whatever its date.

### B17 · P2 · Connections that said nothing were never closed
- **Where:** `serve.py`.
- **Effect:** the server only limited the pause after an answer. A connection that sent nothing, or half a request, stayed open for good,
  even after the other computer had left the network. About a thousand of them kept every computer out until the core was restarted.
- **Fix:** a connection that spends a whole minute on the same request, or on none, is closed.

### B18 · P3 · Good backups could be reported as damaged
- **Where:** `deploy/scripts/bastion-verify.sh`, `bastion-backup.sh`.
- **Effect:** the check reads without the lock of `restic`, so a backup started by hand could delete old data under it. A USB drive pulled
  out, or a `restic` killed for lack of memory, was also reported as damage or as a time limit.
- **Fix:** the two scripts exclude each other. Only the exit status that `restic` uses for its verdict means damage; a drive that went away
  is "unavailable" and anything else is "could not be completed".

### B19 · P3 · An approval did not name the box it was for
- **Where:** `crypto.py`, `simulator.py`; `apps/desktop/src-tauri/src/lib.rs`, `api.ts`.
- **Effect:** unlike the other signatures, the one of an approval had only the proposal, the action and its parameters. Someone with two
  boxes, one of them compromised, could be shown there the number of a proposal that was waiting on the other, and approve both.
- **Fix:** the desktop also signs the key of the box. The box still takes the old form, for apps up to 1.10.0. It no longer takes a
  public key with blanks around it, which no app sends.

### B20 · P3 · An error of the box looked like a fake box
- **Where:** `identity.py`, `app.py`.
- **Effect:** an internal error, such as a full disk, was answered without a signature, so the desktop said that whoever answered was not
  the box. Anyone could cause one with text that is not valid Unicode. Refusals of badly formed requests also repeated what was sent,
  such as a recovery key, to whoever had sent it.
- **Fix:** errors are signed like any other answer. A refusal only says what is wrong and where.

### B21 · P3 · Anyone could keep the box making PDFs
- **Where:** `app.py`, `/api/emergency-kit/pdf`.
- **Effect:** making the sheet needs no signature, because it only prints what it is given, and had no limit either.
- **Fix:** 30 a minute for each address, counted apart from everything else.

### B22 · P3 · Two requests at once could show a check as never made
- **Where:** `simulator.py`, `get_state`.
- **Effect:** each reading of the state starts from the report of the agent, which does not know about the checks. A second request could
  replace it half way through the first, which then answered "never checked".
- **Fix:** one reading at a time, under the lock that the changes already use.

### B23 · P3 · An update left the old agent running
- **Where:** `deploy/provision-appliance.sh`.
- **Effect:** running the provisioner again restarted the core but not the agent, which runs as root and went on with its old code until
  somebody restarted it by hand.
- **Fix:** both are restarted.

### B24 · P2 · A drive that went away left the backup in the box
- **Where:** `deploy/scripts/bastion-backup.sh`, `bastion-verify.sh`, `bastion-restore.sh`.
- **Effect:** when a drive is disconnected, its folder becomes an empty folder of the box again, and `restic` makes there whatever folder it
  misses. A drive pulled out before the first data was written gave a backup on the disk of the box, reported as good and on the drive, and
  the weekly check agreed. Pulled out later, it only filled the disk.
- **Fix:** the script opens the folder of the drive and works through that, which never leads to another folder. A drive that is not the same
  at the end, or not there, is a failed backup. The check and the restore also ask whether a drive is mounted, not only for a folder.

### B25 · P2 · One broken app left the others without a backup
- **Where:** `bastion-backup.sh`.
- **Effect:** the backup stopped at the first database that could not be copied whole. A monitor that kept restarting, or an app that
  somebody broke on purpose, was enough for no file of any app to be saved that night or any other.
- **Fix:** the files of that app go in as they are, with its last whole copy if there is one, and so does the rest. The backup is marked
  `incomplete` and counts as failed: the date of the last good one stays, no older one is removed, and incomplete ones never take the
  place of a good one in the retention.

### B26 · P2 · A container that did not answer stopped the box for hours
- **Where:** `bastion-backup.sh`; `executor.py`, `default_runner`.
- **Effect:** `docker exec` had no limit, so the agent waited 6 hours without doing anything else, every night. It then ended the script but
  not what the script had started, which kept the lock: the next backups waited for it too.
- **Fix:** 30 minutes for each app and 5 hours and 40 minutes for all of it. A command that takes too long is ended with all that it started.

### B27 · P3 · Backups refused for lack of room that there was
- **Where:** `bastion-backup.sh`.
- **Effect:** the room needed was the size of the data less that of the backups. These are compressed and without repeated parts, so with
  400 GB of data in 250 GB of backups and 120 GB free, every backup was refused.
- **Fix:** the script writes down how much data it copied, and only needs room for what there is besides that.

### B28 · P3 · A result that could not be written stopped later backups
- **Where:** `executor.py`, `process_pending_jobs`; `scheduled_jobs.py`.
- **Effect:** with the database locked or the disk full at that moment, the job stayed "running" until the agent restarted. While there is
  one, no other backup or check is scheduled, and the app does not let the owner ask for one.
- **Fix:** the agent keeps the result and writes it before it does anything else.

### B29 · P3 · With the disk full, the state answered 500
- **Where:** `simulator.py`, `sync_results`.
- **Effect:** each result of the agent goes to the audit log when the state is read. If it did not fit, the state and the audit log
  answered 500, just when the owner had to see that the disk was full.
- **Fix:** it is left for the next reading, and the rest is answered.

### B30 · P3 · A click could approve what had just appeared under it
- **Where:** `App.tsx`.
- **Effect:** the app asks the box for news while it is open, and any device on the network can propose actions. A card that appeared at the
  right moment put its button under a click meant for something else. Tried in a browser, one click on "Assistente IA" turned the automatic
  backups off. Red actions were safe, because of their two confirmations.
- **Fix:** the buttons that approve only work after the cards, and what is above them, have been still for a second. The card of the
  automatic backups also says which way it goes, on the box and in the app.

### B31 · P3 · Links on a prepared drive led root out of it
- **Where:** `deploy/systemd/bastion-usb.mount`.
- **Effect:** a repository that is a link was refused, but not the folders inside it. Somebody with access to the box could connect a drive
  with links there, and the next backup wrote its files, encrypted, in other folders of the box.
- **Fix:** `nosymfollow`: the kernel does not follow any link on that drive.

### B32 · P3 · The assistant proposed the opposite of what was asked
- **Where:** `ai_copilot.py`, the rules that answer without a model.
- **Effect:** whatever did not say "deslig", "desativ", "turn off" or "stop" was taken as a request to turn the automatic backups on, such as
  "disable the automatic backups". The card still had to be approved, and its title was the same for both.
- **Fix:** more ways of refusing are known, in both languages. What says neither, or both, gets a question and no card.

### B33 · P2 · The core could have root publish a file of the box
- **Where:** `collector.py`, `collect_backup_status`. Already in 1.10.1 and 1.11.0.
- **Effect:** the agent, as root, read `backup-status.json` from a folder where the core can write, and put all of it in `snapshot.json`, which
  any user of the box can read. A compromised core could make it a link to a JSON file of root, such as the configuration of a container with its
  passwords in it, and read it there. A file nested deep enough also stopped the snapshots.
- **Fix:** the agent opens it without following a link, takes a regular file only, and copies the five values that the backup script writes.

### B34 · P2 · After a restart without Docker, nothing was down
- **Where:** `daemon.py`, `collector.py`. Without alerts, 1.11.0 showed the same apps as turned off.
- **Effect:** which apps were on was only kept in memory. On a box that started again with Docker broken, as with a full disk, every app
  looked turned off, and the alert that exists for that case did not come.
- **Fix:** the agent starts from its last snapshot. It is in the folder of the core, so it is read as in B33, and only yes or no for each app of the
  catalogue is taken from it. A box without the `docker` command counts as one where it does not answer.

### B35 · P2 · A factory reset left the folder sync running
- **Where:** `executor.py`, `system.factory_reset`. New with the folder sync, never released.
- **Effect:** the devices of the owner who leaves went on reading, changing and deleting files on the box of the next one. Not choosing
  the app in the next setup did not stop it.
- **Fix:** the reset stops it, even when the timer of the backups could not be turned off, and fails if it cannot. It deletes nothing: see the
  [known limits](#known-limits).

### B36 · P2 · The disk of the apps could fill up without an alert
- **Where:** `collector.py`, `App.tsx`. Only the disk of the system was measured.
- **Effect:** with `/srv/bastion/apps` on another disk, the one that fills up was not in the state, the alerts or the metrics.
- **Fix:** it is a second disk of the snapshot when it is another one. The app shows the fullest, which is the one that the alert is about.

### B37 · P3 · An answer could change while it was written
- **Where:** `simulator.py`, `get_state`. What B22 fixed for the rest of the state was missing for the backups. Already in 1.11.0.
- **Effect:** with two requests at once, one could say that nobody knows whether the automatic backups are on, or mix two snapshots.
- **Fix:** each answer has its own copy. A test with many readers, while the snapshot is replaced, fails without it.

### B38 · P3 · The assistant restarted an app that was not installed
- **Where:** `ai_copilot.py`. "The photos do not sync, can you restart it?" proposed the folder sync, also on a box without it. The plain order
  "reinicia" was not understood, in 1.11.0 either.
- **Effect:** the owner approved something that could only fail, and the cloud stayed as it was.
- **Fix:** without a name, "sync" is the folder sync only where it is installed. Both forms of the order are known.

### B39 · P3 · The alerts took sight and colours
- **Where:** `AlertsPanel.tsx`, never released.
- **Effect:** only the colour told a serious alert from another. A screen reader could miss the first one, and read the whole list again each
  minute while a figure in it changed.
- **Fix:** the severity is a word too. A place that is always there announces how many there are, and only when they are not the same ones.

### B40 · P3 · "Try to restart it" had no button
- **Where:** `AlertsPanel.tsx`, never released. The files and the shield could not be restarted from the app at all.
- **Fix:** a button in the alert, for apps of the catalogue only. It proposes `app.restart`, which takes a signature as before.

### B41 · P3 · The assistant did not know words with accents
- **Where:** `ai_copilot.py`, the part that works without a language model. Already in 1.11.0.
- **Effect:** "reposição de fábrica", "desligar anúncios" and "exceção", written as they should be, got the health of the box for an answer.
- **Fix:** the accents are taken out before the words are looked for. Not from the name of a site, which would be another one without them.

### B42 · P2 · The logs showed links that open shared folders
- **Where:** `app_logs.py` of the core. Nextcloud writes the address of each request.
- **Effect:** `/s/` and 15 letters is all it takes to open a shared folder. Without a digit in them, as in one link of twelve, they were taken
  for ordinary words.
- **Fix:** what follows `/s/`, `/call/`, `/api/push/`, an invitation and others like them goes, whatever it looks like.

### B43 · P2 · The logs showed password hashes and secrets by other names
- **Where:** `app_logs.py` of the core.
- **Effect:** "pw", "psk", "seed phrase", "recovery code", "sid", "auth=" and "MYSQL_USER=" were shown with their value. So were bcrypt and argon2
  hashes, which can be attacked at leisure, TOTP seeds without digits and phone numbers.
- **Fix:** those names, the form `$kind$…` of a hash, and capitals in a row.

### B44 · P2 · A secret was shown when its name was on an older line
- **Where:** `app_logs.py` of the core and of the agent.
- **Effect:** after "New passwords:" only the first line of a list was hidden. And the lines move: a password printed below its name was the oldest line
  for a while, with the name already gone, and was shown. With exactly 200 lines nothing said that there were older ones.
- **Fix:** the list is hidden for as long as it goes on. When there are older lines, the first one is hidden too. The agent asks for one line more, to know.

### B45 · P3 · Anyone on the network could hide the logs
- **Where:** `app_logs.py` of the core.
- **Effect:** everything from `-----BEGIN` on was taken for a private key. A device that asked an app for such an address hid what it did next, and
  one with `END` hid what it had done before.
- **Fix:** only lines that can be part of a key go with it: base64 without spaces, and the headers of a PEM file.

### B46 · P3 · A quote inside a name ended it in the logs
- **Where:** `app_logs.py` of the core.
- **Effect:** of `"username":"a\"silva"` the part after the quote was shown, and of JSON inside JSON, all but the first name.
- **Fix:** a quote with a backslash before it is part of the value.

### B47 · P3 · The logs of one app could fill the memory of the agent
- **Where:** `app_logs.py` of the agent.
- **Effect:** the last 200 lines are all the 30 MB that Docker keeps when an app writes without line breaks. The agent, which runs as root, held them
  several times over, 85 MB in a test, once a minute.
- **Fix:** it keeps the newest 1 MB while it reads, and drops the half line that is left at the start.

### B48 · P3 · Odd samples of a box stopped the app
- **Where:** `api.ts`, `History.tsx`. It takes a box that somebody else controls.
- **Effect:** a sample that is not an object, or a few hundred thousand of them, made the first page fail, with the approvals and the alerts in it.
- **Fix:** the app takes 288 samples and 200 lines at most, and only those of the right kind.

### B49 · P2 · The keyboard could approve what the logs covered
- **Where:** `LogsDialog.tsx`, `App.tsx`.
- **Effect:** "Refresh" turned itself off while it waited, and a button that is off loses the focus. So did a click beside the window. Then Tab went on in the
  page behind it, where Enter approved a request that nobody could see, and Escape did nothing.
- **Fix:** the page behind is `inert` and approves nothing while the window is open. Tab and Escape work wherever the focus is.

### B51 · P1 · A revoked computer came back with an Emergency Kit of its own
- **Where:** `recovery.py`, `simulator.py`.
- **Effect:** any paired computer can make a Kit. One that made it before it was revoked could then take the box over and put the others out, even if that Kit
  was never confirmed.
- **Fix:** each Kit keeps the id of the computer that made it, and a revocation takes its Kits too. With none left on paper, the app asks for a new one. A Kit
  from 1.13.0, which does not say, counts as made by the only computer there was.

### B52 · P1 · A flood of requests locked the owner out of the app
- **Where:** `simulator.py`. Also in 1.13.0.
- **Effect:** anyone on the network may ask for an action. With some 6500 waiting, which takes one address under four hours, the state was over the 8 MiB that
  the app takes, and only the app could refuse them. A restart did not help.
- **Fix:** at most 100 wait. The oldest ones go, because refusing new ones would stop the owner from asking. The audit log says how many went. A computer that
  waits to get in is not counted. A box that is already flooded gets out of it by itself.

### B53 · P2 · Nothing told of the computers that a revoked one had let in
- **Where:** `models.py`, `Devices.tsx`.
- **Effect:** whoever had a stolen computer could add another one, and it stayed after the first was revoked.
- **Fix:** each computer keeps the id of the one that approved it. The list shows it, and points at those whose approver is gone.

### B54 · P2 · The audit log could be made too long to save
- **Where:** `tls.rs`, `api.ts`.
- **Effect:** each request from the network is audited. One address took it past 8 MiB in about three hours, and no longer could anything save it.
- **Fix:** 32 MiB for that answer alone.

### B55 · P2 · One address could end an invitation in three minutes
- **Where:** `invitation.py`. It gave nothing away, but no computer could be added.
- **Fix:** it takes a thousand wrong codes, and each address has five a minute. Against 2^40 codes that is still nothing.

### B56 · P2 · Formulas in the CSV where it is cut at tabs
- **Where:** `audit_export.py`. An action with a tab in its name, which the network can send, made a cell of its own.
- **Fix:** what comes after a tab is defused, as after a semicolon.

### B57 · P2 · The wait of a new computer had no way out
- **Where:** `Joining.tsx`, `App.tsx`. With the box off, the page stayed and said nothing.
- **Fix:** it shows the error, and a button leaves it without cancelling the request.

### B58 · P1 · The fewest backups left no good one after three nights
- **Where:** `bastion-backup.sh`.
- **Effect:** with 3 daily, 1 weekly and 1 monthly, 58 backups of half a year became 3. Of files ruined by then, no good backup was left on the third
  night. Until 1.14.0 nothing from the network could lower the numbers.
- **Fix:** `restic forget` also has `--keep-within 14d`, which is not in the file. In the same test 10 good ones were left on the fourth night.

### B59 · P2 · 1 weekly and 1 monthly backup kept nothing more
- **Where:** `i18n.ts`, `App.tsx`.
- **Effect:** the newest backup is at once that of its day, week and month. With 7, 1 and 1 the oldest one had 6 days, and the app did not say so.
- **Fix:** the form and the card that is approved say that the current ones count, and give this example.

### B60 · P3 · The script took a file that the app called damaged
- **Where:** `bastion-backup.sh`. It takes root to edit the file by hand.
- **Effect:** with no end of line at the end, or with more than one, the app said that nothing was removed, and the script removed.
- **Fix:** the script compares the ends of line too.

### B61 · P3 · Nothing told a monitor that the numbers were damaged
- **Where:** `alerts.py`, `diagnostics.py`. Only the backups card of the app did.
- **Fix:** the alert `retention_damaged`, and a line in the diagnostics.

### B62 · P3 · The diagnostics told temperatures that cannot be
- **Where:** `diagnostics.py`. It repeated 9000 °C or -5 °C, which the alerts and the metrics refuse. It takes an agent that reports them.
- **Fix:** all three read it in the same way.

### B63 · P2 · An older agent restored the newest backup and it passed for the chosen one
- **Where:** `simulator.py`, `sync_results`. It takes a new core with an agent up to 1.15.0, such as one that was not restarted.
- **Effect:** that agent does not read `{"snapshot": …}`. It restored the newest backup to `restores/latest`, in place of what was there, and answered
  `executed`. The app and the audit log said that the chosen one was done.
- **Fix:** when a backup was chosen, a result counts as done only if it begins with `ok:`, which that agent never says. The others are `error`.
  What was in `restores/latest` is still replaced: the core cannot stop an older agent.

### B64 · P3 · The limit to the guesses of the budget password could be avoided
- **Where:** `templates.py`, `actual-budget`. It takes a program on the box, or on the computer with the SSH tunnel.
- **Effect:** Actual allows five wrong passwords in 15 minutes for each address. By default it believes `X-Forwarded-For` when the request comes from
  `172.16.0.0/12`, which is where Docker passes on every one of them. With another address in each guess there was no limit.
- **Fix:** `ACTUAL_TRUSTED_PROXIES: 127.0.0.1/32`. CI makes six guesses from six claimed addresses, and the sixth gets 429. In exchange they all
  share one count: whoever could guess can also keep the owner from signing in for 15 minutes.

### B65 · P2 · The commands to put a file back followed a link as root
- **Where:** `README.md`, how to get something back from a backup, and the paragraph on the budget.
- **Effect:** `sudo cp -p` writes through a link that is already at the destination. An app that somebody took over could leave one in its data with the name
  of a file worth restoring, and the owner wrote over any file of the box, as root. Reproduced with the same `cp`.
- **Fix:** with the app stopped, `find -type l` has to print nothing, and `--remove-destination` replaces a link instead of following it.

### B66 · P3 · A backup to the other place lost what was known of the earlier ones
- **Where:** `bastion-backup.sh`, `list_backups`. It kept one file for both places.
- **Effect:** USB, disk of the box and USB again: the list no longer said which apps were in the first ones, or that one that ended with files missing was incomplete.
- **Fix:** `snapshots-usb.json` and `snapshots-local.json`. What 1.16.0 wrote is still read.

### B67 · P3 · Data without encryption stayed after a power cut
- **Where:** `bastion-restore.sh`. `.partial` went away at the end of the script or with the next restore.
- **Effect:** after a power cut half way, a copy of the data stayed on the disk, not encrypted, and nothing said so. Only root opens it.
- **Fix:** the agent removes it when it starts, with the lock of the scripts: a restore that somebody runs by hand is left alone.

### B68 · P3 · The app offered to restore what was already restored
- **Where:** `executor.py`, `daemon.py` and `Restores.tsx`.
- **Effect:** the result reached the app before the new list, and a restore from another computer did not refresh it. A second restore of the same one is refused,
  so nothing was lost.
- **Fix:** the list is written before the result, and the app asks again whenever a restore ends.

### B69 · P2 · An app with many files kept the box from doing what the owner asked
- **Where:** `collector.py`, `collect_nextcloud_metrics`. Every 15 seconds, without an end, in the loop that also runs the approved actions.
- **Effect:** 10 000 empty files took 0.3 s on the computer of the review, so a million take about half a minute each time. An app that somebody took over can go on making
  them, and then the agent neither turns it off nor makes a backup. A large photo library slowed every action down too.
- **Fix:** a thread of its own, every ten minutes, with 60 seconds for each app and 200 folders in depth. Over that the figure is not known.

### B70 · P3 · The size of files of the box could be read through a link
- **Where:** the same function. It asked for the size of what a link leads to, and looked for links before it opened a folder, not while.
- **Effect:** a link in the data of Nextcloud added the size of a file that only root may see to a figure that the network reads, in steps of 10 MB.
- **Fix:** the size is that of the link, and each folder is opened by its descriptor and compared. The new figure of each app comes from `du`, which does the same. CI counts for five
  seconds while folders turn into links and back.

### B71 · P3 · An incomplete backup could stay in place of the good one of its day
- **Where:** `bastion-backup.sh`. That files could not be read is only known at the end, and the backup was already made without the tag `incomplete`.
- **Effect:** after the 14 days in which all of them stay, `restic forget` keeps the newest of each day, and that could be this one. The good one was removed.
- **Fix:** the tag is added then, and the backups with it are counted apart. Those made before are not changed.

## What the second review tried and did not break

- **TLS and the key of the box:** a certificate cut at any point, extended or with its key changed; another kind of key; TLS 1.2; the real certificate
  without its key; a box replaced between two requests; session tickets; redirects; other addresses and paths; an answer without end (8 MiB)
  or one byte at a time (60 seconds in all). The exemption for the box itself takes no notice of `Host` or `X-Forwarded-*`, and an address
  such as `::ffff:192.168.1.50` does not pass for a local one. The temporary file with the key is private, in memory, and removed.
- **The Emergency Kit:** repeated, altered and concurrent claims, claims before the setup or after a factory reset, and more than five a
  minute. The key typed to recover is not sent, neither refusals nor the audit log repeat it, and proofs are compared in constant time.
- **The check of the backups and the vault:** nothing that a request says reaches the command line of `restic`, a result that the agent did
  not sign is ignored, and the certified stacks keep their scores on `compose-guard` 1.9.1 (92, 92 and 100).

## What the fourth review tried and did not break

- **Going from 1.10.1 and 1.11.0 to this code, and back:** with the code of those versions, a box with an owner, a finished setup, a Kit, a backup
  place and a pending action was opened by the new core, then by the new agent, then by the old ones again, and once more by the new ones. Nothing
  was lost, the audit chain stayed valid, and a request made before the update was signed and carried out after it. The desktop, the new
  provisioner and the containers were not part of it.
- **Alerts:** `NaN`, infinite, negative and huge figures, the exact limits, dates at the end of time, and a clock that goes back. 2000 random
  states gave alerts without repetitions, the worst first, and the same each time.
- **Metrics:** names and labels outside the closed list, quotes and line breaks in every text, and numbers that are not numbers.
- **The panel:** HTML, scripts and names such as `constructor` in every field. React writes text, and the texts of the box are not shown. It is
  below the approval cards, so an alert that appears does not move them (B30).
- **The processor:** counters that go back, the time of guests counted twice, and a file that is cut short. An unknown figure is left out.
- **The folder sync:** only its page is published, on the box itself. It has its own user, no capabilities and a read-only root, which CI checks on a
  running container. Two real devices were not tried.

### B50 · P3 · Some letters made the logs hold the core
- **Where:** `app_logs.py` of the core.
- **Effect:** one letter may become 18 when a line is cleaned, so 64 KB became more than a megabyte. Each reading of such logs held the whole core for
  about a second on a fast computer, and longer on a small box. It takes an app that writes them, and a paired computer that reads them.
- **Fix:** a line that grows is cut again, before its last word.

## What the fifth review tried and did not break

- **Who can read the logs:** no key, another key, a signature for another app or another request, the address without its header, and a computer that was
  revoked. All got 403, without a word of the logs. Names that are not in the catalogue, paths and commands got 404, without being repeated.
- **The ring:** three days of samples, a clock that goes back or forward, `NaN`, infinite and huge figures, rows edited by hand, and a place outside the 288.
  For 12 seconds two threads wrote 10,000 samples while two read and one reset the box: no error, and never more than 288.
- **The text:** 7,000 random pieces with control characters, colours, right-to-left marks and letters that become 18. None raised an error, and no repeated
  shape of 64 KB took more than a second.
- **The file of the agent:** cut short, nested 9,000 deep, of another kind, and with half an emoji.
- **The window:** HTML in the lines and a status such as `constructor`. React writes text.
- **The history says something to anyone on the network:** at what times the box works. It is a [choice](#what-the-alerts-and-the-metrics-say), not a finding.

## What the eighth review tried and did not break

- **The id of a backup:** `latest`, empty, 7 and 9 characters, capitals, digits of other alphabets, a line break at the end, `..`, `--target`, `$(id)` and lists.
  The app, the core, the agent and the script each refuse them, and the script does so before any other command runs.
- **The folder of the restores:** a link in its place, in that of the backups or with the name of the backup; what a restore that was cut short left there; a
  second restore of the same one. CI restores from a real drive a link and a `setuid` program: neither works from there, and the dates of every file of
  the apps and of the drive stay the same.
- **Going away half way:** the drive, the time and the room. Nothing is left with the name of a backup.
- **The list:** without a signature, with that of another key, of another reading or of another box, or with the address alone. A hostile file of the
  agent, 500 backups and nested lists. Only the id, the date, `incomplete`, the services of the catalogue and whether it was restored come out.
- **The budget:** CI starts it for real. It answers only on `127.0.0.1:8085`, runs as 10004 without capabilities on a read-only root, and the copy that the
  backup makes while it is in use opens with the same password. A sign-in server sent in the first request changes nothing.

## What the ninth review tried and did not break

- **Counting the files of an app:** links to folders, files and `/`; loops; a folder swapped with a link while it is counted; files with a hole of 4 TB; two
  names for one file; a pipe; names with tabs and line ends that look like a figure; 3000 folders inside each other; a `du` that never ends, which is stopped. No name or
  path of a file gets into the snapshot. An app that moves its folders all the time may have no figure, which is all that it gains.
- **The drive:** a folder of the box or a link in its place. The figures come from a descriptor that has to be on another file system, so a drive that is pulled
  out never passes for the disk of the box. CI compares them with `df` on a real one and pulls it out.
- **The figures:** NaN, infinities, negative, 400 digits, texts, lists, `true` and fractions in each new field. They are unknown, and the other readings of the same app and of
  the same box stay. In the app they show nothing.
- **The vault:** the size is in steps of 1 MiB, so it does not tell the network when somebody saves a password. It does tell of a large attachment.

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

## The weekly check of the backups

On a real box, an action that somebody asks for needs the signature of a paired computer. Until now, the only job without one was the limited
restart of a service that stopped. The weekly check is another, because nobody is there at four in the morning. What replaces the signature
is root turning on `bastion-verify.timer` on the box:

- It is off until then, after an installation or an update too. Neither the API, nor the app, nor the assistant can turn it on.
- `bastion-verify.service` runs as the user of the core, without network or capabilities. It takes no arguments and only puts one
  `backup.verify` in the queue, signed with the secret of the queue. The agent checks that signature as in any other job.
- That action has no parameters, reads the repository without writing to it and stops after 55 minutes. A second one is not queued while
  another waits or runs, and none is before the first backup.
- The result goes to the audit log as `backup.verify`, marked as scheduled.

It adds nothing to what a compromised core could already do: whoever has that secret can ask for any action of the catalogue, as
[known limits](#known-limits) says.

## The nightly backup

`bastion-backup.timer` asks for one `backup.run_now` every night, also without a signature for each. This one the owner allows, in the app,
because it is what most owners need and few of them use SSH. What was weighed:

- **It is turned on by a signature.** `backup.schedule` is an action of the catalogue: a paired computer signs `{"enabled": true}` or
  `{"enabled": false}`, and the audit log keeps it. The assistant can propose it, not approve it. The agent only accepts those two values, and
  only turns that one timer on or off: the name of the unit is not a parameter.
- **It can write, and it removes old backups.** That is why it is narrower than it could be: the place comes from the setup or from a
  signed `backup.change_target`, there are only two, and how many old backups stay comes from a signed `backup.policy`. Nothing else that the network says reaches it.
- `bastion-backup.service` has the same limits as that of the weekly check. It queues nothing before the setup ends, without a place, or
  while another backup waits or runs.
- **How many old backups stay is a red action.** A smaller number removes backups, and they do not come back. The core and the agent each check
  that there are exactly three whole numbers, within limits. The agent writes them to `/etc/bastion/backup-policy.conf`, which the core cannot
  write. The script compares that file with the only form it may have, and never runs it: no other text reaches `restic`. Without the file
  it keeps 7, 4 and 6. Those of the 14 days before the newest one stay in any case. With one that is damaged, a link or of another user it removes nothing and the backup counts as failed.
- The numbers stay after a factory reset, as the backups do. The app shows them to the next owner.
- **A factory reset turns it off:** the next owner did not allow it.
- What the app shows is what systemd says on the box, not what was asked for.
- **The drive is mounted by its name,** with `nosuid`, `nodev`, `noexec` and `nosymfollow`. Somebody who can plug a drive into the box can give it that
  name, and then receives the next backup: encrypted, and without the key. The system also has to read its file system, as with any drive.
  A repository that is a link is refused, and no other link on the drive is followed. If `/etc/fstab` mounts the drive instead, its options
  are the ones that count.

## What the diagnostics say

`GET /api/diagnostics` is made to be sent to somebody else. It does not take the state of the box and remove what is secret. It is
built from a closed model that only has numbers, dates in UTC, yes or no, versions of the form `1.2.3` and words from a fixed list. Any
other text, such as what the agent reports about the disks, becomes `unknown` or a fixed word.

- **In it:** versions, services and their state, the result of the audit check with the first 12 characters of its last hash, backups and the
  last checks, uptime, processor, memory, sizes and health of the disks, and how many computers are paired and actions wait.
- **Not in it:** the names of the box, of the computers and of the drives; addresses, domains and paths; fingerprints, public keys and Kit
  numbers; parameters and messages of actions; the texts of the audit log.
- Tests put a marker in each source of text and look for it in the report, and fail when a field is added without being listed there.
- It travels like any other answer: over TLS 1.3 and signed by the box. **The file that is saved has no signature**, because checking one
  takes the public key, which identifies the box. Whoever receives the file cannot tell whether it was edited.
- Like the state, it can be read by any device on the network, which learns less from it than from the state. It shares the limit of 30
  requests a minute with the audit check.

## What the alerts and the metrics say

`GET /api/alerts` and `GET /api/metrics` can be read by any device on the network, without a signature, and a monitor may keep them for years.
So they are built like the diagnostics: from closed lists, not from the state with the secrets taken out.

- **Alerts:** a code, a severity, a service of the catalogue, a number and one of the sentences written in `alerts.py`. The desktop does not even
  show those sentences: it has its own for each code.
- **Metrics:** a closed list of names, with finite numbers that are not negative. The labels are the service, the severity and the position of
  the disk, never its model.
- **What they do tell:** which services are installed and which are down, how much their files take, how full the drive of the backups is and how old the last backup is. The state already told the same
  devices that, and more.
- Tests put a marker in each source of text and odd values in each field of the snapshot, and check every line against a strict grammar. A new
  name has to be listed in them too. CI reads both over TLS from an installed box.
- Neither changes anything on the box, and no alert starts an action.
- **The last 24 hours,** in `GET /api/metrics/history`, are percentages and dates in UTC, read by any device too. They tell at what times of the day the
  box works more. The database refuses a place outside the 288 of the ring, and each figure is checked again when it is read.

## What the logs of the apps say

`GET /api/apps/{service}/logs` is the only reading made of free text. Things have to be taken out of it, which is never certain, so it is
guarded in three ways:

- **Who reads it:** on a real box, a paired computer that signs the box, the service and the number of that request. That number is not in the address,
  so the address that stays in the log of the server cannot be used again. A refusal is not audited, or anyone could fill the audit log.
- **What is taken out:** whatever follows, on the same line, a word such as "password", "token", "secret", "cookie" or "authorization", and the next
  line or list when it ends there; the hash of a password; the secret part of a link that lets people in; phone numbers that start with `+`; private keys, also when only a part of one is there; long runs of letters and digits; e-mails and URLs with a user; what follows the `?` of a URL; IPv4,
  IPv6 and MAC addresses; and the value of names such as `user=`. Colours and invisible characters go first, because they could hide the word.
  It takes out too much rather than too little.
- **How much:** 200 lines, 400 characters in each and 48 KiB in all.
- **Where it is until then:** `bastion-agent` runs `docker logs` once a minute for the six names of the catalogue, and writes to
  `/run/bastion-agent`, in memory, which only root and the group of the core can open. It is in no snapshot, backup, database or diagnostics.
- **What can still be there:** a short password alone on a line, before its name or after words that say nothing about it, and the names of people, files and sites. Read
  the lines before you send them to anyone. To ask for help, the diagnostics are the safer choice.
- Tests pass 71 kinds of secret, random keys and a private key through it, and CI reads the lines of a real container over TLS.

## Who reads the computers and the audit log

- `GET /api/devices` and `GET /api/audit/export` take the signature of a paired computer over the box, what is asked and the number of that request, as the
  [logs](#what-the-logs-of-the-apps-say) do. In the export it is checked before the chain is read.
- **The last computer stays.** A revocation is checked when it is asked for and again when it is approved, one at a time: two computers that revoke each other at
  once leave one. Whoever signs keeps its access, because the others may be lost or broken.
- **What is signed** is the id and, from the app, the fingerprint. The box refuses it if the two are not of the same computer.
- **The CSV** has text that anyone on the network wrote, such as the parameters of a request. A test opens it with commas and with semicolons, and no cell
  may begin as a formula.

## How another computer gets in

- **Two steps, on two screens.** A paired computer signs the request for a code (`POST /api/devices/invite`). Whoever has the code may ask
  (`POST /api/devices/join`), and nothing else: a paired computer still has to approve `device.add`. What it signs is the name, the fingerprint and the whole key.
- **The code is not sent.** It has 40 random bits and is stretched with scrypt and the key of the box, as the code of the box is, so a fake box learns nothing it
  can use in ten minutes. Box and computer prove to each other that they know it, in words that are not those of the first pairing.
- **The fingerprint** is worked out from the key on each computer. The app does not show the one that the box says.
- **It ends** with the first request, after ten minutes, with a new code, after a thousand wrong attempts, when the box restarts, and when whoever made it loses the
  access. The approval has ten more minutes. Each address has five attempts a minute.
- **Nobody asks for `device.add` by name,** neither from the network nor through the assistant. A name with characters that do not show is refused.
- **`signed_by`** in the audit log is the computer that signed. `actor` is the same as before.

## Known limits

- **All the computers can do the same.** One that is stolen can revoke the others, add more and make a new Emergency Kit until it is revoked. If it gets there
  first, only an Emergency Kit that it has not replaced takes the box back. After revoking one, look for computers that you do not know in the list.
- **Someone on the network can spend an invitation** with a thousand wrong attempts, which takes some twenty addresses. It gives them nothing, and another code can be made.
- **The state still shows the keys.** `GET /api/state` gives any device on the network the names and public keys of the paired computers, and `GET /api/audit`
  the newest entries, because the apps up to 1.13.0 read them without a signature. Public keys open nothing.
- **A Kit that another computer made stays** when one is revoked. Whoever saw that one on paper can still take the box over: make a new one.
- **The app saves an audit log of up to 32 MiB.** Requests from the network are audited, so one address can take it there in some twelve hours.

- TLS hides what is said, not that it is said: addresses, times and sizes can still be seen on the network.
- A recording made before the update still shows what it showed, such as the recovery key of a pairing done over plain HTTP.
- Whoever holds the paper and is on the network can take the box over, and whoever controls a paired computer can replace the Kit. The
  other computers are told that they lost the box, but only when their app is opened.
- The Kit does not recover a setup that was never finished, or a computer lost before a new Kit was made. Both still need SSH.
- The Kit does not decrypt the backups: their key is `/etc/bastion/restic.key`, and a copy of it belongs outside the box.
- The key exchange only resists future quantum computers when the box has OpenSSL 3.5 or later.
- Reading the state, proposing an action and asking the assistant need no signature. They are limited per minute.
- A device on the network can still get in the way: block traffic, use up the five pairing attempts of each five minutes, keep opening
  connections faster than the box closes them, or announce so many boxes that the app takes long to find the real one.
- Refused recoveries are audited, so someone who keeps changing address can make the audit log grow.
- The two confirmations of a red action are asked by the app and are not part of what it signs: whoever controls a paired computer has both.
- An app up to 1.10.0 still signs approvals that do not name the box (B19). Update it on every computer.
- **The service monitor gives its account to whoever opens its page first.** Only programs and people on the box can, but the owner should
  create it right after the installation.
- The monitor can reach the internet and the home network, which is what it is for. Someone who takes it over can do the same from there. It
  runs with its own user, a read-only root, no capabilities and no `docker.sock`.
- `cap_drop: ALL` stops the `ping` of its image, which asks for `NET_RAW`. The capability was not given back: a device can be watched by a TCP
  port or a web page. CI checks that this is still so.
- `no-new-privileges` stops the `sudo` that its image uses to start a DNS cache, so names are resolved without one.
- **Syncthing also starts without a password,** for whoever is on the box. The owner should set one right after the installation. Until then,
  a web page that is open on the computer with the SSH tunnel could reach it too: in the container it listens on every address, and so does not
  check by which name it was called. Keep no other page open until the password is set.
- **The budget also takes its password from whoever opens its page first.** Until it is set, a web page that is open on the computer with the SSH tunnel could
  set one, and the owner would find the page already locked. Keep no other page open until then.
- **The budget is not encrypted on the box** unless the owner turns on the end-to-end encryption of Actual. The disk of the box has it in the open; the
  backups are always encrypted.
- **A restored backup stays until somebody deletes it,** with the passwords and the files of the apps and without encryption. Only root opens that folder,
  and no backup includes it. A factory reset does not delete it, nor the backups: whoever pairs next can list them and ask for a restore.
- Putting the restored data back in an app is done by hand, with SSH and the app stopped. Copy only what you need: links in that folder do not open on purpose.
- A device that Syncthing trusts can also fill the disk. Only the alert at 85% says so.
- After a restore, the other devices still have the newer files. Syncthing joins both, so deleted files can come back and others show up as
  conflicts.
- **A factory reset is not a wipe.** It takes the access of the computers away, and stops the automatic backups and the folder sync. The files, the
  passwords of the apps, the devices that Syncthing knows and the other running apps stay. Before the box goes to somebody else, erase its
  disk. To go on with it, delete `/srv/bastion/apps/syncthing/data` before installing Syncthing again.
- Syncthing asks the public servers of its project where the other devices are, and uses their relays when there is no direct way. Those
  servers see addresses and device IDs, not the files. It also sends crash reports. All of it can be turned off on its page.
- The sync port of Syncthing is not published, so the box starts the connections. Whoever takes one of the other devices over can change or
  delete the files of the folders shared with it, on the box too. Only the backups have the earlier ones.
- A weekly check that goes well says nothing about how old the last backup is. The app shows its date, and warns after 7 days.
- The box does not send messages. Only the app says that a backup failed, and an alert is only seen by who opens the app or reads the API.
- The alerts are worked out by the core. If the core stops there are none, and the app says that it cannot reach the box.
- When the agent stops, the metrics keep its last figures, `bastion_service_up` too. A monitor has to look at `bastion_snapshot_age_seconds` or
  `bastion_alerts`.
- A service that is stopped by hand, with SSH, is an alert until it runs again: the box cannot tell why it stopped.
- The temperature is that of the sensor that Linux names as one of the processor. A box where it has another name shows none.
- The room for a backup is checked before it starts, not while it runs. On the disk of the box, much new data at once can still fill it.
- Whoever has root on the box, or steals it with the drive connected, has the backups too.
- A backup that is not whole, because of one app or of files that could not be read, is still the newest one. The app marks it
  as incomplete in the list, where an earlier one can be chosen.
- The agent does one thing at a time. While it makes or restores a backup, for up to 6 hours, or checks them, for up to 55 minutes, other approved
  actions wait and the figures of the box are not refreshed.
- A compromised core can read the lines of the apps as they were written, before the secrets are taken out.
- The core holds the secret that signs the queue, so a compromised core can ask the agent for any action of the closed catalogue. That includes
  keeping fewer backups, but never less than those of the last 14 days. Whoever controls a paired computer can do the same. So files that were
  ruined have to be noticed within two weeks, and sooner if the box made no backups for some time or its clock was wrong.
- The limits per minute are kept in memory and count addresses. They restart with the service.

## After updating an installed box

1. Update the checkout and run the provisioner again: it installs the new backup scripts and closes the applications folder.
2. It restarts both services, so wait for a running backup to end first. Then run one backup, which closes the folder of the earlier dumps.
   With a provisioner up to 1.10.0, restart `bastion-agent` by hand. Coming from 1.10.1 or earlier, check in the app where the backups go,
   connect the USB drive (called `bastion-usb`, unless `/etc/fstab` mounts it) and turn the automatic backups on.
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
