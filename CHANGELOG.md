# Changelog

All notable changes to BastionOS will be documented in this file.

## [Unreleased]

## [1.17.0] - 2027-01-02

Update the box before the desktop app, and run the provisioner again: it brings the new backup script. Apps and boxes of 1.16.0 work with the new ones. An older box does not say what its apps take, and the new app then shows nothing in that place.

### Added
- **What each app takes on the disk of the box,** on its card, in `GET /api/state` (`disk_bytes`) and as `bastion_service_disk_bytes{service}` in `GET /api/metrics`. It is counted every ten minutes and after each action, in steps of 1 MiB. An app that takes more than a minute to count has no figure, never half of one. Folders that are on another disk of their own do not count.
- **The room on the USB drive of the backups,** as a bar in the backups card and as `bastion_backup_usb_used_percent`, while the drive is connected.
- **The alert `usb_disk_full`:** a warning above 85% of that drive, critical above 95%.

### Security
- B65 to B71 of the ninth review, in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). Released versions have them. **B65 is about commands that you run by hand:** use those that are now in the README to put a restored file back.

### Fixed
- The files of Nextcloud were counted every 15 seconds by the same loop that runs what the owner asks for, which waited for it. They are counted on the side now, with a limit of time.
- The list of the backups kept no note of which apps were in a backup, or that it was incomplete, after one to the other place.
- A backup in which some files could not be read has the tag `incomplete` in restic too, so it cannot stay in place of the good one of its day.
- What a restore left half way when the box lost its power is removed when the box starts, and not only by the next restore.
- The list in the app is asked for again when a restore ends, also one from another computer.

## [1.16.0] - 2027-01-02

Update the box before the desktop app, and run the provisioner again: it brings the new scripts and closes the folder of the restores. Apps and boxes of 1.15.0 work with the new ones. A new app does not show the backups of an older box. The list begins with the first backup after the update.

**Known issue:** the commands in the README that put a restored file back run as root and follow a link at the destination, which an app that somebody took over could leave there. Before you use them, stop the app, check that `sudo find /srv/bastion/apps/<app>/data -type l` prints nothing, and add `--remove-destination` to `cp`.

### Added
- **The list of the backups,** in the backups card: the date, the id, the apps in it and whether something is missing. `GET /api/backups/snapshots` gives it only to a paired computer that signs the request. It has no paths, names or keys.
- **Restore one chosen backup.** `backup.restore` takes `{"snapshot": "<8 characters>"}`, which is part of what is signed. It goes to `/srv/bastion/restores/<id>`, never over the data of the apps, and one that is already there is not replaced. How it ended shows in the app and is in the audit log. Without an id it is still the newest one, to `restores/latest`.
- **Household Budget:** [Actual Budget](https://actualbudget.org) 26.12.0 as an optional app, off until it is chosen. It only answers on `127.0.0.1:8085`, with its own user (10004), a read-only root, no capabilities and 100/100 on `compose-guard`. Each backup has a whole copy of its databases.
- **A guide to the architecture,** in Portuguese, in `docs/ARCHITECTURE_DEEP_DIVE.md`: what was decided, where it is in the code and what it costs.

### Security
- **What is restored cannot lead anywhere.** The folder of the restores is mounted with `nosymfollow,nosuid,nodev,noexec`, so a link or a program that an app left in its data does not work from there. Without that, a chosen backup is not restored.
- B63 and B64 of the eighth review, in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).

### Changed
- The restore stops instead of filling the disk, and leaves nothing half done. It no longer starts while a backup or a check is running, and says so.
- The title of `backup.restore` said that it overwrites data. It never did, and says now where the backup goes.
- A new push to a branch cancels the CI run of the one before. Tag only a commit whose own run ended green.

### Fixed
- Pausing Home Shield for something that is not a number of minutes is refused when it is asked for. Before, the sandbox answered 500 to its approval, and on a real box the job failed.

## [1.15.0] - 2027-01-01

Update the box before the desktop app, and run the provisioner again: it brings the backup script that goes by the new numbers. Until then the agent refuses them, and the app does not show them. Apps and boxes of 1.14.0 work with the new ones.

**Before going back to 1.14.0:** its backup script always keeps 7 daily, 4 weekly and 6 monthly backups. If you chose to keep more, its next backup removes the others for good.

### Added
- **The temperature of the processor,** on the first page of the app, as `bastion_cpu_temp_celsius` in `GET /api/metrics`, and as the alert `temp_high`: a warning above 80 °C, critical above 90 °C. A box without such a sensor, such as most virtual machines, shows "—" and has neither the figure nor the alert.
- **How many old backups stay:** 3 to 30 daily, 1 to 12 weekly and 1 to 12 monthly, from the backups card. `backup.policy` is a red action: a paired computer signs the three numbers, and the audit log keeps them. Without a choice it is as before: 7, 4 and 6. Fewer of them means that old backups are removed for good after the next one.
- **The alert `retention_damaged`,** when the box cannot read those numbers. The diagnostics say so too.

### Security
- **The backups of the last 14 days always stay,** whatever the numbers say. Otherwise, whoever had a paired computer and ruined the files could have the good backups gone in three nights. By default more of them stay than before, which takes some more room.

### Changed
- The temperature in the diagnostics comes from a sensor of the processor, and is unknown without one. Before, it was that of the first sensor of the box, whatever it measured.
- If the file with those numbers is damaged, no old backup is removed, the backup is reported as failed although it was made, and the app asks for the numbers again.

## [1.14.0] - 2027-01-01

Update the box before the desktop app, and run the provisioner again. A new app works with a box of 1.13.0 and says that it does not list its computers; an app of 1.13.0 works with a new box, but cannot add a computer. To go back to 1.13.0 nothing has to be undone: the computers that were added stay.

### Added
- **Paired computers** in the security page: the name, a fingerprint of 12 characters, the date and which one is this. `GET /api/devices` gives them to a paired computer that signs the request. The box takes five.
- **Add a computer.** A paired one shows a code that works once, for ten minutes. The new one types it where the code of the box goes, and shows its fingerprint. The paired one then approves that fingerprint, and the whole key is part of what is signed. The code is never sent, and neither the code of the box nor a request from the network gets anybody in.
- **The audit log says which computer signed** an approval, a refusal or a new Emergency Kit (`signed_by`).
- **Revoke another computer** from that list. The approval names its id and fingerprint, and both are part of what is signed. From then on, nothing that the computer signs is taken.
- **Save the audit log** from the security page, as CSV or JSON, in the downloads and never over another file. It now includes what the SHA-256 check of the chain found: `integrity` in the JSON, and a last row without `seq` in the CSV.

### Changed
- **`GET /api/audit/export` needs the signature of a paired computer on a real box.** Any device on the network could download the whole log. A script that used it gets 403: save the log from the app.

### Fixed
- A long text in the card of an approval no longer pushes its buttons off the page.

### Security
- `device.revoke` refuses the only paired computer, and the one that signs it. Before, the owner could be left without any.
- No cell of the CSV is a formula where a spreadsheet cuts the file at semicolons, as with Portuguese settings. Anyone on the network can have text in the log, and there the quotes did not protect it. Cells that start with a line break or a wide `＝` are covered too. This was already in 1.13.0.

A review of the above, on 2027-01-01. Each finding is described in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) (B51 to B57).

- Revoking a computer also ends the Emergency Kits that it made (B51), and the list says who let each computer in (B53).
- At most 100 requests wait for the owner. Thousands of them, from anyone on the network, made the app unable to open the box (B52). This was already in 1.13.0.
- The app saves an audit log of up to 32 MiB (B54), with no formulas where the CSV is cut at tabs (B56).
- One address cannot end an invitation before its time (B55), and the wait of a new computer can be left (B57).

## [1.13.0] - 2027-01-01

Update the box before the desktop app, and run the provisioner again. A new app works with a box of 1.12.0 and says what that box does not have yet; an app of 1.12.0 works with a new box. To go back to 1.12.0 nothing has to be undone: that version leaves the new table alone.

### Added
- **The last 24 hours of the box:** the processor, the memory and the fullest disk, drawn on the first page of the app, and `GET /api/metrics/history?hours=24` to read them. The core keeps one sample for each five minutes, also when nobody has the app open. They go round in 288 places, so they never take more room. Where there are no readings the line has a gap. A factory reset deletes them.
- **What each app wrote:** the last 200 lines of an app, from a "View logs" button on its card, to read and nothing else. `bastion-agent` collects them once a minute, and the core still has no access to Docker.

### Security
- `GET /api/apps/{service}/logs` takes out passwords, tokens, keys, e-mails, IP and MAC addresses and the query of each URL before anything leaves the core, and limits each line and the whole answer. Only the services of the catalogue have an address.
- **A real box only shows logs to a paired computer,** which signs each request. Every other reading is a closed list of figures and words; these are free text, and no rule can recognise every secret or name in it. See [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#what-the-logs-of-the-apps-say).
- The approvals also wait when something covered them for less than a second, such as the window of the logs.

A review of the above, on 2027-01-01, before it was released. Each finding is described in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) (B42 to B50).

- The logs no longer show links that open shared folders (B42), password hashes and secrets by names such as "pw" or "seed" (B43), or a secret whose name is on an older line (B44). A quote inside a name does not end it (B46).
- Nobody on the network can hide the logs by asking for an address with `BEGIN` in it (B45).
- `bastion-agent` keeps 1 MB at most while it reads the logs of an app (B47).
- A box cannot stop the app with odd samples (B48), letters that grow do not hold the core (B50), and nothing behind the window of the logs can be approved with the keyboard (B49).

## [1.12.0] - 2027-01-01

Update the box before the desktop app, and run the provisioner again: the backup script changed. To go back to 1.11.0, remove Syncthing in the app first: that version does not know it.

### Added
- **Folder sync** (Syncthing) in the certified catalogue, off until the owner chooses it. It scores 100/100, runs with its own user and a read-only root, and only its page answers, on the box itself. The nightly backup keeps the folders, the configuration and the keys. [How to use it, and what it says to the public servers of Syncthing](README.md#7-keep-folders-in-sync).
- **What is wrong with the box, in one place:** `GET /api/alerts`, and a panel on the first page of the app. It tells of a disk above 85%, memory above 90%, no backup or one older than 7 days, a check of the backups that found problems or did not end, a service that is turned on and not working, and readings that stopped. The rules are fixed and use no language model.
- **More figures in `GET /api/metrics`:** each service, uptime, disk, how full the memory is, the age of the last backup and of the readings, how the last check of the backups ended, and the number of alerts. The names that were there stay.
- **Restart an app from its alert.** The files and the shield had no other button for it. It asks for approval like any restart.
- **The processor is measured.** The app always said that it did not know. It takes two readings, so the first 15 seconds after the agent starts still have none.

### Security
A review of the above, on 2027-01-01. Each finding is described in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) (B33 to B41). None of them opens the box to someone without credentials.
- **P2:** a compromised core could have the agent, which is root, publish a JSON file that only root may read, through a link in the folder they share. The agent no longer follows it. This was already in 1.11.0 and before.
- **P2:** a factory reset left the folder sync running, with the devices of the previous owner. It now stops. The files stay: [a reset is not a wipe](SECURITY_AUDIT.md#known-limits).

### Fixed
- **P2:** a service that went down looked like one that was turned off, so nothing said that it had stopped. It is now shown as not working, also when Docker itself does not answer, and when the box starts again without it.
- **P2:** with the folder of the apps on a disk of its own, that disk was not measured. It now is, and the app shows the fullest one.
- **P3:** with two requests at the same time, the app or a monitor could be told for a moment that nobody knows whether the automatic backups are on.
- **P3:** the assistant did not understand "reinicia" as an order to restart an app, or "fábrica", "anúncios" and "exceção" written with their accents.
- **P3:** when the agent stopped, the app went on showing its last readings as current. After 10 minutes it now says that they stopped, or after 7 hours if a backup or another job was running.
- **P3:** a reading that was not a number (`NaN`) went out in the metrics. It is left out, like any other that is not known.

### Changed
- `state.alerts` was only filled in the sandbox. It now has what `GET /api/alerts` says, in any mode.
- How full a disk is no longer counts as free the part that Linux keeps for root, so it can show about 5% more than before.
- "Your box needs your attention" also appears for any alert that is not only information. A new box says so until its first backup.

## [1.11.0] - 2026-12-31

Update the box before the desktop app, and run the provisioner again: the backup scripts changed, and there are new systemd units.

**Look at the backups after updating.** They now only go to the place that was chosen in the setup. If that was the USB drive and it was not connected, the box had been copying to its own disk without saying so: from now on it makes no backup, and says why. If it was the cloud, which never existed, the app asks for another place.

### Added
- **Backups every night**, off until the owner turns them on in the app: `backup.schedule`, a new action that takes a signature like any other. The box then backs up at about 2:00 to the place that was chosen, or when it is next on. What stands for the signature of each night is in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#the-nightly-backup).
- **The USB drive is mounted by the box** when it is called `bastion-usb`. Nothing did that before, so the drive had to be mounted by hand after each start. [How to prepare it](README.md#5-back-up-every-night).
- **Backups that fail say so:** the app shows why the last one failed (drive not connected, no room, an app that could not be copied, and so on), and warns when the last good one is more than 7 days old. How each one ended goes to the audit log, once. The first start after the update adds those of earlier backups.
- **Service monitor:** Uptime Kuma 2.5.14 joins the certified catalogue, off unless it is chosen in the setup or installed in the app. It scores 100/100 on `compose-guard` 1.10.0: the rootless image with its own user, read-only, no capabilities, limited resources, no `docker.sock`. It only answers on the box itself, at `127.0.0.1:8084`; [`README.md`](README.md#4-use-the-service-monitor) explains how to create its account, which goes to whoever opens it first, and what it cannot do: without capabilities its "Ping" monitors fail.
- **Checks of the backups that are hard to miss:** the app warns when the backups were never checked, when the last check was not completed and when it found damage, and lists the last ten checks.
- **Weekly check of the backups**, off until root turns it on: `bastion-verify.timer` asks for the same `backup.verify` every Sunday at about 4:00. No computer signs for these checks. What that means is in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#the-weekly-check-of-the-backups).
- **Diagnostics to share:** `GET /api/diagnostics?format=md|json`, with two buttons under **Segurança**, says which versions, services, backups and resources the box has. It is built from a closed list of numbers, dates and fixed words, so names, addresses, keys and codes have no way into it.

### Security
A review of the above, on 2026-12-31. Each finding is described in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) (B24 to B32). None of them opens the box to someone without credentials.
- **P2:** a USB drive that was disconnected during a backup left it going on in the disk of the box, where it could be reported as good. It now stops with "the drive was not connected", and the check and the restore do not take that folder for the drive either.
- **P2:** one app that could not be copied, such as a monitor that kept restarting, left all the others without a backup. The rest is now copied, the backup counts as failed, and the last good ones stay.
- **P2:** a container that did not answer kept the box from doing anything else for up to 6 hours each night, and the backups after it waiting. Each app now has 30 minutes, and what is stopped leaves nothing running.
- **P3:** the room for a backup was compared with the size of the older ones, which are compressed: with enough data it was always "full". It is now compared with what the data grew.
- **P3:** a job whose result could not be written stayed "running" until the agent restarted, and no other backup was scheduled. The agent now writes it as soon as it can.
- **P3:** with the disk full, a result that could not be recorded made the state and the audit log answer 500. They answer, and it is recorded later.
- **P3:** an action proposed from the network could appear under the cursor at the moment of a click, and be approved by it. The cards now have to be still for a second, and the one of the automatic backups says whether it turns them on or off.
- **P3:** a drive prepared by somebody else could lead the box, through links, to write in other folders. The box no longer follows links on it.
- **P3:** the assistant took "disable the automatic backups", "cancela as cópias automáticas" and others for a request to turn them on. When it is not sure, it now asks.

### Fixed
- **P1:** the setup offered an encrypted cloud that did not exist. Whoever chose it got backups on the USB drive or on the disk of the box, and an Emergency Kit that said "cloud". The setup now offers the USB drive and the disk of the box, and says what the second is not good for.
- **P2:** the place of the backups, which takes a red approval, was ignored: the script used a USB drive if there was something in its folder, and the disk of the box if not. The place is now part of what is signed for each backup.
- **P2:** a backup that failed still showed as "healthy", with the date of the one before.
- **P2:** a backup that was cut short left a lock that stopped the removal of old backups, or every later backup, until somebody ran `restic unlock`.
- **P2:** a backup could fill the disk of the box. It now needs room for what the data grew, and 2 GiB more, before it starts.
- **P2:** a running Nextcloud without its database, or without the password for it, was backed up as if it were whole. It is now a failed backup. With Nextcloud stopped, the files of its database go in too, instead of only the last copy.
- **P3:** a restore used the USB drive when there was one, even if the last backup had gone to the disk of the box.
- **P3:** any user of the box could read the password of the Nextcloud database in the list of processes during a backup.
- **P2:** the Ansible playbook brought the new units to a box and left the old backup scripts. The one of 1.10.1 ignores the place it is given: asked for the USB drive with none connected, it copied to the disk of the box and ended well. The playbook now installs the scripts that come with the code of the box, and restarts the agent as well as the core. It still needs a box that the provisioner has installed, and does not update its code.
- **P2:** installing an app gave up after 180 seconds, with the image still downloading, so the first installation failed on a slow connection. It now has the 30 minutes that an update has.

### Changed
- Six monthly backups are kept, besides the last 7 days and 4 weeks. The older ones are still removed.
- `backup.run_now` is refused until there is a place for it. `bastion-backup.sh` takes that place as an argument; without one, it goes where the last backup went.
- An app that is left open asks the box for news every minute.
- `bastion-backup.sh` asks a running monitor for a whole copy of its database, as it does with the vault. If the copy fails, the backup counts as failed.
- "Your box needs your attention" also appears when the last check of the backups was not completed.
- CI checks the certified stacks with the `compose-guard` 1.10.0 GitHub Action, pinned by commit, and the provisioner installs the same version. The rules and the scores are those of 1.9.1.

## [1.10.1] - 2026-12-29

Security release (Red-Team B14–B23).

Update the box before the desktop app, and run the provisioner again: the backup scripts changed, and it now restarts the agent too.

### Security
A review of what 1.9.0 and 1.10.0 added, with each finding described in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) (B14 to B23). None of them opens the box to someone without credentials.
- **P2:** an app being updated could swap its files for links and have root give it any file of the box. Root no longer follows them.
- **P2:** a full disk or a power cut in the middle of a recovery, a pairing or an approval could leave the box half changed, or bring the old owner back after the old Kit was destroyed. All of it is now kept, on the disk, or none.
- **P2:** after one check of the backups made with the clock ahead, later results stayed hidden, even damage. The last one recorded is shown.
- **P2:** connections that said nothing were never closed, until no other computer could get in. They now last a minute.
- **P3:** a backup started during a check, a USB drive pulled out or a `restic` that ran out of memory no longer count as damaged backups.
- **P3:** an approval names the box it is for. Boxes still take the old form, so apps up to 1.10.0 go on working.
- **P3:** internal errors are signed, so that the app does not take them for a fake box, and refusals no longer repeat what was sent.
- **P3:** making the sheet of the Emergency Kit is limited to 30 a minute for each address, and two requests at once no longer show a check as never made.

### Changed
- CI and the provisioner use `compose-guard` 1.9.1 (37 rules), and a test keeps the two equal. AdGuard Home's DNS port 53 is an accepted risk (CG036), recorded in `.github/compose-guard.yml`, and its score stays 92. The box runs it without that file, so there it scores 89, above the 80 the agent asks for.
- The provisioner restarts `bastion-agent` as well as `bastion-core`.

## [1.10.0] - 2026-12-27

Update the box before the desktop app, and run the provisioner again: it installs the script that checks the backups.

### Added
- **Password vault:** Vaultwarden 1.38.0 joins the certified catalogue, off unless it is chosen in the setup or turned on in the app. It scores 100/100 on `compose-guard` 1.7.0: read-only, no capabilities, its own user, limited resources, no sign-ups and no `/admin`. It only answers on the box itself; [`README.md`](README.md#3-use-the-password-vault) explains how to create the first account and reach it from a computer.
- **`backup.verify`, which reads the backups back:** the box runs `restic check` over the structure and a random 5% of the data of the copy that the last backup went to, without writing to it, for 55 minutes at most. Like a backup, it needs a signed approval. The result and its date appear in the app, and the audit log records them once.
- The sandbox simulates the check, with a button that damages the simulated backups.

### Changed
- `bastion-backup.sh` asks a running vault for a whole copy of its database and saves that one instead of the live file. If the copy fails, so does the backup.
- The desktop says that an approved action was **sent to the box** when it was only queued. It used to say that it was done.

## [1.9.0] - 2026-12-27

**Breaking: update the box first, then the desktop app on every computer.** A box now only speaks TLS, so an older app does not open it, and this app does not open an older box. Computers that confirmed their box since 1.7.0 need no code. **Then make a new Emergency Kit in the app: the ones printed before do not recover the box.** Steps in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#after-updating-an-installed-box).

### Security
- **The traffic between the desktop and the box is encrypted (P2):** TLS 1.3 with the key the box already had, checked by the desktop before anything is sent, the recovery key and the Emergency Kit included. No certificate authority, no warning to accept and no fallback to plain HTTP.
- **The Emergency Kit now recovers the box (P2):** the sheet promised it, but the app had no such option and the box never checked the key. The key is not sent and the new computer replaces the earlier ones. Details in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#how-the-emergency-kit-works).
- A live core that is started without TLS refuses every request from another computer.
- The audit check answers `valid: false` for a dropped or altered audit table instead of failing with 500, which also silenced `bastion_audit_chain_valid`.
- `GET /api/audit/verify` and `/api/audit/export`, which hash the whole chain without authentication, are limited to 30 requests a minute per client.

### Added
- **Recuperar com Kit de Emergência** on the desktop, for a box this computer does not know or no longer controls.
- **Criar novo Kit** on the security page, and a notice while no Kit is saved. The Kit before works until the new one is confirmed.

### Changed
- The Emergency Kit PDF describes what the app really does. It no longer says that its key decrypts the data: the backups have their own.
- The service runs `python -m bastion_core.serve`, and the provisioner restarts it and checks that it answers over TLS only.
- From another computer, `/api/metrics` and the rest of the API need `https`, with the certificate in `/var/lib/bastion/box_tls.crt`.

## [1.8.0] - 2026-12-26

### Security
- **Newest audit entries removed or rewritten on a running box** left a shorter chain that still verified. The core now holds the stored chain against the last entry it wrote, in `GET /api/audit/verify`, `chain_valid`, the export and `bastion_audit_chain_valid`. What was cut while the core was stopped still shows only in `head_hash` and the count.

### Added
- A **Verify chain** button on the desktop's security page: it shows the number of events and the latest hash, or the first broken event.
- `total_entries` in `GET /api/audit/verify`.

### Fixed
- The desktop showed the chain failure banner in English whatever the language.

### Changed
- Certified stacks are checked with `compose-guard` 1.7.0 (CG001–CG035), in CI and on the box.

## [1.7.0] - 2026-12-25

**Update the box first, then the desktop app on every computer.** Each paired computer then asks for the factory code once, to confirm its box. Steps in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#after-updating-an-installed-box).

### Security
These were known limits of 1.6.1; details in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md#how-the-desktop-knows-its-box).
- **Fake boxes on the network (P1):** the box has an Ed25519 key of its own and signs its answers. The desktop keeps that key when it pairs and uses no answer without that signature. Among several boxes it opens the one it knows.
- **The factory code is no longer sent (P1):** each side proves to the other that it knows it. `/api/wizard/pair` takes `nonce` and `proof` instead of `pairing_code`.
- **Finishing the setup (P2):** on a live box `/api/wizard/complete` needs the signature of the paired computer, and only takes certified services.
- **Rejecting a proposal (P2):** on a live box it needs the signature of a paired computer, as approving does.

### Added
- `GET /api/identity`: the public key of the box. The fingerprint on the Emergency Kit of a new box is derived from it.

### Fixed
- Closing the desktop app during the setup left the box paired and impossible to finish. The same computer can now type the code again and go on, with a new recovery key.
- Two pairings at the same moment could both succeed.
- Choosing the sandbox in the list of boxes jumped back to the live one.

### Changed
- The desktop's native tests run in CI, and `@noble/curves` and `@noble/hashes` are new dependencies of the desktop.
- The certified-stacks CI gate and the provisioner use `compose-guard` 1.6.1 (34 rules); catalog scores are unchanged (92). An appliance gets it when the provisioner runs again.

## [1.6.1] - 2026-12-24

### Security
Findings of an internal red-team review; details, limits and update steps in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). Versions up to 1.6.0 are affected.
- **Restarts without a signature (P1):** anyone on the network could queue `app.auto_heal`, the same restart that `app.restart` needs a signature for. Only the internal watchdog may now.
- **One request broke the box for the app (P1):** action parameters that no JSON reply can carry were stored first, and `/api/state` and `/api/audit` then answered 500. They are refused with 400, and rows already stored no longer break those replies.
- **Misleading approval cards (P1):** the desktop takes the title and tier of an action from its own catalogue instead of the box, always shows the action, and cannot approve an unknown one. The assistant's text is no longer the reason on the card.
- **Unbounded requests (P2):** bodies stop at 64 KiB (413); each address gets 30 proposals or chats and 30 decisions a minute (429); the local model answers one question at a time.
- **DNS rebinding (P2):** requests addressed to a public domain name get 400. A name of your own goes in `BASTION_ALLOWED_HOSTS`.
- **Files written by root (P2):** the agent and the backup script no longer follow links left in the state folder; database dumps, restored files and service passwords are readable by root only.
- **Signature exemption and demo code (P3):** a proposal's stored origin no longer replaces a signature, and a live box without `BASTION_PAIRING_CODE` refuses to start.

## [1.6.0] - 2026-12-24

### Changed
- The certified stacks, the CI gate and the provisioner use `compose-guard` 1.6.0 (33 rules).

### Security
- **Edited queue rows were approved and signed again:** approving a pending proposal did not check its HMAC signature or its tier, so a row changed in the database (a factory reset relabelled as routine, a finished job put back to pending) was signed afresh and run by the agent. Approval now needs an intact row and the catalogue's tier.
- **Two approvals at once ran the action twice:** approving and rejecting a proposal now take the engine lock.

### Fixed
- **A damaged audit row stopped the core:** an unreadable tier, date or details made `bastion-core` fail at start-up. The row is now left out of the list and `GET /api/audit/verify` reports it.
- **A failed database dump replaced the good one:** `bastion-backup.sh` wrote straight over `nextcloud-db.sql.gz`, so an interrupted `mariadb-dump` left half a file for the next snapshot. It is now written aside and renamed.
- **Backups, restores and image pulls were cut after 180 s:** the agent now allows six hours for a backup or restore and thirty minutes for a pull.
- **Audit log after a removed row:** with an earlier entry deleted from the database, every later action failed on a duplicate sequence number. New entries now follow the newest stored one, and verification still reports the gap.

## [1.5.0] - 2026-12-18

### Added
- `bastion_agent.report.format_snapshot_markdown`: pure helper that turns `snapshot.json` into a Markdown summary (services, `compose-guard` availability, disks, RAM, uptime). The agent snapshot now includes `uptime_seconds`.
- `ApplianceState.telemetry` (`sandbox`, `waiting` or `live`) and the `bastion_telemetry_waiting` gauge: a live box reports `waiting` until the agent's first readable snapshot.

### Security
- The certified-stacks CI gate and the appliance provisioner use `compose-guard` 1.5.0 (27 rules); catalog scores are unchanged (AdGuard Home 92, Nextcloud 92).
- Every API response, errors and downloads included, carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cross-Origin-Resource-Policy: same-origin`. The emergency kit PDF, which contains the recovery key, was cacheable before.

### Fixed
- **Invented hardware health:** the agent no longer reports `smart_status: PASSED`, `raid_status: HEALTHY`, a disk at 34 °C or CPU at 0 % without measuring them; they are sent as `UNKNOWN` or `null`, and so is an unreadable CPU temperature. In live mode the core no longer shows the sandbox disks before the first snapshot, the assistant does not call the box healthy without a disk reading, the desktop says disk health is not measured, and `bastion_cpu_percent` is omitted while unknown. On an installed box, update the checkout and then run `systemctl restart bastion-agent bastion-core` so both change together.
- `HEAD /api/health` returns 200 instead of 405, so `curl -I` and HTTP monitors work.
- **Sandbox figures in live mode:** before the first agent snapshot, the core hides app readings (files, photos, DNS queries and blocks), RAM, the Ollama model and the CPU, including readings persisted by older versions; the desktop shows "—" and a waiting notice, the assistant says memory is not measured and the RAM gauges are omitted. The demo folders of the Files tab only appear in the sandbox. A snapshot that disappears later brings back the waiting state.
- **`/api/state` failed with 500 while the agent ran a job:** the core did not know the agent's `running` status. It is now part of `ActionStatus`, and the agent signs it, so the row keeps a valid HMAC during the job.
- **Jobs interrupted by an agent restart** stayed `running` forever. At start-up the agent marks them `failed` ("Interrupted…") instead of running them again, because deploys, restores and resets are not safe to repeat.
- **One corrupt queue row stalled the agent and broke the API:** unreadable `params_json` now fails that job only (the jobs after it still run); the core skips the row in `/api/state` and lists it in `/api/queue` with `signature_valid: false`.
- **Undecodable `snapshot.json`** (not UTF-8, or nested too deeply) made every `/api/state` call fail; it is now treated as missing.
- **Snapshot writing stopped** when `docker ps` timed out or Docker was missing, or when AdGuard Home returned `null` or text counters; those values are now skipped or read as 0 and the rest of the snapshot is still written.
- **Invented RAM:** without a readable `/proc/meminfo` the agent reported 16 GiB total and 2 GiB used (and guessed half the RAM as free when `MemAvailable` was missing). It now sends `null` for what it cannot read; the core accepts it, omits the matching RAM gauge, the assistant says memory is not measured and the desktop shows "—".

## [1.4.0] - 2026-12-15

### Added
- `GET /api/metrics` in `bastion-core`: read-only Prometheus text exposition endpoint (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`) reporting zero-PII operational gauges (`bastion_audit_chain_valid`, `bastion_audit_entries_total`, running apps, pending approvals, paired devices, backup snapshots, CPU/RAM).
- Unit tests covering Prometheus exposition format, headers, zero PII leakage, and live SQLite audit tampering detection in `bastion_audit_chain_valid`.

### Changed
- Certified templates (MariaDB, AdGuard Home) now declare `noexec,nosuid` on all `tmpfs` mounts (`/tmp:noexec,nosuid`, `/run/mysqld:noexec,nosuid`).
- `provision-appliance.sh` and CI upgraded to `compose-guard` `1.4.0` (25 CIS/CWE rules, `CG001–CG025`); certified stack scores remain `92/100`.
- Version bumped to `1.4.0` across core, agent, and desktop.

### Upgrade notes
- Re-run `provision-appliance.sh` to install `compose-guard` 1.4.0. Existing stacks receive the hardened `tmpfs` flags on the next agent render/recreate.

## [1.3.0] - 2026-12-13

### Added
- `GET /api/audit/export?format=json|csv` in `bastion-core`: read-only download of the persisted audit chain with `Cache-Control: no-store`. JSON includes `valid`, `entries_checked`, `head_hash` and `entries`; CSV is RFC 4180 with every cell defused against formula injection. Unreadable stored values are exported as text instead of failing the request.
- 20 test cases for the export (formats, formula payloads, quoting, headers, tampering, read-only access).

### Changed
- Certified templates (Nextcloud, MariaDB, AdGuard Home) now set `cpus: 1.0` and `json-file` log rotation (`max-size: 10m`, `max-file: 3`).
- `provision-appliance.sh` and CI use `compose-guard` `1.3.0` (23 rules); stack scores stay at 92/100.
- Version 1.3.0 across core, agent and desktop.

### Upgrade notes
- Re-run `provision-appliance.sh` to install `compose-guard` 1.3.0. Existing stacks get the new limits when the agent next renders and recreates them.

## [1.2.1] - 2026-12-12

### Fixed
- **Consistent SQLite Audit Verification:** `GET /api/audit` now computes `chain_valid` via the same direct read-only SQLite walk (`verify_persisted()`) used by `GET /api/audit/verify`, ensuring both endpoints report `false` immediately if rows are tampered with at runtime.
- **Safe v1.1.0 -> v1.2.x Non-Root Upgrade Migration:** `bastion-agent` now safely migrates ownership (`999:999` for MariaDB `db/`, `33:33` for Nextcloud `data/`) recursively across pre-existing directories without following symlinks before recreating non-root containers, while safely skipping `chown` in non-root/sandbox test environments.

### Added
- **Appliance `compose-guard` Provisioning & Telemetry:** `deploy/provision-appliance.sh` now installs pinned `compose-guard` `1.2.0` into the `bastion-agent` virtualenv and symlinks `/usr/local/bin/compose-guard`. When absent in `live` mode, `bastion-agent` emits an explicit warning and reports `compose_guard_available: false` in `snapshot.json` telemetry.

## [1.2.0] - 2026-12-12

### Added
- `GET /api/audit/verify` in `bastion-core`: read-only walk of the persisted SHA-256 audit chain returning `valid`, `entries_checked`, `broken_at` and `head_hash`. It reads SQLite through a separate `mode=ro` connection (consistent snapshot under WAL), so edits made after startup are detected and unreadable values are reported instead of raising.
- CI job `certified-stacks`: scans the rendered app templates with `ghcr.io/dev-profectus/compose-guard:1.2.0` (20 CIS/CWE rules), checks the manifest scores against the scan, then boots and recreates every stack.

### Security
- Every certified container now has `pids_limit` (CG018) and `cap_drop: [ALL]` (CG020). Nextcloud and MariaDB run as `33:33` and `999:999` with no added capabilities; AdGuard Home only re-adds `NET_BIND_SERVICE`. MariaDB and AdGuard Home use a read-only root filesystem.
- `compose_guard_score` in the catalog manifests now states the measured 92 (previously a declared 100, while the 1.1.0 templates scored 62 and 73 on `compose-guard` 1.2.0, below the agent's `--min-score 80` gate).

### Changed
- `bastion-agent` creates the Nextcloud `db/` and `data/` directories and hands them to the container users before the first deploy.

## [1.1.0] - 2026-12-04

### Security
- **Fail-Closed Ed25519 in Live Mode (P0):** Live mode now requires valid `ed25519:<64-hex>` keys on pairing and cryptographically verified signatures bound to `approve:<id>:<action>:<sha256(params)>` on all non-wizard approvals.
- **Core RED Actions & Locking (P0/P1):** `device.revoke`, `backup.change_target`, and `system.factory_reset` now mutate core state in `live` mode; locked `/api/wizard/pair` after first device and `/api/wizard/complete` after setup; ignored client-supplied `reason_*` text and displayed raw action `params` (WYSIWYS) on approval cards; blocked `/api/sandbox/*` endpoints in `live` mode and validated `BASTION_MODE` fail-closed.
- **Agent & Firewall (P1):** Added atomic `running` job claiming in `bastion-agent`, exception-safe rollback across compose-guard/pull/up, daemon loop isolation, and enabled `ufw default deny incoming` + LAN/Tailscale-only SSH in `provision-appliance.sh`.
- **Desktop CSP & Honesty (P0/P1):** Fixed invalid wildcard IP syntax in `tauri.conf.json` `connect-src`, fixed `mdns-sd` early loop exit, sanitized Emergency Kit PDF text for latin-1, and aligned Emergency Kit / README / SECURITY docs with actual Restic & confirmation behavior.

### Fixed
- Added `BackupTarget.LOCAL` and caught `ValidationError` in live snapshot overlay so `/api/state` never returns HTTP 500 after a local Restic backup without USB.
- Added `threading.RLock` around `AuditLog` and fixed Audit UI banner color when `chain_valid` is `false`.

## [1.0.1-unreleased-prev]

### Security
- Blocked HTTP `source="wizard"` spoofing so live-mode approvals cannot bypass Ed25519 signature verification.
- Locked `/api/wizard/pair` after initial setup completes and added 5-attempt / 5-minute brute-force throttling.
- Enforced strict RFC hostname validation on `shield.allow_domain` to prevent AdGuard Home filter rule injection.
- Passed MariaDB credentials via `MYSQL_PWD` in `bastion-backup.sh` instead of CLI arguments (`ps aux` exposure).
- Restricted UFW port `8420/tcp` in `provision-appliance.sh` to RFC1918 private LAN and Tailscale CIDRs.
- Enabled strict Tauri WebView Content Security Policy (`tauri.conf.json`) and `0600` Unix permissions on the local Ed25519 key.
- Serialized SQLite WAL access in `BastionStore` with `threading.RLock`.
- Added SHA-256 checksum verification for Gitleaks in CI.

### Fixed
- Fixed `bastion-backup.sh` reporting `"target": "local"` when backing up without an external USB drive.

## [1.0.0] - 2026-12-02

### Added
- **End-to-End Ed25519 Approval Signatures:**
  - Native Rust `sign_approval` command signs every approval with the paired device's Ed25519 private key.
  - `bastion-core` verifies Ed25519 cryptographic signatures (`cryptography`) in live mode, blocking unsigned or unauthorized LAN requests with `403 Forbidden` and SHA-256 audit logging.
- **Live AdGuard Home & Nextcloud Telemetry/Control (`bastion-agent`):**
  - Real AdGuard Home API integration for stats, pause/resume, and custom allowlist rules (`shield.pause`, `shield.resume`, `shield.allow_domain`).
  - Real Nextcloud disk/media usage metrics in `snapshot.json`.
- **Automated Restic AES-256 Backup & Restore Scripts:**
  - `deploy/scripts/bastion-backup.sh` (auto-detects USB repo, atomic MariaDB dump, `7d/4w` retention, atomic `backup-status.json`).
  - `deploy/scripts/bastion-restore.sh` (integrity verification + snapshot restore).
- **Automated Windows Installer Releases:**
  - `.github/workflows/release.yml` compiles and publishes native Windows `.msi` and `.exe` installers on every `v*` tag.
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
