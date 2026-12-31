# Changelog

## 2.8.0 (2026-12-31)

The installer of the web interface can open it to other machines, and checks the server before it changes anything. The
interface helps with HA pairs, and has a lab guide.

- `f5-cert-push-gui-install.sh --listen IP --allow NETWORK [--port N]`: HTTPS on an address of this server for the
  sources you name, with no SSH tunnel. It works for a first install and on an installed interface, and prints the
  address to open and the certificate's fingerprint. If the service does not start with them, the old settings return.
- The installer first checks for root, a running systemd, the SSH client, OpenSSL, the other programs it uses and a
  free port. It lists **everything** that is missing at once, with the command that installs it, and changes nothing.
  `--check` runs only this check.
- **HA pairs**: the SSH keys page has an **Add a BIG-IP** button at the top. After a login test the interface knows which
  units belong together, and says when the other unit is not in the configuration, or a deployment names only one.
- **Fixed: Draft from a BIG-IP** read one unit only, so on a pair its deployments named one unit. It now reads all of them
  by default and names both.
- **Fixed: a lab build could stop by itself (exit code 141), and a good reset could be reported as "not complete"**, now and
  then and mostly on a busy server: a command that had read enough closed the pipe on the one before it, and the scripts
  took that for a failure. The same in `f5-cert-sort.sh` (retrying an old `.pfx`) and in `f5-cert-push.sh` (noticing a
  profile listed twice in a deployment); its deploy, check and rollback steps are unchanged.
- **Fixed: "the host key is different from the pinned one", although nothing had changed.** A BIG-IP has several host keys.
  When the pinned one was an ED25519 key (as `ssh` pins it), the interface and `authorize-key` asked for another type and
  took the answer for a changed key. They now ask for the pinned type first. A key that did change is still refused.
- **Lab guide** in the interface (Lab > Lab guide) and as `docs/LAB-WEB.md`: twelve exercises in the browser.
- `docs/LAB.md`, the command-line lab: sections 7 to 15 used certificate and deployment names that the draft no longer gives.
- `f5-cert-push-gui remote enable` without `--port` or `--tls` now keeps the port and certificate in use. It used to go
  back to port 9446 and a self-signed certificate, so an administrator's own certificate was dropped.

## 2.7.0 (2026-12-22)

A new look for the web interface, in the style of a cloud console, with a light and a dark theme. What the pages do and
the security headers are unchanged, and so is `f5-cert-push.sh`.

- The menu is now on the left, in groups (Overview, Manage, Monitoring, System), with the current page marked and a
  trail above each title. The menu button narrows it to icons; on a small screen it opens and closes the menu.
- **Light, dark or the same as the system**: the switch is in the top bar, also on the sign-in page. The choice is kept
  in the browser, not in the account.
- The dashboard starts with the number of deployments, BIG-IPs and open notifications, and the last check's result.
- Results and severities are coloured badges; long forms are split into sections, with the save button always in view;
  the configuration and notification pages have tabs.
- **Change password** and **Sign out** are in the account menu, at the top right.
- Text contrast meets WCAG AA (4.5:1) in both themes, checked in the browser on 21 pages.
- Needs a browser of 2024 or later (Chrome or Edge 123, Firefox 120, Safari 17.5); older ones show the pages without
  most colours.

## 2.6.0 (2026-12-22)

The web interface can build, reset and remove the training lab, and works in current browsers again.
`f5-cert-push.sh` itself is unchanged. **Upgrade every installed web interface**: pull, then run
`f5-cert-push-gui-install.sh` again.

- **Fixed: signing in, and every other form, was refused in the browser** ("cross-origin request refused") in 2.5.0 to
  2.5.4. The pages were sent with `Referrer-Policy: no-referrer`, which makes browsers send `Origin: null` with a form,
  and the interface refuses that. It now sends `same-origin`; requests from other sites are refused as before.
- New **Lab** page, off until the manager turns it on in Settings; for the manager and admins. It runs the scripts in
  `lab/` with the BIG-IPs, pinned host keys and SSH key of the configuration, asks for the BIG-IP's name before each
  action, and offers the lab's certificate files as downloads. See `gui/README.md`, "The lab pages".
- `remove-lab.sh --reset`: puts the lab back to its starting certificates and removes only what was added since.
- `build-lab.sh` and `remove-lab.sh`: `--known-hosts FILE` and `--batch` (never ask for a password); `build-lab.sh`
  also `--no-tool-key` (use a key that is authorised already).
- Fixed: `remove-lab.sh --key-comment ''` (keep every key) passed its options on shifted by one, so `--remove-stale` was
  ignored with it.
- `build-lab.sh` accepts a host key that is pinned with a type other than ECDSA; `ssh` checks it at the login.
- `f5-cert-push-gui serve --lab-dir DIR`, and the live test `gui/tests/e2e-live-lab.sh`.

## 2.5.4 (2026-12-21)

- `authorize-key`: the login that follows accepts only the host key that was just confirmed, and no longer reads
  `known_hosts` again in between. Run as root it always asks for the fingerprint, also with `--known-hosts`; scripts pass
  `--fingerprint`.
- `--own-config` also requires that every folder above the configuration's is root's alone, and refuses a `certs` folder
  of mixed ownership, with the command that puts it right.
- `gui/tests/e2e-live-ssh.sh` passes the fingerprint that 2.5.3 began to ask for.
- The web interface's test scripts are clean under `shellcheck -S style` (directives with reasons; no change in what they do).

Tested live on an HA pair: the published 2.5.3 passed `tests/f5.sh` (508/0) and `gui/tests/e2e-live.sh` (20/0); 2.5.4
passed `gui/tests/e2e-live-ssh.sh` (19/0), the pair ending In Sync with its configuration as before.

## 2.5.3 (2026-12-21)

Hardening of what 2.5.2 added, from a review of it. These matter if the web interface's account were ever taken
over: root's commands must then gain it nothing.

- `--own-config`: the installer holds the configuration's folder for root alone while it checks and hands it over, works
  from the inside out, and refuses links, files with a second name (also the `.bak` files) and certificate folders that
  another account can write.
- `authorize-key` run as root: a `known_hosts` file named by the configuration is written with the service account's
  rights only, as the default one already was (`--known-hosts FILE` still uses yours). A host key that is already
  pinned in a file the service can write must be confirmed again before a password is sent, and `--fingerprint` is
  compared even when the key is pinned.

## 2.5.2 (2026-12-21)

A new server can now be set up through the web interface from start to finish. Setting one up with 2.5.0 or 2.5.1
stopped at the first save: the installer left the configuration's folder unwritable for the service.
**To upgrade:** pull, then run `f5-cert-push-gui-install.sh` again. `f5-cert-push.sh` changes in one message only.

### Installer (`f5-cert-push-gui-install.sh`)
- With no configuration it makes a starter one, with the certificate, backup and lock folders, all belonging to the
  service account. `--config` is optional (default `/etc/f5-cert-push/f5-cert-push.conf`).
- New `--own-config` hands an existing configuration to the service account; without it an existing one is left alone, and
  the installer says that the interface cannot save it.
- A re-run without options keeps the options of the first install. Before, it went back to the defaults and could
  drop the write list when the configuration belonged to the service account.
- It stops, with instructions, if the service account cannot run the tool (a clone inside a home folder), and says
  which folders the account cannot write.

### Web interface
- **SSH keys**: a BIG-IP can be added there; before, a new section could not be given its settings in the form. ECDSA is
  now the default key type, because many BIG-IPs ignore ed25519 without a message.
- `authorize-key` run with sudo pins the host key where the service reads it (it went to root's `known_hosts`, so
  the interface still called the BIG-IP unpinned). The command on the page is complete and can be pasted as it is.
- **Configuration**: a new section takes its settings in the same step. A draft puts the certificate files beside the
  configuration, not inside the interface's data folder, and says so when there was nothing to draft.
- An upload to a folder the service cannot write is refused before the files are read, with the reason.
- An installation with no enabled deployment no longer raises an alert that the check could not be run.

### With cron and certbot
- New `examples/gui/certbot-deploy-hook.sh`, and a guide for running jobs as the service account when the interface keeps the
  configuration. As before, root refuses such a configuration; the message now shows the command to use.
- Corrected advice: root and the service account must **not** share a `lock_dir`. The tool refuses a lock folder that
  belongs to another account; the lock on the BIG-IP is what keeps their runs apart.

### Tests
- New `gui/tests/e2e-install.sh`: a complete new server, installed for real, against an emulated BIG-IP pair behind a real
  SSH server.

## 2.5.1 (2026-12-18)

Hardening of the web interface's installer, found by reviews right after 2.5.0. Nothing else changed.

- `f5-cert-push-gui-install.sh`: the run-record folder is now set up through the folder itself (`cd -P`, relative
  names, checked again), so a link swapped in meanwhile cannot redirect root; downloads are retried (a refused
  connection to GitHub is common enough to matter).

## 2.5.0 (2026-12-18)

A web interface, and the groundwork the tool needed for it. **`f5-cert-push.sh` behaves as before** apart from
`--json`, run records and `run_record_mode` below; everything else in the tool is unchanged. The interface is
optional: cron, certbot and `f5-cert-install.sh` keep calling the scripts directly.

- New: **`gui/`**, a web front end written in Go that runs `f5-cert-push.sh` through `--json`: accounts (argon2id
  passwords, four roles, lockout), sign-in, the dashboard, a read-only check and discovery. Install it with
  `f5-cert-push-gui-install.sh` (see `gui/README.md`; the programs for Linux x86-64 and arm64 are release
  assets with `SHA256SUMS-gui`). It listens on loopback until the manager enables remote access (Settings or
  `f5-cert-push-gui remote`). A security review of it is in `gui/SECURITY.md`.
- GUI milestone 8: `f5-cert-push-gui-install.sh` (`--grant-backups DIR` names the folder explicitly; verifies the program's SHA-256 before running it, makes the service
  account and a hardened systemd service, upgrades in place with a roll-back, `--uninstall`), `gui/build.sh` (static
  Linux amd64 and arm64 programs with `SHA256SUMS`), log rotation for the audit log, and `gui/SECURITY.md`, a
  security review of the interface. New tool setting **`run_record_mode`** (`0600` default, `0640` or `0644`) so the
  web interface's account can read run records that cron or certbot write as root. `init`, `passwd` and `user`
  run as root now leave `users.json` readable by the service account.
- GUI milestone 7: notifications. A list of what needs attention (failed, rolled-back or CRITICAL deployments,
  out-of-date or unreachable BIG-IPs, a pair not In Sync, a certificate within 21 days of expiry, a lockout or a
  sign-in from a new address) with a banner on every page, a scheduled check (every 12 hours), one alert per
  condition with a daily reminder that replaces the last one and a "resolved" message, and optional webhook,
  syslog and email channels with test buttons (manager only; secrets are write-only). Failures from cron and
  certbot runs are found through the run records when the service account may read them. Not yet: alerts for
  rejected uploads.
- GUI milestone 6: reaching the GUI from other machines and managing who may. Settings (manager only): address and
  port, **allowed sources** (required, never "anywhere"), HTTPS (a certificate the program makes for itself, with its
  fingerprint printed at start, or your own), trusted reverse proxies and public host names, and session lengths.
  A source that is not allowed is cut off before any TLS handshake or page. Accounts page (manager and admins, the
  manager alone can make admins), change your own password, and an audit log page (manager only). A save that would
  lock the manager out is refused. New console command `f5-cert-push-gui remote status|enable|disable`.
  Also tightened: the known_hosts handling of `authorize-key` and the SSH pages (see the M5 review notes in the history).
- GUI milestone 5: an SSH key wizard: make the tool's key, put it on a BIG-IP by instructions or with
  `f5-cert-push-gui authorize-key` (password typed at the console, never in a browser), pin the host key only
  against the fingerprint the BIG-IP's console shows, and test the login and the BIG-IP's prerequisites.
- GUI milestone 4: a configuration editor (form and text views) that keeps comments and order, validates every
  save with the tool's own `--validate`, shows a diff and asks to confirm, keeps two backups with a 10-minute
  editing-session rule, restores from a backup, and drafts a configuration from a BIG-IP.
- GUI milestone 3: certificate upload (through `f5-cert-sort.sh`), deploy as dry run, confirm and run, backups
  and rollback, and profile rename, each change as a server-held plan confirmed once. `--list --json` also lists
  each certificate's file locations (`certs`).
- `--list --json` also gives `all_bigips` (every `[f5:]` section) and `backup_dir_local`.

- New: **`--json`**. Stdout carries one JSON document (schema 1) when the run ends, for every action and also
  when the run fails or the command line is wrong; the usual text goes to stderr and the exit codes are
  unchanged. See [Operations, 7](docs/OPERATIONS.md#7-logs-and-output).
- New: **run records**. Every deploy, `--check`, `--dry-run`, `--rollback` and `--rename-profile` leaves a
  small JSON file (mode 0600) in `<backup_dir_local>/_runs/` saying what was asked, what happened and the exit
  code, so failures from cron or certbot can be found afterwards. `F5_CERT_PUSH_TRIGGER` names the trigger;
  new setting `run_records` (default 500, `0` = off). Both are groundwork for a web front end; the text output is
  unchanged.

- Docs: new `docs/SCRIPTS.md`, the starting point: every script (`f5-cert-push.sh`, `f5-cert-sort.sh`,
  `f5-cert-install.sh`, the lab scripts, the test suites and the documentation tools), what it is for, when to
  use it and when not, who runs it, and the step-by-step order for the four ways of working (lab, by hand,
  certbot server, upload server), each step linked to its section in the other guides; and how to go from the
  lab to production. The README's "Start with" and documentation table point to it.

## 2.4.1

Security fix in `f5-cert-sort.sh` (new in 2.4.0). `f5-cert-push.sh` and `f5-cert-install.sh` are unchanged
apart from the version.

### Fixed
- **`f5-cert-sort.sh` could write through a link planted in a shared folder.** When run straight into an
  upload folder that other users can write to (the manual-upload guide's group folder), it wrote through
  predictable names (`.cert.pem.tmp.<pid>`, and `READY` with `: >`). Another member of the group could plant a
  link there, so that the sort, run by someone else or by root, overwrote the link's target. Now each file is
  written to a new name made by `mktemp` and renamed into place (`READY` too); an existing `cert.pem`,
  `chain.pem`, `privkey.pem`, `fullchain.pem` or `READY` that is a link or not a plain file is refused; and a
  `--dest` that other users can write to is refused unless it is sticky (the upload folders in the guide are,
  mode 3770). The install wrapper, which reads the upload folder as root, already refused links and was not
  affected.

### Tests
- `tests/sort.sh`: a link planted as `READY`, a folder named `cert.pem`, a group-writable folder that is not
  sticky, the sticky upload-folder mode, and no temporary files left behind (73 checks).

## 2.4.0

From a customer installation (BIG-IP 17.5.1 on an F5OS rSeries tenant, a profile named after the date it was
made, a server-ssl profile on the same certificate, and certificate files under their CA's names), and the
helper commands written by hand during it, now part of the tool.

### New
- **Server-ssl profiles.** `server_profile = NAME` (repeatable, `/Partition/NAME` allowed) in a `[deploy:]`
  section gives a server-ssl profile the same certificate. It is switched in the **same transaction** as the
  client-ssl profiles, and is part of the backup, `--check`, the checks after the change, the automatic and the
  manual rollback, and the restore script. A server-ssl profile with no certificate or key of its own, or with
  a key passphrase, is refused before anything changes. `--list` and `--dry-run` show it. The configuration
  refuses a name listed both as `profile` and `server_profile`, and the same server-ssl profile in two
  deployments for one BIG-IP.
- **`--rename-profile OLD --to NEW --f5 NAME`**: copies a client-ssl or server-ssl profile with every setting
  (`tmsh load sys config merge`, checked with `verify` first), moves **every** virtual server from the old
  profile to the new one in **one** transaction, saves, reads it all back, and keeps the old profile (unused).
  Before changing anything it saves the old profile, the list of virtual servers and an **undo script** on the
  BIG-IP (`<backup_dir_remote>/_profile-renames/<time>/`) and copies them here. `--dry-run` shows the copy
  (passphrases hidden) and the transaction. It refuses a standby unit, an iApp-owned profile and an existing
  new name (`--force` uses an existing one of the same kind as it is), stops without a change if the virtual
  servers using the profile changed since they were read (and removes its copy if the move fails), and warns
  about child profiles (`defaults-from`) and iRules that mention the old name. Afterwards it prints the
  configuration lines to change, the config-sync command, the undo command and how to delete the old profile.
- **`f5-cert-sort.sh`**: turns the files a CA or a colleague sends, under any names, into `cert.pem`,
  `chain.pem` and `privkey.pem` in `~/f5-cert-push/certs/incoming/<name>/` (or `--dest`). It reads PEM (also
  CRLF), DER, bundles, PKCS#7 (PEM or DER) and PKCS#12 (password asked on the terminal, `-legacy` retried),
  picks the certificate that matches the key, builds the chain by issuer and signature, leaves the root out,
  and checks the result; it writes nothing if there is no key, the key does not match, an intermediate is
  missing, the key is encrypted or the certificate has expired. `--replace` keeps the old files in
  `~/f5-cert-push/certs/previous/<name>-<time>/`; `--ready` creates `READY` for an `f5-cert-install.sh`
  upload folder; `--dry-run`, `--include-root`, `--allow-no-chain`. Files 0600, new folders 0700.

### Changed
- **`--discover`** also lists the server-ssl profiles that have a certificate of their own, with their virtual
  servers, says how many have none, and counts server-ssl use in "certificates not used by any profile".
- **`--discover --write-config`** drafts one deployment per **certificate** (profiles that share one are
  grouped; server-ssl profiles become `server_profile =` lines), names the `[cert:]` section and its
  `object_prefix` after the first profile, writes the file paths as `certs/incoming/<name>/` next to the draft,
  and writes at most three active `verify` lines (the rest as comments). Its header and closing message say to
  rename the draft to the configuration file: a draft under its own name is never read.
- `verify_from` can be set once in `[defaults]`.
- Device-group sync status is also read when `field-fmt` quotes it, or from the plain `show cm sync-status`
  listing, so a group is less often shown as "(status unknown)".
- `f5-cert-install.sh` and the lab scripts: version 2.4.0 only.

### Documentation
- User guide: `f5-cert-sort.sh` (5.2), copying an existing certificate off the BIG-IP, `server_profile`, the
  draft-to-configuration step, renaming a date-named profile (6.1); paths under `certs/incoming/`.
- Configuration reference: `server_profile` and a "Server-ssl profiles" section; `verify_from` in `[defaults]`.
- Operations guide: renaming a profile and undoing it, the `_profile-renames` folder; troubleshooting rows for
  a server-ssl profile without a certificate, server settings put in `/etc/ssh/ssh_config` instead of
  `sshd_config`, and a "(status unknown)" device group; where the BIG-IP's sshd configuration really is.
- Setup guide: `sshd_config` versus `ssh_config` (and desktop distributions with no SSH server), debugging a
  refused key on the BIG-IP (`/var/log/secure`, a debug sshd), F5OS tenants; `f5-cert-sort.sh` installed with
  the tool. Manual-upload guide: sorting files before upload, or into the folder with `--ready`.
- Testing: the new `tests/sort.sh` suite and the `regress.sh` cases `i1`-`i12`.

### Tests
- **`tests/sim.sh`: the BIG-IP suite against an emulated BIG-IP.** `tests/sim/fake-tmsh.py` models the parts of
  a BIG-IP the tool and `tests/f5.sh` use (profiles, virtual servers, certificate objects and their file store,
  transactions, config merge, device groups, config-sync, failover, and `s_client` to a virtual server), with
  the BIG-IP's own refusals; an `ssh` stand-in runs the commands "on the BIG-IP" locally. Every scenario that
  passed on the lab pair passes against it (s16, SSH trust, is skipped). No device, network or root needed.
- `tests/f5.sh`: new scenarios s24 (server-ssl deploy, check, rollback, refusals), s25 and s26
  (`--rename-profile` of a client-ssl and a server-ssl profile, dry run, undo script, refusals), s27
  (discovery and draft with server-ssl) and p10 (server-ssl and rename on a pair); `F5_TEST_SKIP`; server-ssl
  profiles removed by its cleanup; p1 checks the suite's own virtual server instead of one of the lab's.
- Results: the full BIG-IP suite passed on the lab pair (484 checks, s1-s27 and p1-p10), and every suite
  without a BIG-IP passed; see the testing guide.

### Known issue
- On 17.5.1, `--discover` was seen to show a device group as "(status unknown)" while the pair was
  disconnected. The parsing is more tolerant now, but the cause is not confirmed; the safety checks are not
  affected (a deployment still refuses to sync a group that does not report In Sync).

## 2.3.1

From running the complete lab as written on 2.3.0, and a second adversarial review of the scripts and the
documentation.

### Tool
- **The commands it prints can be copied and run as they are.** "done; rollback with: ...", the restore
  commands in a failure message and the `--write-config` hint used to start with `f5-cert-push` (not a command
  anyone has) and a relative `--config` path. They now give the script's absolute path and the configuration's
  absolute path, shell-quoted, so the rollback command works from any folder and from cron mail. "Try: ...
  --help" likewise.

### Lab
- `build-lab.sh`: if a build stops after it has started changing the BIG-IPs (an SSH failure, a full disk),
  it now says how to remove what it made (`./lab/remove-lab.sh --host ... --peer ...`). Before, the lab
  directory with `lab-env.sh` did not exist yet, so `--cleanup` could not find the BIG-IPs by itself.
- `LAB.md` warns that `remove-lab.sh` removes **everything** named `lab-*`, whoever made it, so the lab must not
  be used on a BIG-IP with objects of your own named like that (`build-lab.sh` refuses to start on one);
  explains the standby's "N lab configuration item(s)" line in the removal list and the several lines
  `ssh-keygen -R` reports.
- `build-lab.sh` code tidy-ups (`printf` formats), no change in behaviour.

### Documentation
- **README: the certbot hook example had a comment line above `#!/usr/bin/env bash`**, so the copied file had no
  valid interpreter line. The `#!` line is now first.
- **Operations guide 3.2: the cron example used a `\` line continuation, which cron does not support** (the
  job would never run). It is now one line.
- User, Setup and Operations guides: compare the BIG-IP's host key fingerprint **before** typing the root
  password over SSH the first time (the first SSH login is where the password could go to an impostor).
- Manual-upload guide, section 5: full paths for the rollback commands.
- `f5-cert-install.sh --help`: the "trust boundary" paragraph no longer splits the numbered "how it works" list.

## 2.3.0

The first release for customers. `f5-cert-push.sh` and `f5-cert-install.sh` behave exactly as in 2.2.4 (only
their version, help text and header comment changed); this release is a full review of the documentation and
the lab, for correctness and for readers new to F5 and Linux.

### Documentation
- **README: a title block and a "System requirements" section**: the tested and expected-to-work Linux
  distributions, bash and OpenSSL versions, BIG-IP versions and platforms, the root/bash access it needs (not
  Appliance Mode), device state and the supported HA setups. The Setup and User guides link to it.
- **Host keys are checked before they are trusted.** The User guide (section 4), Setup guide (5.3) and
  Operations guide (1.3) used to append the BIG-IP's host key to `known_hosts` and only then compare its
  fingerprint; they now fetch it to a file, compare, and add it only if it matches.
- `MANUAL-UPLOAD.md`: `sftp put /dev/null READY` fails with OpenSSH's sftp (it refuses a non-regular file);
  the operator now uploads an empty local `READY` file. The example account is `certop`, as in the Setup guide.
- Error messages quoted in the User guide and Operations guide now match the tool's real wording.
- The User guide copies the example configuration from the download folder (it pointed at `/path/to/`).
- The "known limitations" and "what the suites do not cover" lists no longer say that only a standalone
  BIG-IP was tested (the HA pair, the standby and a failover have been tested since 2.2.0); they now name what
  is untested: other BIG-IP versions and platforms, auto-sync groups, other host distributions.
- `examples/manual-upload/f5-cert-push.conf` lists both units of its HA pair in each deployment.
- Lab guide: a "Words used in this guide" glossary (active/standby, device group, config-sync, virtual server,
  client-ssl profile, host key, ...); every step says what its commands do and what to expect; a note that
  everything from section 3 on runs on the Linux machine, in a terminal where `lab-env.sh` was loaded.
- Smaller fixes: the service name to reload sshd on Debian/Ubuntu, cron log locations, the `sync = no` and
  "two BIG-IPs" recipes, "halfway", and the `--write-config` description in the README.
- Since 2.2.4 (on main): how to pick up virtual servers and profiles added on the BIG-IP later
  (`OPERATIONS.md`, section 2, "When the BIG-IP changes"; a pointer in `USER-GUIDE.md` section 6; the lab's
  section 7 runs the draft a second time), and `source ~/f5-cert-push-lab/lab-env.sh` in place of `. FILE`.

### Lab
- `lab-env.sh` also sets `R`, the folder of received certificates, so the guide's commands work in a new
  terminal after `source`; the guide no longer sets it by hand.
- `build-lab.sh` names the full path (`./lab/remove-lab.sh`) when it finds lab items left on a BIG-IP.

### Tool
- `--help` shows `--config FILE` as optional (it defaults to `./f5-cert-push.conf`, then `/etc/f5-cert-push.conf`).

## 2.2.4

`f5-cert-push.sh` and `f5-cert-install.sh` are unchanged apart from the version; this release is the lab scripts.

- `lab/build-lab.sh` checks for an existing lab directory (and the tool's key) **before** asking for the
  addresses. It says what is there (when and for which BIG-IP it was built, or that the build stopped half way,
  its contents and size) and how to remove it, and offers to replace it: a directory build-lab.sh made is
  deleted only once the new build is confirmed; any other is never deleted; with `--yes` it is not replaced.
- `lab/remove-lab.sh` also removes the directory of a build that stopped half way (no `lab-info.txt` yet, but
  the lab CA in `pki/`); any other directory of that name is left alone, with a warning.

## 2.2.3

`f5-cert-push.sh` and `f5-cert-install.sh` are unchanged apart from the version; this release is the lab and
the documentation.

### Lab
- **`lab/build-lab.sh` sets up the tool's SSH access.** Run without options, it asks for the management IPs of
  the active and the standby unit, shows both host key fingerprints and pins them in `~/.ssh/known_hosts` only
  once you confirm them (or they match `--host-fp`; required with `--yes`), and only then logs in to each unit.
  It creates the tool's key `~/.ssh/f5_push_ecdsa` (or reuses the lab's), authorises it for root on every unit
  and tests a login with it. `--peer` and `--tool-key` give the same non-interactively.
  It writes `lab-env.sh` (`A`, `B`, `VS1`-`VS3`) so the guide's commands need no typed addresses.
- **`lab/remove-lab.sh --cleanup`** (also the default with no options) removes the lab `lab-env.sh` describes:
  its BIG-IPs, the local lab directory and the tool's lab key, after one confirmation naming both units. The
  other unit of a pair is now found from the device group (members' management IPs), so a forgotten `--peer`
  no longer leaves the lab SSH key on the standby.
- `docs/LAB.md`: section 0 downloads the release; section 1 is the build (SSH included); section 2 explains the
  SSH steps and where each runs; a network diagram with documentation-range example addresses.

## 2.2.2

### Hands-on lab
- **`docs/LAB.md`**: a first-time walkthrough on a lab BIG-IP or HA pair, from an empty account to renewed
  certificates: build the lab, create the tool's SSH key, save certificate files received from a CA (including a
  PFX), discover, draft and edit the configuration, validate, check, deploy, bad certificates, rollback, an
  out-of-sync pair, a failover, and removing it all.
- **`lab/build-lab.sh`** builds the lab from any Linux machine with root SSH to the BIG-IP: a throwaway CA, three
  virtual servers with three client-ssl profiles (one holding an RSA and an ECDSA certificate), two unused
  certificates, synchronised to the peer; the renewed certificates for the trainee as a CA would send them.
  It refuses a BIG-IP that is not active, not loaded, already has lab items, or (pair) is not In Sync.
- **`lab/remove-lab.sh`** removes every lab item at any point of the lab: lab virtual servers, profiles,
  certificates and keys (including every version the tool installed), backup sets on every unit, the lab SSH
  key, optionally stale staging directories and a lock, and the local lab directory; it finds the active unit
  after a failover, reports anything outside the lab that uses a lab item, and synchronises only a group that
  was In Sync before. `--dry-run` shows what it would remove.

### Fixes found while preparing the lab
- **Dual RSA + ECDSA profiles:** the endpoint check after a deployment now asks for the key type being deployed.
  A plain probe gets the RSA certificate from a virtual server that serves both, so deploying the ECDSA entry
  failed its check and was rolled back.
- **`--discover`** lists the certificates no client-ssl profile uses, and profile entries with long names (the
  web UI names entries `<key>_<cert>_0`; these were skipped).
- **`--validate`** without a selector no longer fails on a certificate used only by disabled deployments (a
  draft's placeholder paths); it says it did not check it.

## 2.2.1

Fixes for every finding of the fourth independent review (of 2.2.0; `G1`-`G7`, summarised in `REVIEW.md`
section 7d). Each has a regression test in `tests/regress.sh` that fails against 2.2.0 and passes now.

- **Pre-change check (G1).** The device group is read afresh just before the backup, and must be In Sync
  **and** show the same last commit on every member; "In Sync" with differing commits is refused.
- **Proof of the sync (G2).** The tool records its own unit's last commit before changing anything. After the
  sync it accepts only a **newer** commit, identical on every member; the unchanged pre-change state can no
  longer pass as proof. With no recorded commit it never claims success.
- **Unknown sync outcome (G3).** If the config-sync step does not report its outcome and the group never shows
  the new commit, the run is `CRITICAL` (exit 5) and keeps the BIG-IP lock, as for any unresolved step (it was
  `SYNC_FAILED` and released the lock). The same applies to the re-sync after a recovery and after `--rollback`.
- **`--write-config` (G4)** writes to a new private file and hard-links it to the requested name, which fails if
  anything (a file or a symlink planted while discovery ran) is there; it never writes through a link.
- **Draft coverage (G5).** A deployment for one entry of a profile (`profile = site:rsa`) no longer hides the
  profile's other entries from the draft.
- **Draft verify lines (G6)** use the certificate's CN as the SNI name only when it is a host name; a CN with
  spaces no longer makes the draft invalid.
- **Documentation (G7):** the README and OPERATIONS limitations no longer say HA sync is manual.
- `--discover`: a unit in several sync-failover groups is no longer paired by guesswork; it is flagged (set
  `sync_group`) and drafted on its own. `--rollback` re-syncs only if the group's members differ.

## 2.2.0

### HA pairs: config-sync, with verification
- After a deployment to the **active** unit, the tool now **synchronises its device group** and waits until
  every member reports **In Sync with the same last commit**: proof that the peers loaded this unit's
  configuration, not just a status line. `sync = auto` (the default) picks the one sync-failover device group
  the unit shares with another device; `sync_group = NAME` (in `[f5:]`) names it, and `sync = no` turns this
  off. `sync_timeout` (default 120 s) bounds the wait. A group with auto-sync is not synced again, only waited on.
- **Refuses to start unless the group is already In Sync.** A config-sync copies the unit's whole
  configuration, so syncing on top of someone else's pending change would publish it too. A pair showing
  `Changes Pending` (or anything but In Sync) stops the deployment before the backup, with the reason.
- **List both units** of a pair in a deployment (`f5 = dc1-a, dc1-b`). Whichever is active is deployed to and
  synchronised; the standby is not changed directly, and is checked **after** the sync (read-only): it must
  now serve the new certificate. A failover between runs needs no configuration change. A standby listed
  first waits for its active unit's job.
- New results: `IN_SYNC` (standby has the new certificate), `NOT_SYNCED` (it does not), `SKIPPED` (its active
  unit's deployment did not complete), `STANDBY` (no active unit of its group was in the run),
  `SYNC_FAILED` (deployed and verified on the active unit, but the sync did not complete: exit 1, with the
  command to run).
- A failed deployment that was rolled back (or an interrupted one) re-synchronises the group if it was In Sync
  before, so the next run is not refused. Not after `CRITICAL`: an unknown state is never copied to the peers.
- `--rollback` synchronises the group after a verified restore, if it was In Sync before; a standby listed in
  the rollback is skipped (it receives the rollback by the sync).
- `--check` also compares a standby unit (read-only).

### Discovery and a draft configuration
- `--discover` now shows, for each BIG-IP (`--f5 NAME`, repeatable; default: every one in the configuration):
  the device, its failover state, **its device groups with type, members, auto-sync and sync status**, and
  every client-ssl profile entry with its **certificate (CN, expiry), chain and key, and the virtual servers
  that use it**. Profiles on the default certificate are summarised on one line.
- `--discover --write-config FILE` writes your configuration **plus suggested `[cert:]` and `[deploy:]`
  sections** for every profile entry that no deployment covers yet: one deployment per certificate and per
  pair (both units listed), entries named where a profile has several, `verify` lines from the virtual
  servers that use the profile, and certificate paths to fill in. The suggested deployments are
  `enabled = no` until you review them. It never overwrites a file.

### Other
- New dependency on the host: `paste` (coreutils).
- **(config)** `sync = auto` is the default: a deployment to a unit in a sync-failover group now synchronises
  the group, and refuses to start if the group is not In Sync. Set `sync = no` to keep the old behaviour.
  Standalone units are unaffected.

## 2.1.2

Fixes for every finding of the third independent review (of 2.1.1; `F1`-`F5`, report summarised in `REVIEW.md`
section 7c). Each has a regression test in `tests/regress.sh` that fails against 2.1.1 and passes now.

- **Upload wrapper store (F2).** The `.push-pending` marker is now written like `FAILED`: a new private file
  renamed into place, so a link planted at that name is replaced, never followed (2.1.1 checked `.lock` but
  still wrote through `.push-pending`). And before using the store, the wrapper now checks **everything already
  in it**: each entry must be owned by root, not writable by group or others, a directory, a regular file with a
  single link, or a `NAME/current` link into `releases/`. Anything else (what another account could have left
  while the store was writable) makes the wrapper refuse to run and name the entry. **(config)** see below.
- **Unknown install outcome (F1).** When an install step never reports its outcome, its staging directory on the
  BIG-IP is now left in place (the install may still be reading it); 2.1.1 kept the lock but deleted the stage.
  The next run that stages on that BIG-IP removes staging directories older than two hours, as before.
- **Unknown pruning outcome (F3).** If pruning old backups or old certificate objects on the BIG-IP never reports
  its outcome, the deployment (already verified) is reported `CRITICAL` (exit 5) and the BIG-IP lock is kept,
  because the pruning may still be running; the object pruning is not started after an unknown backup pruning.
  In 2.1.1 this was only a warning, the run reported `UPDATED` and released the lock.
- **Reading the certificate files (F4).** Each configured file is opened once: the type check, the 1 MiB limit
  and the copy all apply to that one open file (2.1.1 measured the path, then opened it again to copy).
- **Refusal messages (F5)** from the upload wrapper's directory checks name the directory that is unsafe again
  (the name was lost in a subshell and printed blank).
- Tests: the regression suite's BIG-IP stand-in now also moves the tool's `/var/tmp` scratch paths, so the B4 case
  no longer depends on `/var/tmp` being writable.
- **(config)** An existing store that holds anything the wrapper did not make (for example files owned by
  another account, a group-writable directory, or an extra symlink) is now refused with the name of the entry.
  Stores set up as documented and only written by the wrapper are unaffected; so is repointing `NAME/current`
  by hand (`ln -sfn releases/TS NAME/current`, as root).

## 2.1.1

Fixes for every finding of the second independent review (of 2.1.0; `B1`-`B10`, report summarised in
`REVIEW.md` section 7b). Each has a regression test in `tests/regress.sh` built from the reviewer's own
demonstration, inverted to require the safe outcome; the reviewer's demonstrations no longer show any of them.

- **Tracked steps (B1, B2).** A step's reply now ends with `STEPEND|<step id>|<status>`, where the id is random
  per call and the line must be the last one: a step's own output, or a truncated reply, can no longer pass for
  it. Every step **claims** its id on the BIG-IP before it runs; when its reply is lost, the tool claims the id
  itself if the step has not, which cancels it for good. "The step did not run" is now a fact on the device,
  not an inference from two empty answers.
- **Lock serialisation (B3).** Every operation on the BIG-IP lock (take, take over, renew, release, the fence
  check and claim of a step, reading a step's result) runs under one kernel lock on the BIG-IP (`flock` on
  `/var/run/f5-cert-push.guard`). A take-over can no longer interleave with a renewal, and the lock path is never
  briefly empty. The rename-and-put-back take-over is gone.
- **Whole-bundle comparison (B4).** Backups, rollback verification and the fixed-name objects compare **every**
  certificate in a chain or fullchain, in order (read from the BIG-IP's stored file), not just the first; a
  backed-up bundle with any certificate that does not parse is refused.
- **Upload wrapper store (B5).** The store directory must not be writable by anyone else at all (a sticky
  world-writable store was accepted), and its `.lock` must be a regular file owned by the account running it;
  otherwise the wrapper refuses to run. (config: see below)
- **Upload copy (B6).** Each upload is opened once and the **opened** file is checked (through
  `/proc/self/fd`): same file as checked, regular, exactly one link. A swap for a hard link, a link or a FIFO
  between the check and the open is refused.
- **2.0.0 backup sets (B7).** A 2.0.0 restore script is only run if it is byte-for-byte what 2.0.0 generates for
  the contents it lists; an edited one is refused. (A genuine 2.0.0 set is in `tests/fixtures/` for this.)
- **Exit code after a signal (B8)** is the most severe result of the whole run, as without a signal; 130 only if
  nothing worse happened.
- **Unknown install outcome (B9).** An install step that never reported its outcome is `CRITICAL`, keeps the
  BIG-IP lock and deletes nothing (it was a plain failure that released the lock and removed objects the
  still-running install might be creating). Any removal whose outcome is unknown keeps the lock too.
- **Local lock (B10).** A local lock whose owner cannot be recorded is not taken; locks are only removed by the
  process recorded in them.
- New dependency: `cmp` (diffutils) on the host running the tool; `flock` on the BIG-IP (present on BIG-IP 17.1).
- **(config)** An upload-wrapper store (`--store`, default `/etc/f5-certs`) that is group- or world-writable is
  now refused. The documented `install -d -m 700` setup is unaffected.

## 2.1.0

Fixes for every finding of the adversarial review of 2.0.0 (R1-R13 and the additional observations). Each
finding has a regression test in `tests/regress.sh`; `REVIEW.md` section 7 maps findings to fixes and tests.
Configuration files from 2.0.0 work unchanged, except for the two new checks marked **(config)** below.
Backup sets written by 2.0.0 can still be restored with `--rollback`.

### Upload wrapper (`f5-cert-install.sh`): trust boundary (R1, R2, R3)
- Root never acts through a path an uploader can redirect:
  - `FAILED` is written to a new private file and renamed into place (a planted symlink is replaced, never
    followed);
  - uploads are removed with `unlink` and no longer overwritten in place (`shred` on an uploader-controlled
    path could be redirected by a swapped-in symlink);
  - upload files with more than one link (hard links) are refused.
- The wrapper refuses to run unless the upload directory and every directory above it can only be changed by
  root, and skips an upload folder that is not root-owned and sticky. **Upload folders must now be mode
  `3770` (root:GROUP, sticky)**, and `incoming` itself `0750` (see `docs/MANUAL-UPLOAD.md`). (config)
- `chmod` of an installed release no longer relies on a glob (which `set -f` disabled).

### Truthful outcomes and recovery (R4, R5, R6, R7, R9)
- Every step that changes the BIG-IP now runs **tracked**: it checks the lock first (fencing), keeps running
  if the connection drops, and records its output and exit status on the BIG-IP. A lost reply is answered by
  reading that record back; an outcome that still cannot be established is treated as changed and reported
  `CRITICAL`. (R4)
- A reported transaction failure is confirmed by re-reading the profiles before the BIG-IP is called
  unchanged. (R4)
- Rollback is verified on the device against the backup's inventory: every profile entry must exist exactly
  once with exactly its old certificate, chain and key; every backed-up object must hold the backed-up
  certificate (fingerprint) or key (public-key hash); objects that did not exist before must not exist. The
  same verification is used by `--rollback`. (R5)
- The exit status of every `tmsh` command that changes something is checked, in the tool and in the generated
  restore script; a failed `tmsh save sys config` now fails the restore script. (R6)
- Signals: while a step is running on the BIG-IP a signal is deferred until it finishes; after a change the job
  is rolled back and verified (exit 3, or 5) instead of exiting 130 with an unverified certificate live. (R7)
- A failed or partial fixed-name refresh is a failed deployment and is rolled back (it was `UPDATED`, exit 0).
  The fixed-name objects are read back after every overwrite (certificate, chain, fullchain, key). (R9)
- After `CRITICAL`, the BIG-IP lock is left in place until it expires or an administrator removes it.

### Locking (R8)
- The BIG-IP lock is a lease: renewed at every step, taken over only when it has not been renewed for
  `remote_lock_stale_minutes`, with atomic take-over and release (rename, then check the owner). Every change
  is fenced: it runs only if its run still holds the lock.
- **`remote_lock_stale_minutes` must be at least `(2 x remote_timeout + 300)` seconds** (rounded up to
  minutes); a shorter value is a configuration error. (config)
- The local lock's stale take-over is atomic too.

### Backups (R10, R13)
- Each backup set now has an `INVENTORY`. What the set must contain is worked out locally from the plan, and
  the set is refused unless it matches exactly, every file is present and parses, and `SHA256SUMS` (strictly
  parsed) covers **every** file, including the restore script, the inventory and the manifest.
- The restore script refuses to run (exit 10, nothing changed) if `SHA256SUMS` is missing or does not match.
- Fixed-name objects that did not exist before a run are recorded as absent and removed by the restore.
- `--rollback` no longer needs the certificate being undone (it failed when the local files were missing or
  invalid): it copies the set from the BIG-IP, checks it, restores, and verifies. (R13)

### Inputs and targets (R11, R12)
- A `fullchain` given together with `cert`/`chain` must match them exactly, and the fullchain object is always
  built from the validated certificate and chain. (R11)
- Overlapping deployments are detected by what the names mean on the device: BIG-IPs by host and port, profiles
  fully qualified with their partition, and a profile without an entry overlapping every entry. (R12)

### Other
- Multi-line messages mark their continuation lines (`    | `) so remote text cannot forge a log record.
- Only the objects a run asked to create are ever deleted again; a reply cannot add others.
- `--discover` skips (and counts) names in unexpected forms; `--list-backups` exits 1 if a listing failed;
  `--rollback` reports a lock held by another run as exit 6 and other lock errors as exit 1.
- `lock_dir` is accepted in `[f5:]` sections, as documented.
- `f5_get` no longer lets `ssh` read the caller's standard input.
- Tests: `tests/regress.sh` (regressions for every finding, including a real-permission uploader check when run
  as root); `tests/f5.sh` adds s21 (reply lost after the switch committed) and s22 (lock taken over mid-run)
  and s23 (SIGTERM during the switch: rolled back, exit 3), and requires the previous certificate after an
  interruption (s12). Results are in `docs/TESTING.md`, "Results for 2.1.0".

## 2.0.0

A rewrite for multi-device, multi-certificate use. Not backwards compatible with 1.x: the shell-sourced
`*.conf` of the earlier script is replaced by the INI format described in `docs/CONFIGURATION.md`.

### Added
- Configuration file with `[defaults]`, `[f5:NAME]`, `[cert:NAME]` and `[deploy:NAME]` sections:
  many BIG-IPs, many certificates, many deployments, environments (`env`), per-section overrides.
- Selection by `--deploy`, `--env`, `--f5`, `--lineage` (certbot) and `--all`; no accidental fleet run.
- Several profiles per deployment, updated in **one tmsh transaction**; entry-level updates
  (`profile = NAME:ENTRY`) that leave other entries untouched, so dual RSA+ECDSA profiles work.
- Profiles in other partitions (`/Partition/NAME`) and a per-BIG-IP `partition`.
- Optional chain; a `fullchain` + key can be given alone and is split automatically.
- `--check` (exit 4 when out of date), `--dry-run`, `--validate`, `--list`, `--discover`,
  `--list-backups`, `--rollback --set TS`.
- Automatic rollback when verification fails; exit code 3; `CRITICAL` (exit 5) if the rollback fails.
- Verification endpoints, probed from the BIG-IP or from the local host, with SNI support.
- Backups on the BIG-IP and locally with SHA-256 checksums; a **self-verifying restore script** that also
  reinstalls objects that were pruned or deleted.
- Retention (`keep`) for backup sets and for certificate versions.
- Locking on this host **and on the BIG-IP**, so different hosts cannot interleave.
- Refusal to act on a BIG-IP whose configuration is not fully loaded, or which is standby.
- Distinct exit codes; a summary table; optional log file.
- `f5-cert-install.sh` for manually uploaded certificates: `READY`-marker uploads, validation and rejection
  with a `FAILED` explanation, symlink refusal, atomic release switch, retention, push retry, `--status`.
- Offline test suites (236 + 154 assertions) and a BIG-IP integration suite (20 scenarios).

### Security
- The configuration is parsed, never sourced; every value is validated against a strict character set.
- Names read back from the BIG-IP are validated before use.
- Chain verification is skipped (warn) or refused (`chain_check = fail`) on OpenSSL older than 1.1.0, whose
  `verify -partial_chain` is unreliable.
- Private keys only touch a private tmpfs scratch directory, a private staging directory on the BIG-IP
  (`mktemp -d`, removed on exit and on signals) and mode-0600 backups.
- Host keys are verified by default; public-key authentication only; no forwarding.
- No pathname expansion (`set -f`); no `eval`; arguments to remote scripts are individually shell-quoted.

### Changed
- Object and backup timestamps are **UTC**. (If you have 1.x objects named in local time, their order relative to
  new names depends on your offset from UTC; they age out under `keep` like any other.)
- Object names are versioned (`<prefix>-cert-<time>.pem`) and profiles are repointed atomically; the
  fixed-name objects are optional (`fixed_names = yes`, or when no profile is listed).
- Fingerprints and expiry are read from the BIG-IP with tmsh rather than by reading the filestore.

## 1.x

Single-host shell script with a sourced configuration and one certificate. Superseded by 2.0.0.
