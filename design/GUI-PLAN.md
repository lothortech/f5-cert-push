# Web GUI for f5-cert-push: plan (draft 2)

Status: **draft for discussion**. Nothing here is built. It is not part of the published guides.

## 1. Goal

Make configuring and using f5-cert-push easier, with a web page instead of a command line:

- on the machine that has the scripts, at `https://127.0.0.1:9446` (or `http://`, see 5.2);
- optionally from another machine (Windows, Linux, anything with a browser) through the server's IP and port;
- including setting up the SSH key and getting it onto the BIG-IPs, and editing the configuration safely.

A later phase ports the tool and the GUI to Windows (section 11).

## 2. Decisions so far

| Question | Decision |
|---|---|
| Login | **Always required, everywhere, including on the machine itself. There is no setting to turn it off.** The first account is created at install, in the console (5.1) |
| Passwords | Strong ones enforced (5.3). Changed or reset from the command line with `sudo` as well as in the GUI |
| Accounts | Several. The first is the **manager**; the manager can grant **admin**, and admins add and remove accounts. A read-only **viewer** role exists, and it also has a password (5.4) |
| Remote access | Off until enabled. Source IP/network limit (required when on), HTTPS, the same logins. No SSO yet |
| Port | **9446** by default; changeable in Settings or on the command line |
| Reverse proxy | Allowed, but not set up by default; off until the manager names the proxy (5.5) |
| Failure notifications | **In the first version** (12.11): an always-on list in the GUI (on by default); webhook, email and syslog are optional and off until switched on; they cover failures from cron and certbot runs too |
| Read-only status page for the upload server | Later |
| Edit the configuration | Yes, with a readable form view; every save is backed up and the **2 previous versions** are kept; saves within 10 minutes of each other count as one editing session (6) |
| Where it runs first | On the machine that has the scripts |
| Transport to the BIG-IP | **SSH, as now** (section 4) |
| SSH key help | Create the key, then **either** instructions to paste **or** "do it for me": the BIG-IP's root password is typed at the **server's console**, never in the browser; test it; pin the host key (7) |

## 3. Architecture

```
 browser (this machine, or remote)
        |  HTTPS (loopback or remote) + login + anti-forgery token
        v
 f5-cert-push-gui   (one Go program: web server + embedded pages)
        |  runs a FIXED list of commands, never free text
        v
 f5-cert-push.sh --json ...      (the existing, tested tool)
        |  SSH, key only
        v
 BIG-IP(s)
```

- **The GUI does not reimplement the tool.** Backups, the single transaction, verification, rollback, HA sync and
  locking stay in `f5-cert-push.sh`, exactly as tested. The GUI builds a command line from a form, runs it, and
  shows the result.
- **Fixed actions only.** Each button maps to one exact command (`--validate`, `--discover`, `--check`,
  `--dry-run`, `--deploy NAME`, `--rename-profile`, `--list-backups`, `--rollback --set TS`). Names are checked
  against the configuration before they reach a command line. No shell, no arbitrary arguments.
- **Live output.** A run streams its output to the page as it happens (server-sent events) and then shows the
  summary and exit code. The tool's own lock stops two runs against one BIG-IP; the GUI also allows one run at a
  time per BIG-IP and shows who started it.
- **Deploy is always three steps:** `--dry-run` shown in full, an explicit confirm, then the run; the rollback
  command is shown with the result.
- **Machine-readable output first.** A new `--json` option on the tool (no behaviour change) for `--list`,
  `--validate`, `--check`, `--discover`, `--list-backups` and the run summary. Useful on its own for monitoring.
  This touches the tested tool, so the full BIG-IP suite is rerun on the lab pair before it is released. The tool
  also writes a small **result record for every run** (the deployment, the exit code, the time, whether the GUI,
  cron or certbot started it), so the GUI and its notifications see failures from automatic runs too.
- **Language: Go.** One file to install, no runtime, TLS built in, an SSH library of its own, and the same code
  builds for Windows (section 11). Pages are server-rendered with a little JavaScript; no Node build chain.

## 4. SSH or the BIG-IP's REST API (iControl REST)?

**Keep SSH.** REST is a reasonable transport, but it is not better for this tool.

| | SSH (now) | REST API |
|---|---|---|
| Safety design | Built on it: 26 small scripts run on the BIG-IP, tmsh transactions, checksummed staging in `/shared`, a lock on the BIG-IP, a self-verifying restore script | Would be rewritten and re-proved: file upload (chunked), install, transaction, lock and restore steps all differ |
| Tests | 484-check suite on a real pair, plus the emulator | New emulator and a new full test pass |
| BIG-IP access | Root shell with bash; **not** Appliance Mode | A role-based account, no root; **works with Appliance Mode** |
| Version differences | Seen once (the 17.5.1 sync-status format) | Likely more, across versions |
| Windows | Go has its own SSH library; Windows 10/11 also ship an OpenSSH client | Native |

REST would help one real case: a BIG-IP in Appliance Mode, or a security policy that forbids a root SSH key. If
that need appears, add REST as a second, optional transport **after** the GUI, behind the same actions and the
same tests. The SSH-key help in the GUI is only needed for SSH.

## 5. Access and security

Whatever runs this holds a key that is **root on every BIG-IP**. Reaching the GUI is therefore close to root on
the F5s, and the design treats it that way: no unauthenticated page exists, not even a first-run page.

### 5.1 The first account (at install, in the console)

The program will not serve anything until an account exists. The account is created **on the server's console**,
never through the web:

```bash
sudo f5-cert-push-gui init          # asks for a username and a password (twice, hidden), creates the manager
```

The installer runs this as its last step. There is no "first visitor claims the server" page, so nobody on the
network, and no other user on the machine, can take it over before you do.

### 5.2 Every request, local or remote

- **Login for everyone.** Sessions expire (30 minutes idle, 12 hours at most; both changeable). Cookies are
  `Secure`, `HttpOnly` and `SameSite=Strict`. Every change request needs an anti-forgery token.
- **`Host` and `Origin` are checked** on every request and anything that is not this server is rejected, so a web
  page open in your own browser cannot drive it (cross-site requests, DNS rebinding).
- **HTTPS everywhere.** The GUI makes a self-signed certificate on first start and shows its fingerprint to
  compare on first visit, or you give it your own. Plain HTTP is available on loopback only, as an option, for
  tools that cannot trust the certificate; it still needs the login.
- **Rate limiting and lockout** per account and per source address (growing delays after repeated failures).
- **Audit log** of who, from where, what, when and the result, written by the program and not editable from the
  GUI. Secrets are never written to logs.
- Private keys uploaded for a certificate only travel over HTTPS and are written 0600.

### 5.3 Passwords

- The **username** may use any characters (letters, digits, spaces, symbols, non-English).
- The **password** must be at least 14 characters, any characters allowed (spaces and symbols included, so a
  passphrase works), must not be on a list of commonly used or breached passwords, and must not contain the
  username. There are no "one capital, one digit" rules; length and the block list matter more. Pasting is allowed
  (password managers). A "suggest a passphrase" button makes a random one.
- Stored only as a salted, slow **argon2id** hash.
- **Changing it:** in the GUI (own password), or on the server:

  ```bash
  sudo f5-cert-push-gui passwd NAME        # set a new password for an account, hidden prompt
  sudo f5-cert-push-gui user list          # accounts, roles, locked or not
  sudo f5-cert-push-gui user add|remove|unlock NAME
  sudo f5-cert-push-gui user role NAME manager|admin|user
  ```

  Root on the server can always reset the manager's password, so a forgotten password is never a lockout.

### 5.4 Accounts and roles

| Role | Who | Can |
|---|---|---|
| **manager** | The first account (one only) | Everything, including Settings (remote access, port, certificate, allowed sources), granting and removing **admin**, and the audit log. Cannot be removed or demoted by anyone else |
| **admin** | Granted by the manager | Add and remove ordinary accounts, reset their passwords, use the SSH key wizard, plus everything a user can do |
| **user** | Created by an admin or the manager | Run the tool's actions, edit the configuration, upload certificates. Cannot manage accounts or Settings |
| **viewer** | Created by an admin or the manager | Look only: Dashboard, Discover, backup lists, run history. Cannot run anything, edit, upload, or see key material |

**Viewer accounts still have a password.** A viewer sees the BIG-IPs' addresses, profile and virtual server
names, certificate subjects and expiry dates and backup lists, which is useful to an attacker, so the rule that
nothing is reachable without a login stays. (A viewer can have a simpler life: no access to anything that
changes, and no 2-step prompts later.) For a status board or monitoring system that cannot log in, a later option
can issue a read-only API token that returns only "up to date / out of date / expiry" per deployment.

### 5.5 Remote access

Off by default (the program listens on `127.0.0.1` only). The manager turns it on in Settings, or on the server:

```bash
sudo f5-cert-push-gui remote enable --listen 192.0.2.10 --port 9446 --allow 198.51.100.0/24
```

It requires **at least one allowed source** (an IP or CIDR network; empty is refused); anything else is dropped
before a login page is shown. The port is **9446** unless changed (`--port`, or Settings).

**Behind a reverse proxy** (nginx, HAProxy, a load balancer) is supported but not set up to begin with. By
default the program trusts no proxy and uses the connecting address. The manager can name the proxy's address(es)
and the public host name(s); only then are `X-Forwarded-For` and `X-Forwarded-Proto` believed, and **only from
those addresses**. The source limit then applies to the real client address, and the `Host`/`Origin` checks apply
to the public name. The proxy must keep HTTPS to the user and pass streaming responses unbuffered (for the live
output); a sample nginx configuration goes in the docs. The BIG-IP root password is never typed through a proxy
(section 7).

### 5.6 Who runs it

A dedicated service user that owns the tool's SSH key, the configuration and the backups, not root, unless the
install is for the upload server (`f5-cert-install.sh` runs as root there; the GUI would only read its status).
The GUI refuses to start if the configuration, the key or the account store is writable by others, as the tool
already does for its configuration.

## 6. The configuration editor

The configuration file stays the one source of truth, in the same format the tool reads.

- **A readable view:** BIG-IPs, certificates, deployments and defaults as forms and tables, with the tool's own
  names and help text beside each setting (from CONFIGURATION.md). Validation messages come from
  `f5-cert-push.sh --validate`, not a second implementation, so they never disagree.
- **Round-trip editing:** the editor changes only the lines you edit and keeps your comments, order, blank lines
  and anything it does not recognise. A raw-text view is there too, for experts.
- **Every save, in this order:**
  1. write the proposed file to a temporary file (mode 0600);
  2. run `--validate` on it; if it fails, nothing is saved and the errors are shown against the fields;
  3. show a diff of the change and ask to confirm;
  4. rotate the backups (below), then move the new file into place (a rename, so never half-written), with the
     old mode and owner;
  5. re-validate the saved file.
- **Two previous versions are kept:** `f5-cert-push.conf.bak.1` is the version before the latest save and
  `f5-cert-push.conf.bak.2` the one before that. A save that does not change the file makes no backup.
- **Editing sessions (decided):** rotating on *every* save would mean three quick fixes in a row push
  the good version out. So a save within 10 minutes of the same person's previous save counts as the **same
  editing session** and does not rotate; `.bak.1` stays the version from before you started. A "fat-fingered" edit
  can then always be undone, however many times you saved while fixing it.
- **Restore:** a list of the 2 backups, each with a diff against the current file and a "restore this" button
  (the file being replaced is backed up first, by the same rule).
- **Concurrent changes:** the page remembers the file's checksum when it was opened and refuses to save over a
  file changed meanwhile.
- **Drafting:** the existing `--discover --write-config` is a button; its draft opens in the editor, never over
  the live file.

## 7. SSH key help

A wizard with the same steps as USER-GUIDE sections 3-4 and SETUP section 5, for the manager and admins:

1. **Create the key** for the tool only: ed25519 or ECDSA, with a comment naming this server, in the tool's key
   folder, mode 0600. Shows the public key and its fingerprint. Never shows or exports the private key.
2. **Put it on each BIG-IP: two ways, you choose each time.**
   - **Instructions:** the exact line to add to the BIG-IP's `/root/.ssh/authorized_keys` and the command to run
     from the BIG-IP console or an admin SSH session, with a copy button.
   - **"Do it for me":** asks for the BIG-IP's root password (or the path to an admin key you already use) at a
     masked, console-style prompt, logs in **once**, adds the public key (only if it is not there already, with
     the right permissions), then tests the key login. The password is held in memory for that one login and
     then wiped: **never stored, logged or shown again**. It is typed **at the server's console, never in a
     browser**: a password sent through a web page passes the browser, its extensions and any reverse proxy in
     front. The wizard shows the command with the BIG-IP addresses filled in and waits; when the key login works,
     the page turns green and carries on:

     ```bash
     sudo f5-cert-push-gui authorize-key --host 192.0.2.10 [--peer 192.0.2.11]
     ```

     If the BIG-IP does not allow root password login, it says so and shows the instructions instead.
3. **Check the BIG-IP's host key:** shows the fingerprint the server presents and the command to read the real one
   on the BIG-IP console; you confirm they match before it is pinned in `known_hosts`. The GUI never pins a host
   key unconfirmed (the same rule as `lab/build-lab.sh`).
4. **Test the login exactly as the tool makes it,** and run `--discover` read-only as the first real check.
5. **BIG-IP prerequisites check:** root SSH allowed, bash shell (not Appliance Mode), the management address in
   the BIG-IP's SSH allow list, and the hints the setup guide gives for each failure.

## 8. Pages

| Page | What it does |
|---|---|
| **Dashboard** | Each deployment: up to date or out of date (`--check`), certificate expiry, last run, pair sync status |
| **Discover** | The BIG-IPs' profiles, certificates, virtual servers and sync status, and "draft a configuration" |
| **Deploy** | Pick a deployment, upload or pick certificate files, `--dry-run`, confirm, run, result and rollback command |
| **Certificates** | Upload files in any format through `f5-cert-sort.sh`; shows what it found and what it would write |
| **Backups / rollback** | `--list-backups`, details of a set, `--rollback` with a confirm |
| **Rename a profile** | `--rename-profile` with its dry run, the transaction, and the undo script |
| **Configuration** | Section 6 |
| **SSH keys** | Section 7 |
| **Users** | Accounts and roles, password changes (5.3, 5.4) |
| **Notifications** | What failed or needs attention (the always-on list), and where alerts are sent (12.11) |
| **Settings** | Remote access, allowed sources, port, certificate, session times; the audit log (manager) |
| **Help** | The existing guides, rendered in the page |

## 9. Milestones

Working days of build and emulator testing; the live-pair checks need you to stay off f5a/f5b for each.
Login is needed from the first page, so accounts and sessions move to M2.

| # | Milestone | Days |
|---|---|---|
| M1 | `--json` for the read-only commands and the run summary; the per-run result record; tests; docs. Full live suite rerun | 3 |
| M2 | Server skeleton **with accounts, login, sessions, password rules and the `init`/`passwd`/`user` commands**; fixed-action runner, live output, Dashboard and Discover | 6 |
| M3 | Deploy flow (dry-run, confirm, run), certificates upload, backups and rollback, rename | 4 |
| M4 | Configuration editor: round-trip parser, forms, validate, diff, 2 backups, restore | 5 |
| M5 | SSH key wizard, both ways, and `authorize-key` | 3 |
| M6 | Remote access: HTTPS settings, source limits, port, Users and roles pages, rate limiting, audit log | 4 |
| M7 | Failure notifications: scheduled check, alert rules, the list and banner, email, webhook, syslog, test buttons | 3 |
| M8 | Packaging (service unit, installer step that runs `init`), docs, a security review of the GUI | 3 |
| | **Total** | **about 34 (7 weeks)**, including the further design points in section 12 |

Prerequisite: a Go toolchain on the build machine (not installed on this machine or ws101 today). The server that
runs it needs only the built program.

## 10. Open questions

Decided: the 10-minute editing session for backups (6); a read-only viewer role that keeps a password (5.4); the
root password typed at the console (7); a reverse proxy allowed but not set up (5.5); uploaded keys kept by
default (12.4); failure notifications in the first version (12.11); the read-only status page later.

Decided (12.11): the alert rules, the 21-day expiry warning, daily reminders that replace the previous one, a
scheduled check every 12 hours (a setting), channels (GUI list on; webhook, syslog and email optional and off), and the new-login alert.

Still open: nothing in the plan.

### Installing the GUI (decided)

- **One install script, no Go on the target.** Go is a build tool. The GUI is built into one static program per
  platform (Linux x86-64 and arm64 first), and a release carries those programs with their checksums. The script
  `f5-cert-push-gui-install.sh` downloads the right one, **checks its SHA-256 against the release's checksum
  file** before running anything, installs it, creates a service account and the data folder (0700), writes the
  systemd service, and then runs `sudo f5-cert-push-gui init` so the manager account is made at the console.
  It can also run from an unpacked archive with no internet (the program is inside).
- **No other services.** The GUI keeps its data in its own files (embedded, no database server, no web server,
  no Node or Python). The only things it uses are what the tool already needs (`ssh`, `openssl`) and `systemd`.
  The script checks for these and says what is missing.
- **HTTPS** for remote access uses a certificate the GUI makes for itself (or one the manager supplies); nothing to install.
- **Building from source** (for contributors) is a separate, optional path: `make build` needs Go, and the script
  can fetch the pinned Go version, verified by checksum, into a private folder. It is never needed to run the GUI.
- Upgrades re-run the same script; it keeps the data folder and the accounts, and rolls back if the new program
  does not start.

## 11. The Windows phase (after the GUI)

- The 26 scripts that run **on the BIG-IP** do not change: they run in the BIG-IP's own bash whatever the client is.
- The local side (configuration, certificate checks, SSH and host-key pinning, locks, backups, rollback and sync
  logic) is rewritten in Go and embedded in the same program, keeping the **same options, output and exit codes**
  so the existing BIG-IP suite and emulator test the port directly.
- Delivered as one program: a Windows service or tray app that opens the same web GUI on loopback, or remotely as
  above, with the same logins. Estimated at 3-6 weeks, to be planned in detail once the GUI is done.

## 12. Further design points (proposed defaults)

Things that are not obvious from the screens but change how it is built. Each is a default; say if one is wrong.

**12.1 A run outlives the browser.** A deployment runs server-side as its own process, so closing the tab, a
dropped connection or a session timeout does not stop it. Output is saved to a run log and a page can reattach to
a run in progress. Stopping the GUI service sends the tool its normal termination signal and waits (the tool
already finishes or rolls back safely on one). After a restart, any run that was cut off is listed as
"interrupted" with the advice to run `--check`. Run logs are kept for 90 days or 200 runs.

**12.2 The GUI is optional.** Cron, the certbot hook and `f5-cert-install.sh` keep calling the scripts directly;
nothing depends on the GUI running. The tool's lock covers both: if a command-line run is in progress, the GUI
shows "another run is in progress" (exit 6) instead of waiting. A change made to the configuration on the command
line is noticed (the checksum in section 6).

**12.3 Versions.** `--json` output carries a `schema` number. At start the GUI checks the tool's version and
schema and refuses an incompatible tool with a plain message; they are released together, and the version is
shown in the page footer.

**12.4 Uploaded certificate files.** Uploads go through `f5-cert-sort.sh` in a private (0700) temporary folder,
with a size cap (1 MB per file, 10 files). Key material is never in logs, pages or error messages. Sorted files
land in `certs/incoming/NAME/` as they do today and **stay there by default**: the backups hold the files a deploy
*replaced*, not the new ones, so until the next deploy the only other copy of the new key is the BIG-IP's own. A
setting deletes the uploaded keys after a successful deploy, for sites whose policy requires it.

**12.5 Hardening the service.**
- systemd sandboxing: `NoNewPrivileges`, `ProtectSystem=strict` with only its data folder, the configuration and
  the backup folders writable, `PrivateTmp`, restricted network address families, no extra capabilities.
- Only the fixed commands run; every name passed to one is checked against the tool's own rules for that name.
- A strict Content-Security-Policy; **every page and script is embedded in the program** (no CDN), so it works on
  an isolated network; `Cache-Control: no-store` on pages with sensitive data; request size limits.

**12.6 Dependencies and releases.** As few libraries as possible: the Go standard library plus the official
`x/crypto` (SSH, argon2). Versions pinned and checksummed. The program is built in a clean environment and
published with a `SHA256SUMS`, like the tool.

**12.7 Logging.** The audit log goes to a file and, optionally, to syslog, and is rotated. `f5-cert-push-gui
status` on the console reports whether it is running, its listen address and port, and the account count. There is
no unauthenticated health page.

**12.8 Testing.**
- The configuration parser: a round trip (read, write, compare) against every configuration in the repository and
  the lab, with fuzzed input.
- Each action over HTTP.
- Security tests: login bypass, cross-site requests, a wrong `Host` or `Origin`, path traversal, command injection
  through hostile names, session fixation, the rate limit, oversized and malicious uploads.
- The whole GUI end to end against the emulator (`tests/sim.sh`), so it needs no BIG-IP; then the lab pair once
  before each release.

**12.9 The GUI's own state.** Accounts, the session secret, the TLS key and the settings live in
`/var/lib/f5-cert-push-gui` (0700, owned by the service user). The docs say how to back it up and restore it.
Losing it loses the accounts, not the tool or the configuration.

**12.10 Later, not in the first version:** TOTP two-factor and SSO, a read-only API token for monitoring,
REST as a second transport, other languages, and a read-only status page
for the upload server (`f5-cert-install.sh --status`).

**12.11 Failure notifications (in the first version).**
- *What it sees:* the result record the tool writes for every run (added in M1), whether the GUI, cron, certbot or
  the upload script started it; plus a `--all --check` the GUI runs itself on a schedule (a setting; default **every 12 hours**), which
  also catches drift, an unreachable BIG-IP, and a run that never happened.
- *What raises an alert:*
  - a deployment that failed (exit 1), was rolled back (3), or ended **CRITICAL (5, the highest priority)**, or a
    BIG-IP lock held for a long time (6);
  - a BIG-IP that is out of date or unreachable at the scheduled check, or a pair that is not In Sync;
  - a certificate that expires within 21 days (changeable). It stays one alert for as long as the condition
    lasts (see *No spam*);
  - an upload rejected by `f5-cert-install.sh` (a `FAILED` file);
  - security events: an account locked out after repeated failures, and a login from a new address (also written
    to the audit log).
- *Where it goes:*
  1. a **notification list** in the GUI and a banner on every page until someone acknowledges it. **On by
     default.**
  2. a **webhook** (a JSON POST, which chat tools such as Slack and Teams can receive). **Optional, off by
     default.**
  3. **syslog**. **Optional, off by default.**
  4. **email** by SMTP (host, port, TLS, optional login). **Optional, off by default.**
  Each channel has a "send a test" button.
- *No spam:* one condition is one alert, however often the check sees it. It is sent once when it starts, then a
  reminder once a day while it lasts (changeable), and a "resolved" message when it clears. The check runs every
  12 hours, but that never makes more alerts: it only keeps the alert's status current. A reminder **replaces**
  the previous one: if the earlier alert was not acknowledged, it is acknowledged automatically and the new one is
  shown, so the list and the banner never pile up (the history keeps the old ones). An expiring certificate
  therefore gives one alert a day, one entry in the banner, until it is renewed or someone turns that rule off.
- *Secrets:* an SMTP password or webhook address is kept in the settings file (0600) in the GUI's data folder and is
  write-only in the GUI (never shown again). A mail relay that needs no password is the better choice.
- *Content:* the deployment, the BIG-IP, what happened, the exit code and what to do next (for example the
  rollback command). Never keys or passwords.
