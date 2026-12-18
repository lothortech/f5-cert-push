# f5-cert-push-gui (in development)

A web front end for `f5-cert-push.sh`. It does not reimplement the tool: it runs it, with a fixed list of
actions, and shows what the tool reports with `--json`. See [`design/GUI-PLAN.md`](../design/GUI-PLAN.md) for the plan.

**Status: all eight milestones are built (unreleased).** Working now: accounts and sign-in, the dashboard, a
read-only check of every deployment, discovery of a BIG-IP, certificate upload, deploying (dry run, confirm, run),
backups and rollback, renaming a profile, editing the configuration, the SSH key wizard, remote access with
HTTPS and an allow-list, accounts and settings in the browser, an audit log, notifications, and an installer. See
[`SECURITY.md`](SECURITY.md) for what it protects and what it does not.

## Install (Linux, systemd)

```
sudo ./f5-cert-push-gui-install.sh --config /etc/f5-cert-push/f5-cert-push.conf
```

No Go, Node, Python or database is needed on the server; it uses `ssh`, `openssl` and `systemd`, which the tool
needs anyway. The script (run as root):

1. picks the program for this machine (x86-64 or arm64) from `--from DIR`, `dist/` next to the script, or the latest
   release (`--url`), and **checks its SHA-256 against `SHA256SUMS` before running it**; a mismatch installs nothing;
2. creates the service account `f5gui` (no login) and the data folder `/var/lib/f5-cert-push-gui` (0700);
3. installs `/usr/local/bin/f5-cert-push-gui` and a hardened `f5-cert-push-gui.service`, whose write list is the
   data folder, the configuration's folder, `backup_dir_local` and the folders of the certificate files it finds in
   the configuration (add more with `--rw PATH`);
4. starts it on `127.0.0.1:9446` and, at a console, runs `init` to make the manager account.

Re-running it **upgrades**: the data folder and the accounts stay, and if the new program does not stay up the
previous one is put back. `--uninstall` removes the service and program (`--purge` also the data and the account).
Keep the configuration in its own folder such as `/etc/f5-cert-push/` (not directly in `/etc`: the service may not
write `/etc`, so the web editor could not save it). The installer reports what the service account cannot read
(the tool, the configuration, the SSH key).

Build the programs yourself with `gui/build.sh [--version V]` (needs Go; writes `gui/dist/` with the two
programs and `SHA256SUMS`). `gui/tests/install-test.sh` tests the installer without root (`--stage`).

## Build and test (needs Go 1.27)

```
cd gui
go vet ./... && go test ./...
go build -o f5-cert-push-gui .
bash tests/e2e.sh ./f5-cert-push-gui ../f5-cert-push.sh /path/to/tool.conf [BIGIP_NAME]
F5_TEST_CONFIRM=yes F5_TEST_HOST=IP F5_TEST_KEY=KEYFILE bash tests/e2e-live.sh ./f5-cert-push-gui ../f5-cert-push.sh ../f5-cert-sort.sh
```

The Go tests and `tests/e2e.sh` run on Linux. `e2e.sh` starts the real server against the real tool, with
`curl` as the browser; with a BIG-IP name it also runs a (read-only) discovery.
`e2e-live.sh` drives the change pages against a real BIG-IP (upload, deploy twice, roll back) with throwaway
`zzz-gui-*` objects that it removes again; it needs `F5_TEST_CONFIRM=yes`.

## Run

```
sudo f5-cert-push-gui init                  # once: creates the manager account, at the console
f5-cert-push-gui serve --script /opt/f5-cert-push/f5-cert-push.sh --config /etc/f5-cert-push.conf
```

then open `http://127.0.0.1:9446/`. The service account that runs `serve` needs what the tool needs: the SSH
key to the BIG-IPs, read access to the certificate files, and write access to `backup_dir_local`.

Accounts (console only for now): `passwd NAME`, `user add NAME --role admin|user|viewer`, `user remove NAME`,
`user unlock NAME`, `user role NAME ROLE`, `user list`. Passwords: at least 14 characters, any characters, not a
common password. Five wrong passwords lock an account for 15 minutes.

## What it enforces

- Every page needs a session (30 minutes idle, 12 hours at most); sessions live in memory.
- Passwords are stored as argon2id hashes in `users.json` (0600); the form never shows a hash or a password.
- Every form carries a per-session token, and a request from another origin or another `Host` is refused.
- The server runs only the actions `list`, `validate`, `check` and `discover`, with constant arguments; the one
  value passed on, a BIG-IP name, must match the tool's name rule. There is no shell.
- A `viewer` can read the dashboard and discovery results; `user`, `admin` and `manager` can also run checks
  and discoveries, upload certificates, deploy, roll back and rename.
- **A change is always two requests.** The first (a dry run, or for a rollback a summary) makes a *plan* that
  the server keeps; the second (`/confirm`) carries only the plan's id. It runs exactly what the plan holds,
  once, for the same user, within 15 minutes, and only if the dry run came out clean.
- Changes run one at a time, and not while a check or discovery is reading the BIG-IPs; the tool's own
  per-BIG-IP lock still applies underneath.
- **Uploads:** at most 10 files of 1 MB, kept in memory while they are read and then in a private (0700)
  scratch folder that is deleted when the upload is confirmed, cancelled or 15 minutes old. They go through
  `f5-cert-sort.sh`, and are written only to the folder the configuration already names for that certificate,
  and only when its files are `cert.pem`, `privkey.pem` (and `chain.pem`) in one folder; never to a place the
  browser names. Files replaced are kept in `previous/` in the data folder. Keys never appear in a page or log.
- The audit log (`audit.log` in the data folder) records sign-ins, refusals and runs.

## Editing the configuration

`Configuration` (manager and admins edit; `user` can read it) shows every section as a form with the tool's own
help beside each setting, plus an "edit as text" view. The file stays the single source of truth in the tool's own
format, and the editor changes only the lines you edit: comments, blank lines, order, spacing and settings it does
not know come back exactly as they were.

Every save goes through the same steps:

1. the proposed file is written to a private temporary file and checked with the tool's own `--validate`
   (so the editor and the tool can never disagree); a file the tool rejects is never saved, and the text is offered
   back for fixing. Problems that are only about certificate files that are not there yet do not stop a save;
2. you see a diff of exactly what changes, and confirm (a one-use plan, like the other changes);
3. the backups rotate, and the new file replaces the old one by a rename (never half written) with its mode and,
   where the service may, its owner;
4. the saved file is checked again.

Two earlier versions are kept as `f5-cert-push.conf.bak.1` and `.bak.2`, next to the file. Saves by the same person
within 10 minutes of their previous save are one **editing session**: they do not rotate, so `.bak.1` stays the
version from before you started. A save that changes nothing makes no backup. The page remembers the file's checksum
and refuses to save over a file that changed meanwhile. **Backups** shows each version with a diff against the
current file and a restore button, which goes through the same review and confirm.

"Draft from a BIG-IP" runs `--discover --write-config` into `DATA/drafts/` and opens the draft in the text editor;
it is only ever a proposal, never written over the live file without the review. The service account needs write
access to the configuration's *folder* (the new file is renamed into place); the GUI says so if it does not have it.

## SSH keys

`SSH keys` (manager and admins) walks through what USER-GUIDE sections 3-4 and SETUP section 5 describe:

1. **Make the key** (ed25519 or ECDSA) in `DATA/keys/`, mode 0600, with a comment naming this server. An existing
   key is never replaced. The page shows the public key and fingerprint; the private key is never shown or exported.
2. **Put it on the BIG-IP**, your choice each time:
   - *Instructions:* the public key, the exact command to paste on the BIG-IP (with a copy button), and the SSH allow-list hint.
   - *Do it for me:* `sudo f5-cert-push-gui authorize-key --f5 NAME` (or `--host ADDR [--peer ADDR]`). The root
     password is typed **at this server's console, never in a browser**, because a password sent through a web page
     passes the browser, its extensions and any proxy in front. It is used for one login, is not written anywhere
     and is not logged; the key is added only if absent, with `.ssh` at 700 and `authorized_keys` at 600, and the
     key login is tested straight away. `--admin-key FILE` logs in with a key you already use instead of a
     password. If the BIG-IP refuses password login, the command says so and points at the instructions.
3. **Pin the host key**: the page shows the fingerprint the BIG-IP presents and the command to read the real ones
   on its console; the key is pinned in `known_hosts` **only if what you paste back contains that fingerprint**
   (the same check is made by `authorize-key`, which asks for it, or takes `--fingerprint` for scripts). A key that
   differs from one already pinned is never replaced from here.
4. **Test the login** as the tool makes it (this key only, host key checked), with the BIG-IP's version, the
   address it sees this server as, and the prerequisites: a bash root shell with tmsh (not Appliance Mode) and the
   SSH allow list. **Use this key** sets `ssh_key` for a BIG-IP through the configuration review.

The one script the pages use is `static/app.js` (the copy buttons); the content security policy allows scripts
from this server only.

## Operating notes

- **Back up** the data folder (`/var/lib/f5-cert-push-gui`): it holds the accounts, settings, alert list and the
  HTTPS certificate. Losing it loses the accounts, not the tool or its configuration. Restore it with the service
  stopped, the same owner and mode 0700.
- **Logs:** the audit log is `audit.log` in the data folder, rotated weekly (26 kept) by `/etc/logrotate.d/f5-cert-push-gui`;
  the service's own messages are in `journalctl -u f5-cert-push-gui`.
- **Locks:** set `lock_dir` in the tool's configuration to a folder both root (cron, certbot) and the service
  account may write, so a command-line run and a GUI run cannot overlap.
- **Forgotten password:** `sudo f5-cert-push-gui passwd NAME`; a locked account: `sudo f5-cert-push-gui user unlock NAME`.

## Remote access, accounts and the audit log

Out of the box the program listens on `127.0.0.1:9446` over plain HTTP and nothing else can reach it. To reach it
from other machines, as the manager (Settings page) or on the server:

```bash
sudo f5-cert-push-gui remote enable --listen 192.0.2.10 --port 9446 --allow 198.51.100.0/24
sudo systemctl restart f5-cert-push-gui
sudo f5-cert-push-gui remote status
sudo f5-cert-push-gui remote disable        # back to this machine only
```

- `--listen` is an address of this machine (never `0.0.0.0`), and `--allow` is required: an address or network (a
  `/0` network is refused). Connections from anywhere else are closed before any TLS handshake or page.
- Remote access needs HTTPS. `--tls self-signed` (the default) makes a certificate on first start in `DATA/tls`, valid for a year and
  remade before it expires; the service prints its SHA-256 fingerprint at start so you can compare it on the first visit.
  `--tls custom --cert FILE --key FILE` uses your own.
- Settings live in `DATA/settings.json`. Allowed sources, proxies, public host names and session lengths apply at
  once; the address, port and HTTPS settings apply at the next restart. A save is refused if it would leave out the
  address you are connecting from.
- **Behind a reverse proxy:** name the proxy's address under "trusted proxies" and the public name under "public host
  names". Only from those addresses are `X-Forwarded-For` and `X-Forwarded-Proto` believed, and the right-most
  address that is not itself a proxy is taken as the client (what the proxy saw, never what a client wrote).
- **Accounts** (manager and admins): add, set role, reset a password, unlock, remove. Admins manage only users and
  viewers; only the manager makes admins. Resetting a password or removing an account ends that account's sessions.
  Everyone changes their own password from the link on their name (the current one is checked through the normal
  sign-in, so guessing it counts toward the lockout).
- **Audit log** (manager): the newest events of `DATA/audit.log` with a text filter. Passwords are never logged.

## Notifications

The **Notifications** page lists what needs attention, and a banner on every page counts what nobody has
acknowledged yet. What it watches:

| Rule | Raised when | Source |
|---|---|---|
| Deployment | the latest deploy or rollback of a deployment on a BIG-IP ended FAILED, FAILED_CHANGED, ROLLED_BACK, CRITICAL (highest priority) or LOCKED | the tool's run records, so cron and certbot runs count too; scanned every 2 minutes |
| Out of date | a BIG-IP does not serve the current certificate | the scheduled check |
| Unreachable | a BIG-IP, or the check itself, could not be run | the scheduled check |
| Not In Sync | a pair is not In Sync | the scheduled check |
| Expiry | a certificate expires within 21 days (changeable), or its files cannot be read | `--validate`, run after every scheduled check |
| Security | an account was locked out, or someone signed in from a new address | the sign-in page |

**One condition is one alert.** It is sent once when it starts, repeated as a reminder every 24 hours while it lasts
(changeable) and marked resolved when it clears. A reminder **replaces** the earlier entry (the history keeps it),
so the list and the banner never pile up. The check itself runs every 12 hours (changeable, 0 = off): it only
keeps alerts current, it never makes more of them. Acknowledging hides an alert from the banner; the alert stays
listed until the condition clears. Security events leave the list when acknowledged.

**Channels** (manager only, *Notifications > Rules and channels*): the list in the GUI is always on. A **webhook**
(a JSON POST with a `text` field that Slack and Teams accept, plus `event`, `severity`, `title`, `detail`, `hint`,
`since`, `host`), **syslog** (RFC 5424, UDP or TCP, facility local0) and **email** (SMTP with STARTTLS, TLS or none)
are off until switched on, and each has a *Save and send a test* button. The webhook address and the mail password
are kept in `notify.json` (0600) in the data folder and are never shown again; an empty field keeps what is saved.
A mail login is only sent over STARTTLS or TLS. The webhook address is used as typed and redirects are not
followed. Messages hold the deployment, the BIG-IP, what happened and what to do next, never keys or passwords.

The alert list is `alerts.json` in the data folder. Not yet covered: an upload rejected by `f5-cert-install.sh`
(a `FAILED` file) and a pair's sync state outside the check; the installer step that arranges access for the
upload server comes with packaging.

### Run records

Failures of runs that **cron, certbot or root** started are found through the tool's run records
(`<backup_dir_local>/_runs/`). Those files are mode 0600, and the backup folder is 0700, so a GUI service account
other than root cannot read them. The Notifications page says so when it finds files it cannot read, and it never
takes "nothing readable" to mean "all well": alerts are left as they are. Two settings fix it: put `run_record_mode = 0640` in `[defaults]` of the tool's configuration (the records are then
group-readable), and give the service account access to the backup folder: `f5-cert-push-gui-install.sh
--grant-backups /var/backups/f5-cert-push` (the folder you name, never one read from the configuration) does it with a POSIX ACL (needs `setfacl`), or use a group of your own. Runs started from the GUI are written by the service account itself, so they are always readable.
