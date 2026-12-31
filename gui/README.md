# f5-cert-push-gui

A web front end for `f5-cert-push.sh`. It does not reimplement the tool: it runs it, with a fixed list of
actions, and shows what the tool reports with `--json`. See [`design/GUI-PLAN.md`](../design/GUI-PLAN.md) for the plan.

**Status: released with f5-cert-push 2.8.0.** Working now: accounts and sign-in, the dashboard, a
read-only check of every deployment, discovery of a BIG-IP, certificate upload, deploying (dry run, confirm, run),
backups and rollback, renaming a profile, editing the configuration, the SSH key wizard, remote access with
HTTPS and an allow-list, accounts and settings in the browser, an audit log, notifications, and an installer. See
[`SECURITY.md`](SECURITY.md) for what it protects and what it does not.

## Install on a new server (Linux, systemd)

You need root on the server, and SSH (port 22) from it to the BIG-IPs. No Go, Node, Python or database is needed;
[what the server needs](#what-the-server-needs) is on almost every Linux server already, and the installer checks it.
The tool goes in `/opt`, not in a home folder: the service runs as its own account and cannot enter a home folder.

```bash
sudo git clone https://github.com/lothortech/f5-cert-push.git /opt/f5-cert-push
sudo /opt/f5-cert-push/f5-cert-push-gui-install.sh
```

The installer asks for the manager's user name and password, then the interface answers on `http://127.0.0.1:9446/`
**on that server only**. From your own computer, open a tunnel and leave it running, then browse to that address:

```bash
ssh -L 9446:127.0.0.1:9446 you@server
```

**Without a tunnel:** give the installer an address of this server to listen on and who may connect. It then answers over
HTTPS on that address, only to those sources, and prints the address to open and the certificate's fingerprint:

```bash
sudo /opt/f5-cert-push/f5-cert-push-gui-install.sh --listen 192.0.2.10 --allow 198.51.100.0/24
```

Run it with these options at any time, also on a server that has the interface already. `--allow` takes several
addresses or networks, separated by commas; `--port N` changes the port. More in
[remote access](#remote-access-accounts-and-the-audit-log).

The rest is done in the browser:

1. **SSH keys > Add a BIG-IP**: a short name and the address. **For an HA pair, add both units**, one after the other:
   the tool changes the active one and checks the standby. After a login test the interface knows the pair, and says so
   when the other unit, or its name in a deployment, is missing.
2. **SSH keys > Make the key**, then **Use this key** for each BIG-IP. Keep the offered type, ECDSA: many BIG-IPs
   silently ignore ed25519 keys.
3. Put the key on each BIG-IP: the page shows one command to run on this server (it asks for the BIG-IP's root
   password at the console, never in the browser) or one to paste on the BIG-IP.
4. **Pin the host key**, then **Test the login**.
5. **Configuration > Draft from a BIG-IP** writes sections for the profiles that already have a certificate of
   their own. Review it, set `enabled = yes` on what you want managed, and save. For a profile still on the
   BIG-IP's default certificate, add a `cert` and a `deploy` section with the form instead.
6. **Certificates**: upload the files, whatever their names. **Deploy**: dry run, look, confirm.

### What the server needs

```bash
sudo /opt/f5-cert-push/f5-cert-push-gui-install.sh --check
```

checks all of this and changes nothing. A normal run does the same check first and stops, before anything is changed,
with everything that is missing and the command that installs it (it installs no packages itself).

| Need | Package, if it is missing (Debian/Ubuntu; RHEL family) |
|---|---|
| Linux on x86-64 or arm64, and root (`sudo`) | |
| systemd, running. Most containers have none, and WSL needs `systemd=true` in `/etc/wsl.conf` | |
| bash 4.2 or newer | |
| `ssh`, `ssh-keygen`, `ssh-keyscan`: the client. An SSH *server* is needed only for your own logins and the tunnel | `openssh-client`; `openssh-clients` |
| `openssl` (older than 1.1.0 gives a warning: chains cannot be verified) | `openssl` |
| `curl` or `wget`, only to download the program (not with `--from DIR`) | `curl` |
| `awk`, `sed`, `grep`, `find`, `cmp` and the GNU core tools | `gawk`, `sed`, `grep`, `findutils`, `diffutils`, `coreutils` |
| `useradd`, `runuser` | `passwd`, `util-linux`; `shadow-utils`, `util-linux` |
| TCP port 9446 free on the address it listens on | |

`git` is needed only to fetch the files with `git clone`, and `setfacl` (package `acl`) only for `--grant-backups`.

### What the installer does

It checks the server first (above), then:

1. Picks the program for this machine (x86-64 or arm64) from `--from DIR`, `dist/` next to the script, or the latest
   release (`--url`), and **checks its SHA-256 before running it**; a mismatch installs nothing.
2. Creates the service account `f5gui` (no login) and the data folder `/var/lib/f5-cert-push-gui` (0700).
3. If there is no configuration, makes a starter one, `/etc/f5-cert-push/f5-cert-push.conf`, that belongs to the
   service account, and a backup folder for it under `/var/backups`.
4. Installs `/usr/local/bin/f5-cert-push-gui` and a hardened `f5-cert-push-gui.service`, whose write list is the
   data folder, the configuration's folder, `backup_dir_local` and the folders of the certificate files it finds in
   the configuration (add more with `--rw PATH`).
5. With `--listen` and `--allow`, saves who may connect. If the service does not start with them, the previous
   settings are put back.
6. Starts it and, at a console, runs `init` to make the manager account.

It reports what the service account cannot read or write, with the commands that fix it.
`--help` lists the options (another configuration path, account or data folder).

### If you already have a configuration

An existing configuration stays as it is: the interface can show it, check and deploy if its account may read the files
it names, but it **cannot save** a configuration that belongs to root. Choose one:

- **Keep it root's**, edit it by hand, and use the interface to watch and deploy.
- **Hand it over** with `--own-config`: the configuration, its folder and the certificates in `certs/` below it then
  belong to the service account, and root's own jobs must change as the next section says. It refuses a folder that
  holds other things. Keep the configuration in a folder of its own, not directly in `/etc`.

### With cron and certbot

`f5-cert-push.sh` refuses, as root, a configuration that another account can change: whoever can edit it could make
root write files. So when the interface keeps the configuration, **every job runs as the service account**, not as root:

```
# /etc/cron.d/f5-cert-check   (one line; the sixth field is the account)
30 6 * * * f5gui F5_CERT_PUSH_TRIGGER=cron /opt/f5-cert-push/f5-cert-push.sh --config /etc/f5-cert-push/f5-cert-push.conf --all --check --quiet
```

By hand: `sudo runuser -u f5gui -- /opt/f5-cert-push/f5-cert-push.sh --config ... --all --check`.

certbot runs its hooks as root, and only root can read its files. The hook
[`examples/gui/certbot-deploy-hook.sh`](../examples/gui/certbot-deploy-hook.sh) has root read the renewed files, and the
service account store its own copies and run the tool. Set it up once (NAME is the folder under `/etc/letsencrypt/live`):

```bash
sudo install -m 750 /opt/f5-cert-push/examples/gui/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/f5-cert-push-gui.sh
sudo runuser -u f5gui -- mkdir -p /etc/f5-cert-push/certs/NAME
```

Then point the certificate at `/etc/f5-cert-push/certs/NAME/cert.pem`, `privkey.pem` and `chain.pem` on the Configuration
page, and run the hook once by hand to fill the folder:
`sudo RENEWED_LINEAGE=/etc/letsencrypt/live/NAME /etc/letsencrypt/renewal-hooks/deploy/f5-cert-push-gui.sh`.
It then runs `--all`, so every enabled deployment is brought up to date after a renewal.

`f5-cert-install.sh` (the upload-server path) runs as root and needs a configuration that belongs to root.

### Upgrade and remove

```bash
sudo git -C /opt/f5-cert-push pull
sudo /opt/f5-cert-push/f5-cert-push-gui-install.sh
```

Re-running the installer upgrades: the data folder and accounts stay, the options of the first install are read back
from the service, and if the new program does not stay up the previous one is put back. `--uninstall` removes the
service and program; `--purge` also the data folder and the account. The configuration, certificates and backups stay.

Build the programs yourself with `gui/build.sh [--version V]` (needs Go; writes `gui/dist/` with the two
programs and `SHA256SUMS`).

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
`zzz-gui-*` objects that it removes again; it needs `F5_TEST_CONFIRM=yes`. `e2e-live-lab.sh` does the same for the lab
pages, on an HA pair without `lab-*` objects.
`tests/install-test.sh` tests the installer without root, and `tests/e2e-install.sh` a whole new server with an
emulated BIG-IP pair (see [Testing](../docs/TESTING.md)).

## Run it without the installer

```
f5-cert-push-gui init                  # once: creates the manager account, at the console
f5-cert-push-gui serve --script /opt/f5-cert-push/f5-cert-push.sh --config /etc/f5-cert-push/f5-cert-push.conf
```

then open `http://127.0.0.1:9446/`. The account that runs `serve` needs what the tool needs: the SSH
key to the BIG-IPs, read access to the certificate files, and write access to `backup_dir_local`.

Accounts at the console: `passwd NAME`, `user add NAME --role admin|user|viewer`, `user remove NAME`,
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

0. **Add a BIG-IP** by name and address, if the configuration has none yet.
1. **Make the key** (ECDSA by default; ed25519 only where you know the BIG-IP takes it) in `DATA/keys/`, mode 0600, with a comment naming this server. An existing
   key is never replaced. The page shows the public key and fingerprint; the private key is never shown or exported.
2. **Put it on the BIG-IP**, your choice each time:
   - *Instructions:* the public key, the exact command to paste on the BIG-IP (with a copy button), and the SSH allow-list hint.
   - *Do it for me:* `sudo f5-cert-push-gui authorize-key --f5 NAME` (or `--host ADDR [--peer ADDR]`; the page shows the full command). The root
     password is typed **at this server's console, never in a browser**, because a password sent through a web page
     passes the browser, its extensions and any proxy in front. It is used for one login, is not written anywhere
     and is not logged; the key is added only if absent, with `.ssh` at 700 and `authorized_keys` at 600, and the
     key login is tested straight away. `--admin-key FILE` logs in with a key you already use instead of a
     password. If the BIG-IP refuses password login, the command says so and points at the instructions.
3. **Pin the host key**: the page shows the fingerprint the BIG-IP presents and the command to read the real ones
   on its console; the key is pinned in the service account's `known_hosts` **only if what you paste back contains that fingerprint**
   (the same check is made by `authorize-key`, which asks for it, or takes `--fingerprint` for scripts). A key that
   differs from one already pinned is never replaced from here.
4. **Test the login** as the tool makes it (this key only, host key checked), with the BIG-IP's version, the
   address it sees this server as, and the prerequisites: a bash root shell with tmsh (not Appliance Mode) and the
   SSH allow list. **Use this key** sets `ssh_key` for a BIG-IP through the configuration review.

The pages use two small scripts of their own, `static/theme.js` (the theme, before the page is drawn) and
`static/app.js` (the theme switch, the menu and the copy buttons); without them the pages still work; the content security policy allows scripts
from this server only.

## The look: menu and themes

The menu on the left shows only what your role may use. The button at the top left narrows it to icons, and opens it on
a small screen. The switch at the top right picks the light theme, the dark theme, or the same as your system; the
browser remembers it (in its local storage; nothing is sent to the server). All colours are at the top of
`internal/web/static/app.css`, each with its light and dark value. It needs Chrome or Edge 123, Firefox 120, Safari 17.5,
or later. The design is this project's own: F5's logo, icons and fonts are not used, and it is not an F5 product.

## The lab pages

Off by default. The manager turns them on in **Settings, Training lab**; then the manager and admins see **Lab**.
The page runs the scripts in [`lab/`](../lab), which build the practice lab of [LAB.md](../docs/LAB.md) on a BIG-IP or HA pair.
**Use it on a lab pair**: the lab adds three virtual servers, and Remove deletes every object named `lab-*`.

1. Add both units and set up the key on **SSH keys** first. The lab uses them as they are: the host keys already
   pinned and the key the tool already uses, which must log in as `root`. Both units need the same port, account and
   key. No password is asked for and no key is added.
2. **Build the lab**: choose the active and the standby unit, optionally give three unused addresses for the virtual
   servers, and type the active unit's name to confirm. It is refused if the pair is not In Sync or already has
   `lab-*` objects.
3. Do the exercises of the **Lab guide** (a button on the page; the same text is [LAB-WEB.md](../docs/LAB-WEB.md)): download the certificates you were "sent" (some are bad on purpose), load them on
   **Certificates**, add the `cert` and `deploy` sections on **Configuration**, deploy, roll back.
4. **Reset the lab** gives the three profiles their starting certificates again and removes what was added since: the
   versions the tool installed, other `lab-*` profiles and virtual servers, and the lab's backup sets on the BIG-IPs.
   The certificate files stay the same.
5. **Remove the lab** deletes all of it from the pair, and the lab's files on this server.

Reset and Remove also ask for the name. Neither changes your configuration: take the lab's sections out yourself. If
a build stops part way, the page says so and offers Remove. The lab's files are in the data folder, under `lab/`.
`--lab-dir DIR` names the scripts' folder if it is not `lab/` beside the tool.

## Operating notes

- **Back up** the data folder (`/var/lib/f5-cert-push-gui`): it holds the accounts, settings, alert list and the
  HTTPS certificate. Losing it loses the accounts, not the tool or its configuration. Restore it with the service
  stopped, the same owner and mode 0700.
- **Logs:** the audit log is `audit.log` in the data folder, rotated weekly (26 kept) by `/etc/logrotate.d/f5-cert-push-gui`;
  the service's own messages are in `journalctl -u f5-cert-push-gui`.
- **Locks:** the lock kept **on the BIG-IP** stops two runs from overlapping, whichever account or machine they come from.
  Do not point `lock_dir` at a folder shared by root and the service account: the tool takes a lock folder only
  from the account that runs it, and stops otherwise.
- **Forgotten password:** `sudo f5-cert-push-gui passwd NAME`; a locked account: `sudo f5-cert-push-gui user unlock NAME`.

## Remote access, accounts and the audit log

Out of the box the program listens on `127.0.0.1:9446` over plain HTTP and nothing else can reach it. To reach it
from other machines, use the installer's `--listen` and `--allow`, the Settings page (as the manager), or this command:

```bash
sudo f5-cert-push-gui remote enable --listen 192.0.2.10 --port 9446 --allow 198.51.100.0/24
sudo systemctl restart f5-cert-push-gui
sudo f5-cert-push-gui remote status
sudo f5-cert-push-gui remote disable        # back to this machine only
```

- `--listen` is an address of this machine (never `0.0.0.0`), and `--allow` is required: an address or network (a
  `/0` network is refused). Connections from anywhere else are closed before any TLS handshake or page.
- Without `--port` or `--tls`, the port and the HTTPS certificate stay as they are.
- No firewall is changed. If one runs on the server or in between, allow the port from the same sources.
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
