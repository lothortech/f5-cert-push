# f5-cert-push-gui: security review

What the web interface protects, how, what was tested, and what it does **not** do. Reviewed at milestone 8
(the code at that point, by reading it, by the automated tests listed here, and by repeated independent code
reviews during development whose findings are all fixed). It is a review of this program, not a guarantee.

## What is at stake

The service can deploy certificates to your BIG-IPs: it holds (through the tool) the SSH key that logs in to them,
the certificate private keys it is shown or uploads, and the accounts of the people who use it. Anyone who can
act as a signed-in `user` can deploy; anyone who controls the service account can do the same without the web page.
So the design goal is: **only the people you name can sign in, a page can only ask for the fixed actions, and a
mistake or an attack cannot reach further than the service account.**

## Controls

| Area | What it does | Where it is tested |
|---|---|---|
| Who can connect | Loopback only until the manager sets an address, **at least one allowed source**, and HTTPS. A source that is not allowed is cut off before the TLS handshake and before any page. `0.0.0.0` and `/0` are refused. A save that would lock the manager out is refused, and the allow-list stays on while the listener is open | `internal/settings`, `web/accounts_test.go` |
| Sign-in | argon2id (a time and memory cost that slows guessing), 14-character minimum, common passwords refused, the same answer for unknown user, wrong password and locked account, equal work for all three; 5 failures lock an account 15 minutes; a per-address limiter; parallel guesses cannot beat the lock | `internal/users`, `web_test.go` |
| Sessions | random token in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` over HTTPS); a new token at every sign-in; idle (30 min) and absolute (12 h) limits; a password change or removal ends the user's sessions; a per-session CSRF token on every state-changing request | `web_test.go` |
| Cross-site and rebinding | every state-changing request needs the CSRF token **and** a same-origin `Origin`/`Sec-Fetch-Site`; the `Host` header must be one the server expects; strict CSP (`default-src 'none'; script-src 'self'`...), `frame-ancestors 'none'`, `nosniff`, `no-store`; every page and script is embedded (no CDN) | `web_test.go` |
| Reverse proxy | `X-Forwarded-*` is believed only from proxies the manager names, and the right-most address that is not itself a proxy is used | `accounts_test.go` |
| What it can run | a fixed list of actions with constant arguments; every value passed on (a deployment, a BIG-IP, a backup set, a profile) must match the tool's own name rules; no shell; a scrubbed environment; one change at a time; a change is two requests (a dry run, then `/confirm` with only a plan id, once, same user, within 15 minutes, only after a clean dry run) | `runner_test.go`, `changes_test.go` |
| Files | uploads go only through `f5-cert-sort.sh`, from a private scratch folder, to the folder the configuration already names; the configuration editor validates every save with the tool's own `--validate` and keeps backups; no path comes from a browser except a draft name checked against a pattern | `config_test.go`, `changes_test.go` |
| Lab pages | off until the manager turns them on; manager and admins only; each action needs the BIG-IP's name typed; the browser only names BIG-IPs of the configuration, and the scripts' arguments come from there and are checked; one lab or deploy at a time; host keys must be pinned already and no key is authorised; downloads are limited to plain files in the lab's `received/` folder | `lab_test.go`, `runner/lab_test.go`, `tests/e2e-live-lab.sh` |
| SSH trust | host keys are pinned only against the fingerprint the BIG-IP's console shows; `known_hosts` is written without following links, only in the service account's folder; the password used once to install a key is typed at the console, never in a browser | `ssh_test.go`, `sshkey` |
| Roles | `manager` (everything), `admin` (accounts, configuration, SSH keys, running), `user` (running), `viewer` (read-only); only the manager grants `admin` or changes Settings and reads the audit log; nobody changes their own role or the manager | `accounts_test.go` |
| Notifications | secrets (webhook address, mail password) are write-only; a mail login only goes over STARTTLS or TLS; a webhook redirect is not followed; security events (lockouts, sign-in addresses) are shown only to the roles that manage accounts | `internal/notify`, `notifications_test.go` |
| Audit | every sign-in, refusal, run, setting change and acknowledgement is one JSON line (each field capped); rotated weekly by the installer | `accounts_test.go` |
| The service | runs as its own account with no login; `NoNewPrivileges`, `ProtectSystem=strict` with only its data, the configuration's folder, the backup folder and the certificate folders writable, `PrivateTmp`, `PrivateDevices`, no capabilities, only IP and local sockets, `MemoryDenyWriteExecute`, system call architecture limited. `systemd-analyze security` rates it 2.9 (OK) | `tests/install-test.sh`, a real install on a lab host |
| The program | one static Go program, built with `-trimpath` from pinned modules (`go.sum`, `-mod=readonly`), no C code; a release carries `SHA256SUMS` and the installer checks the program's SHA-256 **before it runs it** | `tests/install-test.sh` |

## Bugs this review found and fixed

- `sudo f5-cert-push-gui init` (and `passwd`, `user ...`) made `users.json` owned by root, so the service could not
  read it: those commands now hand the file to the service account (only a plain file with one name, in a folder the
  service account owns).
- Run records written by root are unreadable by the service account. The tool has a new `run_record_mode`
  (0600 default, 0640 or 0644), and the installer's `--grant-backups DIR` gives the account an ACL on the backup folder you name. The installer runs as root, and the configuration is a file the service may edit, so the installer never takes that folder, or a write permission for the service, from the configuration without checks: DIR must be a real folder (not a link) owned by root outside the system trees, root changes only that folder and its `_runs` records (no recursive walk through content the service can write), `setfacl -P` never follows links, and folders the configuration names are left out of the service's write list if they are inside a system tree or reached through a link.
  Verified on a real host: a root-run failure is read and raised as an alert.
- Earlier reviews (all fixed, with tests): the allow-list dropping while the listener stayed open; an over-long
  audit line hiding later events; links and races in the `known_hosts` handling; the ownership hand-over.

## What it does not do (read this before exposing it)

- **No second factor and no single sign-on.** Passwords only. Keep it on a management network, use a short
  allow-list, and put it behind a VPN or your own authenticating proxy if you can.
- **A lockout can be provoked.** Anyone who may reach the page can lock the manager out for 15 minutes by guessing.
  The allow-list is the defence; `sudo f5-cert-push-gui user unlock NAME` at the console is the way back.
- **Sessions are in memory.** A restart signs everyone out (safe, but noticeable).
- **The service account is as powerful as the tool.** It holds the BIG-IP SSH key and can read the certificate
  keys. Someone who gets a shell as that account does not need the web page. Do not run the service as root; do
  not reuse the key for anything else.
- **HTTP carries uploaded private keys.** Over a network always use HTTPS; the interface refuses plain HTTP on
  anything but loopback.
- **The webhook address is fetched by the server.** Only the manager can set it, and it can point anywhere the
  server can reach; treat the manager role accordingly.
- **Locks.** The lock on the BIG-IP covers runs from any account or machine. `lock_dir` is private to the account that
  runs the tool, so root and the service must not share one.
- **A configuration the interface can save belongs to its account.** Root therefore refuses to run the tool with it, and
  cron and certbot jobs run as the service account (`gui/README.md`, "With cron and certbot"). `--own-config` makes
  that hand-over only when asked, only for a folder that holds nothing else, and without following links.
- **Root works for the service account with that account's rights.** `authorize-key` run with sudo writes the service's
  `known_hosts` under the service account's file permissions, so a link planted there gains nothing, and it asks for the
  fingerprint again before it sends a password, because the service could have written the pin.
- **The lab pages change BIG-IPs without a dry run** (the typed name is the check), and Remove deletes every `lab-*`
  object, whoever made it. Leave them off where the BIG-IPs are not lab units. The lab's private keys can be downloaded
  by the manager and admins: they are made for the lab and protect nothing.
- **Rate limits are per address**, so many sources behind one proxy share one budget unless the proxy is declared.
- **Not covered:** a malicious BIG-IP (the tool trusts the unit the pinned host key belongs to), a hostile local
  administrator, and denial of service by a source the allow-list lets in.

## Reporting a problem

Open a private security advisory on the GitHub repository (not a public issue) with what you saw and how to
reproduce it.
