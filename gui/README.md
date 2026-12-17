# f5-cert-push-gui (in development)

A web front end for `f5-cert-push.sh`. It does not reimplement the tool: it runs it, with a fixed list of
actions, and shows what the tool reports with `--json`. See [`design/GUI-PLAN.md`](../design/GUI-PLAN.md) for the plan.

**Status: milestone M3 of 8.** Working now: accounts and sign-in, the dashboard, a read-only check of every
deployment, discovery of a BIG-IP, certificate upload, deploying (dry run, confirm, run), backups and rollback,
and renaming a profile. Not yet: the configuration editor, the SSH key wizard, remote access (HTTPS and an
address allow-list), user management in the browser, and notifications. Until remote access exists the server only listens on a loopback address.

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
