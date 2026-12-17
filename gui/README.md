# f5-cert-push-gui (in development)

A web front end for `f5-cert-push.sh`. It does not reimplement the tool: it runs it, with a fixed list of
actions, and shows what the tool reports with `--json`. See [`design/GUI-PLAN.md`](../design/GUI-PLAN.md) for the plan.

**Status: milestone M2 of 8.** Working now: accounts and sign-in, the dashboard, a read-only check of every
deployment, and discovery of a BIG-IP. Not yet: deploying, backups and rollback, the configuration editor, the
SSH key wizard, remote access (HTTPS and an address allow-list), user management in the browser, and
notifications. Until remote access exists the server only listens on a loopback address.

## Build and test (needs Go 1.27)

```
cd gui
go vet ./... && go test ./...
go build -o f5-cert-push-gui .
bash tests/e2e.sh ./f5-cert-push-gui ../f5-cert-push.sh /path/to/tool.conf [BIGIP_NAME]
```

The Go tests and `tests/e2e.sh` run on Linux. `e2e.sh` starts the real server against the real tool, with
`curl` as the browser; with a BIG-IP name it also runs a (read-only) discovery.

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
- A `viewer` can read; `user`, `admin` and `manager` can start a check or a discovery.
- The audit log (`audit.log` in the data folder) records sign-ins, refusals and runs.
