# Testing

There are six suites in `tests/`: five that need no BIG-IP (one of them runs the BIG-IP suite against an emulated BIG-IP), and one that runs against a lab BIG-IP (or HA
pair). Together they are the evidence that the tool behaves as documented. **Run all of them after any change
to the scripts.**

| Suite | Needs | Changes anything? | Covers |
|---|---|---|---|
| `tests/offline.sh` | Linux, bash, openssl; **no BIG-IP** | No (works in a temp dir) | Configuration parsing and validation, injection attempts, selection, certificate validation |
| `tests/install.sh` | Linux, bash, openssl; **no BIG-IP** | No (works in a temp dir) | `f5-cert-install.sh`: READY handling, validation and rejection, symlink refusal, atomic install, retention, push retry, locking |
| `tests/regress.sh` | Linux, bash, openssl; **no BIG-IP**; root for one case | No (works in a temp dir) | A regression test for every finding of the three independent reviews (R1-R13 and observations of 2.0.0; B1-B10 of 2.1.0; F1-F5 of 2.1.1), against a local stand-in for the BIG-IP |
| `tests/sort.sh` | Linux, bash, openssl; **no BIG-IP** | No (works in a temp dir) | `f5-cert-sort.sh`: recognising and sorting certificate files by content, chain building, refusals, `--replace` |
| `tests/sim.sh` | Linux, bash, openssl, python3; **no BIG-IP** | No (an emulated BIG-IP in a temp dir) | `tests/f5.sh`, unchanged, against an emulated standalone unit and HA pair |
| `tests/f5.sh` | Linux, SSH access to a **lab BIG-IP** | **Yes**: creates and removes `zzz-*` objects | Real deployments, rollback, retention, locking, interruption, partitions, SSH trust |

`tests/lib.sh` holds shared helpers, including a small **test PKI** (root, intermediate, RSA and ECDSA leaves,
expired and not-yet-valid certificates) generated with `openssl ca`, so no real certificate or key is used.

## Running the offline suite

```bash
tests/offline.sh                 # prints PASS / FAIL / SKIP per assertion and a total
T_VERBOSE=1 tests/offline.sh     # show output for failures
```

Exit status is non-zero if any assertion failed. It needs a Linux host: the certificate tests use absolute
paths and GNU tools. (On Windows, Git Bash's native `openssl` cannot open MSYS `/tmp` paths, so the certificate
cases fail there; run the suite on Linux or in WSL.)

What it covers:

- **Command line**: `--version`, `--help`, unknown options, missing values, selector refusal, `--opt=value`.
- **Accepted configuration forms**: minimal, CRLF line endings, quoted values, comma lists, tabs, IPv6, all
  profile and verify syntaxes, non-ASCII in comments.
- **Structural errors**: unknown sections and settings, duplicate sections and settings, settings outside a
  section, garbage lines, byte-order marks, non-ASCII and control characters.
- **Cross-reference errors**: missing host/cert/files, undefined references, two deployments fighting over a
  profile or an object prefix.
- **Value validation and injection**: ~40 hostile values (`;`, `$(...)`, backticks, pipes, leading hyphen,
  spaces, `..`, `//`, braces, out-of-range numbers, bad enumerations). Each must be refused **and must not
  execute anything** (a marker file is checked).
- **File permissions**: world- and group-writable configurations are refused.
- **Selection**: `--deploy`, `--env`, `--f5`, `--lineage`, `--all`, disabled deployments.
- **Certificate validation**: valid RSA, ECDSA, no chain, fullchain-only, mismatched chain (warn / fail / off),
  key mismatch, expired, not yet valid, `min_days_valid`, encrypted key, PKCS#1 key, combined PEM, multi-cert
  `cert`, two keys in one file, garbage, empty and oversized files, certbot-style symlinks, explicit overrides,
  a readable key warning, and that no scratch directory is left behind.

## Running the regression suite

```bash
tests/regress.sh                 # as root, to include the real-permission uploader case
```

It loads the scripts' own functions (without running them) and replaces the BIG-IP with a **local stand-in**:
the remote scripts run under `bash` with the BIG-IP's paths (`/var/run/f5-cert-push.lock` and `.guard`,
`/config/filestore`, the tool's `/var/tmp/f5-cert-push.*` scratch paths) moved into a temporary directory and `tmsh` replaced by a stub whose exit status the case
chooses. That lets each case set up the exact failure the review described (a lost reply after a commit, a
`tmsh` that fails silently, a backup reply missing its checksums, a lock that expires while its owner lives, a
signal at a chosen moment) and require the safe outcome. One case per finding at least; see
[REVIEW.md](../REVIEW.md), section 7, for the mapping.

Run as root with `setpriv` available, one case also checks the upload wrapper's trust boundary for real: an
unprivileged uploader (uid 65534) tries to rename the upload folder, plant a `FAILED` symlink before a rejection,
and replace root's `FAILED`; all three must fail.

The cases `i1`-`i12` (2.4.0) cover server-ssl profiles and the profile rename against the stand-in: selecting
server-ssl targets (and refusing one with no certificate, a passphrase, a missing profile or a hostile name),
their backup and restore in the same transaction as the client-ssl entries, the one-transaction switch, strict
parsing of their backup inventory lines, the bindings check, both forms of the device-group sync status,
`--discover` output and the draft configuration (profiles grouped by certificate, sections named after
profiles, `server_profile` lines, three active `verify` lines), and `--rename-profile`: reading the profile, the
verified copy, the one-transaction move and the undo script, nothing changed when the virtual servers are not
the planned ones, the copy removed when the move fails, and the command-line refusals.

## Testing the web front end (`gui/`)

Needs Go 1.27 and Linux. `cd gui && go vet ./... && go test ./...` covers the accounts (password policy,
hashing, roles, lockout), the runner (fixed arguments, name rules, one slow action at a time, timeouts, output
caps) and the web layer (sign-in, sessions, CSRF, Host and Origin checks, roles, jobs, escaping). `bash
gui/tests/e2e.sh BINARY TOOL CONFIG [BIGIP]` runs the real server against the real tool with `curl`; given a
BIG-IP name it also runs a read-only discovery on it.

The configuration editor is covered by `gui/internal/conf` (round trip is byte-exact, edits, diff) and the web tests
(validation by a fake `--validate`, diff before save, one-use plans, the backups and the 10-minute session rule,
restore, stale pages, unwritable folder); `e2e.sh` also saves a change and refuses a bad one through the real tool's
`--validate`, on a copy of the configuration.

The installer is tested by `gui/tests/install-test.sh` (39 checks in `--stage` mode: the checksum is verified and a wrong, missing or look-alike line installs nothing, the unit's write list and hardening, upgrade keeps `.prev` and the data, a re-run without options, uninstall) and was run for real on a lab host: install, a root-run failure read through the ACL and raised as an alert, a failed upgrade rolled back, uninstall with `--purge`. `run_record_mode` has its own case in `tests/regress.sh`.

`gui/tests/e2e-lab-guide.sh GUI_BINARY SIMSSH` does every exercise of [LAB-WEB.md](LAB-WEB.md) through the web interface
against an emulated pair, from adding the two units to removing the lab. It needs no root and no BIG-IP.

`gui/tests/e2e-install.sh` is a new server from start to finish, as root on a machine with systemd: it runs the installer with
no configuration, does everything else through the pages of the real, hardened service (add the BIG-IPs, key, `authorize-key`,
pinning, login test, configuration, upload, dry run, deploy, check, draft, rollback), runs a real cron job and the certbot hook,
upgrades without options, tries `--own-config` and remote access, and uninstalls. The BIG-IPs are the emulated pair of
`tests/sim` behind a real SSH server (`gui/tests/simssh`), so nothing on the network is touched. It uses its own account and
folders, refuses to run where the interface is installed, and removes what it made:

```bash
cd gui && ./build.sh --version test --arch amd64 --out /tmp/dist && CGO_ENABLED=0 go build -o /tmp/simssh ./tests/simssh && cd ..
sudo F5_TEST_CONFIRM=yes gui/tests/e2e-install.sh /tmp/dist /tmp/simssh
```

Notifications are covered by `gui/internal/notify` (one alert per condition, reminders that replace the last entry, resolve, the three channels against a fake webhook, syslog and SMTP server, validation and secrets) and by the web tests (`notifications_test.go`, `notifysrc_test.go`: what each tool result turns into, the pages, roles, the banner, the settings form and the test buttons).

Remote access is covered by `gui/internal/settings` (every rule between the address, the allowed sources, HTTPS and the session lengths, and
that a refused save changes nothing) and the web tests (the source gate drops a stranger without a word; `X-Forwarded-For` is believed only from a named proxy and only its right-most client; the public host name; the Secure cookie behind an HTTPS proxy; who may use the Accounts, Settings and Audit pages; an admin cannot touch admins or the manager; sessions end on a reset; a save that would lock the manager out is refused). A web test run that prints `f5-cert-sort.sh not found` has skipped everything: run it with the two scripts next to `gui/`.

The SSH key wizard is tested against a small SSH server written for the tests (`gui/internal/sshtest`): it takes a
password and/or `authorized_keys`, runs the commands with the real bash and a stub `tmsh`. They cover key making
(modes, never overwriting), the install script (idempotent, modes, a missing final newline, hostile comments),
pinning (wrong fingerprint pins nothing, a changed key is never replaced and no password is sent to it), admin-key
login, the console command, and the pages. `gui/tests/e2e-live-ssh.sh` runs the wizard against a real BIG-IP: it adds one
throwaway key (named `zzz-gui-ssh-test`) with an admin key you give it, tests it, runs `--discover`, and removes the key again by the key's own body, never by its comment
(`F5_TEST_CONFIRM=yes`).

`bash gui/tests/e2e-live-lab.sh BINARY TOOL` is the live test of the lab pages, on an HA pair that is In Sync and has no
`lab-*` objects: build, one deployment, reset, deploy again, remove, with both units checked after each step.

`bash gui/tests/e2e-live.sh BINARY TOOL SORT` is the live test of the change pages: it uploads two throwaway
certificates, deploys each through the dry run, confirm and run steps, and rolls back, on a real BIG-IP, using only
objects named `zzz-gui-*` (removed afterwards; give `F5_TEST_PEER_HOST` for a pair so it ends In Sync). It needs
`F5_TEST_CONFIRM=yes`, like `f5.sh`.

## Running the sorting-helper suite

```bash
tests/sort.sh
```

Builds a throw-away CA (root, intermediate, a second intermediate, leaf certificates with RSA and ECDSA keys)
and feeds `f5-cert-sort.sh` the kinds of files people are sent: PEM files with misleading names and extensions,
CRLF line endings, bundles in the wrong order, the root included, DER certificates and keys, PKCS#7 in PEM and
DER, a PKCS#12 file renamed to `.bin`, several certificates with only one matching key, an expired leaf, a
missing intermediate, an encrypted key, a key that matches nothing. Each case checks what is written (or that
nothing is), the order of `chain.pem`, the file modes, `--replace` and its backup folder, `--dry-run`,
`--ready`, `--include-root`, `--allow-no-chain`, and that no scratch directory is left behind. PKCS#12 with a
password needs a terminal, so the suite checks only that it is recognised and refused without one; the
interactive path was tested by hand (`script -qec`), including a wrong password.

## Running the BIG-IP suite against an emulated BIG-IP

```bash
tests/sim.sh                 # a standalone unit, then an HA pair (about 25 minutes)
tests/sim.sh pair            # one of them
F5_TEST_ONLY="s24 s25" tests/sim.sh single
SIM_VERSION=17.5.1 SIM_QUOTED=1 tests/sim.sh pair   # the quoted sync-status details seen on 17.5
```

Runs the BIG-IP suite below, unchanged, against **an emulated BIG-IP** on this machine: no device, no network,
no root. `tests/sim/fake-tmsh.py` models what the tool and the suite use (client-ssl and server-ssl profiles,
virtual servers, iRules, certificate and key objects with a file store, transactions, `load sys config merge`,
save, device groups, config-sync with commit ids and sync status, failover) and the BIG-IP's own refusals (a
key that does not match its certificate, an object still in use, two entries of one key type, a missing
reference). `openssl s_client` to a virtual server address returns the certificate its client-ssl profile
presents, so the `verify` checks run too. `tests/sim/client-bin/ssh` stands in for the network: a command "on
the BIG-IP" runs here, with `/config`, `/shared`, `/var/run` and `/var/tmp` mapped into the emulated unit's
directory (and back, in what it prints). Scenario s16 (host-key pinning and key authentication) is skipped:
the stand-in has neither. `SIM_KEEP=1` keeps the emulated units' state for inspection.

It is a model written from the BIG-IP's behaviour, not a BIG-IP: use it to test changes quickly and when no lab
device is available, and run the real suite before a release. Every scenario that passed on the lab pair
(s1-s23, p1-p9) also passes against the emulator, which is the check that the model is faithful.

## Running the BIG-IP suite

> **Use a lab device.** The suite creates client-ssl and server-ssl profiles, three virtual servers (the third on
> port 8443 of the first test address), certificates and keys,
> one partition and backup directories, all named `zzz-*`, and removes them afterwards (even after a failure).
> It does not touch anything else, but it does change the device while it runs.
>
> The suite (like the tool) works in LTM only. On a unit that also runs GTM/BIG-IP DNS with
> `virtual-server-discovery enabled`, GTM may add the test virtual servers (`zzz-vs*`) to its server object
> on its own and keep them after the suite deletes them; the suite leaves GTM alone, so remove those entries
> by hand if you want them gone.

Requirements on the BIG-IP: SSH key login for root; two **unused** IP addresses in a subnet the BIG-IP has a
self IP in (used as test virtual-server addresses on port 443; they are probed from the BIG-IP itself).

```bash
export F5_TEST_CONFIRM=yes
export F5_TEST_HOST=10.0.0.11
export F5_TEST_KEY=/root/.ssh/f5_push_ecdsa
export F5_TEST_VS_A=10.1.10.77        # optional; these are the defaults
export F5_TEST_VS_B=10.1.10.78
tests/f5.sh                            # about 20-40 minutes
F5_TEST_ONLY="s2 s9" tests/f5.sh       # just some scenarios
F5_TEST_SKIP="s16" tests/f5.sh         # all but some
```

The suite refuses to start without `F5_TEST_CONFIRM=yes`. It needs `ssh-keyscan` (to pin the host key for its
own connections) and pins nothing outside its temporary directory.

| Scenario | What it proves |
|---|---|
| **s1** read-only | `--check`, `--dry-run`, `--discover` change nothing and make no backup |
| **s2** first deploy | two profiles switched together; the virtual server serves the new certificate; change saved to `bigip.conf`; backup present on both sides, checksums verified, modes 0700/0600; no staging directory or lock left |
| **s3** idempotence | a second run is a no-op with no new backup; `--force` redeploys |
| **s4** renewal | the old objects are retained; both old and new fingerprints are exactly as expected |
| **s5** manual rollback | restores the previous objects and what the virtual server serves; a missing set fails harmlessly; a **tampered backup is refused** |
| **s6** restore after deletion | rollback **reinstalls** a deleted object from its backup PEM, byte-identical |
| **s7** pre-flight failures | missing profile, inheriting profile, ambiguous multi-entry profile, missing entry, missing partition, expired certificate: each fails **with the BIG-IP provably unchanged** |
| **s8** dual RSA+ECDSA | only the named entry changes; a transaction the BIG-IP rejects leaves every profile unchanged and removes the objects it created |
| **s9** auto-rollback | a wrong certificate on a verify endpoint rolls back (exit 3) and restores what is served; `auto_rollback = no`; unreachable endpoints warn or roll back per `verify_unreachable` |
| **s10** retention | after five deployments with `keep = 2`, exactly two backup sets (both sides), two certificate, chain and key versions remain, and the newest is in use; `keep = 0` disables pruning |
| **s11** locking | a live local lock gives exit 6 and changes nothing; a lock **held on the BIG-IP by another host** gives exit 6, shows its owner and is not removed; read-only runs ignore both; stale locks (local and on the BIG-IP) are cleaned; two simultaneous runs: one wins, one gets exit 6 |
| **s12** interruption | `SIGTERM` at six different moments: the exit code is 0, 3 or 130; unless the run reported `UPDATED`, **the previous certificate is in place** (never changed, or rolled back); no staging directory, no local or BIG-IP lock; every profile still points at existing objects; both profiles agree (atomic); a normal run afterwards succeeds |
| **s13** objects-only | no profile configured: fixed-name objects replaced in place; idempotent; rollback restores the previous content |
| **s14** fixed names | `fixed_names = yes` alongside a profile |
| **s15** partition | a non-Common partition: bare profile name resolved, objects created in the partition, pruning and rollback work |
| **s16** SSH trust | unknown host key refused; `accept-new` pins; unreachable host fails fast; wrong key and missing key fail |
| **s17** many deployments | one failure does not stop the rest; exit 1; `--fail-fast`; two `[f5:]` names for one device |
| **s18** lineage | `--lineage` deploys the matching certbot-style certificate and exits 0 for an unmanaged one |
| **s20** manual upload | `f5-cert-install.sh` end to end: an upload is installed and served by the virtual server; a renewal; a run with nothing new does not contact the BIG-IP; a bad upload is rejected and the BIG-IP keeps the previous certificate |
| **s19** local verification | `verify_from = local` against a local TLS server: match passes, mismatch rolls back |
| **s21** lost reply | The reply to the profile switch is dropped **after the BIG-IP committed it** (an `ssh` stand-in discards it): the outcome is read back from the BIG-IP and the deployment completes correctly |
| **s22** lock taken over | Another "host" takes the BIG-IP lock in the middle of a run: the run is fenced at its next step, changes nothing, fails with exit 1, and does not remove the new owner's lock |
| **p1-p10** HA pair (only with `F5_TEST_PEER_HOST`) | p1 `--discover` of both units shows the device group, sync status and virtual servers, and `--write-config` writes a valid draft (both units in one deployment, entries named, verify lines); p2 deploy to the active unit (standby listed first): synced, confirmed, standby `IN_SYNC` with the same objects, saved on the standby, no locks left; re-run is `UPTODATE` + `IN_SYNC`; p3 a pending unsynchronised change refuses the deploy with nothing changed and no backup; p4 a failed verification rolls back and leaves the pair In Sync on the old certificate; p5 `--rollback` restores and synchronises; p6 `sync = no` leaves the standby alone and says so; p7 after a **failover** the same file deploys to the new active unit; p8 `SIGTERM` during the switch: rolled back and the pair left In Sync; p9 nine bad certificates (expired, not yet valid, within `min_days_valid`, key from another certificate, chain from another CA, passphrase-protected key, truncated file, certificate and chain in `cert`, empty key) are each refused with the reason, nothing changed on either unit, no backup, pair still In Sync; then a good certificate deploys, syncs (`IN_SYNC`) and is served; p10 (2.4.0) a server-ssl profile is deployed and synchronised (the standby uses the same object), `--rename-profile` is refused on the standby with the pair left In Sync, runs on the active unit, prints the sync command, and the standby has the new profile after the sync |
| **s23** signal during the switch | `SIGTERM` arrives while the profile switch is running on the BIG-IP: the switch finishes, then the run rolls back and verifies (exit 3); both profiles and the virtual server are back on the previous certificate |
| **s24** server-ssl (2.4.0) | A server-ssl profile in the same deployment as a client-ssl one: `--check` and `--dry-run` name it and change nothing; the deploy switches both in one transaction to the same new objects; the backup inventory lists it; a re-run is `UPTODATE`; `--rollback` and a failed verification both put it back; a server-ssl profile with no certificate of its own, and a missing one, are refused with nothing changed |
| **s25** rename a client-ssl profile (2.4.0) | `--rename-profile` of a date-named profile used by a virtual server (with a server-ssl profile beside it, and a child profile): the dry run lists the virtual server and warns about the child, and changes nothing; the rename makes a copy with the same certificate and settings, moves the virtual server (context kept), keeps the old profile, saves, prints the configuration line to change, and keeps `old-profile.conf` and the undo script on the BIG-IP and here; a second rename to the same name is refused; the undo script moves the virtual server back and deletes the copy; a missing profile and another partition are refused |
| **s26** rename a server-ssl profile (2.4.0) | The same for a server-ssl profile (context `serverside` kept); a deployment then uses the new name and leaves the old profile alone |
| **s27** discovery of server-ssl (2.4.0) | `--discover` lists a server-ssl profile that has a certificate, counts those without; the draft puts it in the same deployment as the client-ssl profile on the same certificate, leaves out the one without a certificate, says to rename the draft, and is a valid configuration |
| **s28** `--json` and run records (2.5.0) | needs `python3` to read the JSON. `--discover --json`, `--check --json` (current: exit 0, `UPTODATE`; outdated: exit 4, `OUTDATED`), `--deploy --json` (the result names the backup set), `--list-backups --json` (that set is listed on the BIG-IP and locally), an unknown deployment (exit 2, still one valid document); stdout is only the JSON, the text is on stderr; read-only actions leave no run record, each `--check` leaves one (mode 0600, with trigger, mode and result), and `F5_CERT_PUSH_TRIGGER` sets the trigger |

## Results for 2.8.0

| Suite | Where | Result |
|---|---|---|
| `f5.sh` (BIG-IP suite), every scenario s1-s28 and p1-p10 | webserver-101, as root, against the lab pair (f5a active, f5b standby, BIG-IP 17.1.3.4 VE) | 508 passed, 0 failed, 0 skipped; both units In Sync afterwards, with no test objects left |
| `gui/tests/e2e-live-lab.sh` | the same | 58 passed. Its first runs found two faults that the emulator had not shown (the host key type, and the other unit's address missing from the reminder); both are fixed, and the emulator now lists addresses as a BIG-IP does |
| `gui/tests/e2e-live.sh`, `gui/tests/e2e-live-ssh.sh` | the same | 20 passed; all passed |
| `offline.sh`, `regress.sh`, `sort.sh` | webserver-101 | 267 passed; 86 passed, 1 skipped; 73 passed |
| `install.sh` | webserver-101, as root | 154 passed |
| `sim.sh single`; `sim.sh pair`, in three parts | webserver-101 | 361 passed; all passed |
| `gui/tests/install-test.sh`; `gui/tests/e2e-install.sh` as root; `gui/tests/e2e-lab-guide.sh` | webserver-101 | 70 passed; 93 passed; 67 passed |
| `go vet`, `go test -race` | webserver-101 | all packages pass |
| `tools/check-docs.py` | Windows, Python 3 | OK |

## Results for the unreleased `--json` / run-record change (M1)

| Suite | Where | Result |
|---|---|---|
| `f5.sh` (BIG-IP suite), every scenario s1-s28 and p1-p10 | webserver-101, as root, against the lab pair (f5a active, f5b standby, BIG-IP 17.1.3.4 VE) | 508 passed, 0 failed, 0 skipped; no cleanup warnings |
| `offline.sh`, `regress.sh`, `sort.sh` | webserver-101 | 266 passed; 86 passed, 1 skipped; 73 passed |
| `sim.sh single`, `sim.sh pair` | webserver-101 | 361 passed; 499 passed |
| `shellcheck -S warning` | webserver-101 | `f5-cert-push.sh`: the same 6 warnings as before, none new |

## Results for 2.4.1

Only `f5-cert-sort.sh` changed (and the version elsewhere), so the BIG-IP suite was not rerun; its 2.4.0
result stands.

| Suite | Where | Result |
|---|---|---|
| `sort.sh` | webserver-101, as a user and as root | 73 passed |
| `offline.sh`, `regress.sh`, `install.sh` | webserver-101 (`install.sh` as root) | 251 passed; 84 passed, 1 skipped; 154 passed |
| `shellcheck -S warning` | webserver-101 | `f5-cert-sort.sh` and `tests/sort.sh` clean |
| `tools/check-docs.py` | Windows, Python 3 | OK |

## Results for 2.4.0

| Suite | Where | Result |
|---|---|---|
| `f5.sh` (BIG-IP suite), every scenario s1-s27 and p1-p10 | webserver-101, as root, against the lab pair (f5a active, f5b standby, BIG-IP 17.1.3.4 VE) | 484 passed, 0 failed, 0 skipped; afterwards both units In Sync, no `zzz-*` LTM objects, backups, staging or locks, and the real profile untouched |
| `f5.sh` new scenarios only (`F5_TEST_ONLY="s24 s25 s26 s27 p10"`) | the same | 81 passed |
| `offline.sh` | webserver-101 (Ubuntu 22.04, bash 5.1, OpenSSL 3.0.2) | 251 passed |
| `regress.sh` | webserver-101 | 84 passed, 1 skipped |
| `install.sh` | webserver-101 | 154 passed |
| `sort.sh` | webserver-101 | 62 passed |
| `sim.sh single` (emulated 17.1.3.4, every scenario but s16) | webserver-101 | 337 passed |
| `sim.sh pair` (emulated 17.1.3.4 pair, every scenario but s16, p1-p10) | webserver-101 | 475 passed |
| `sim.sh pair` with `SIM_VERSION=17.5.1 SIM_QUOTED=1` | webserver-101 | 475 passed (after `group_status` in `f5.sh` was taught the quoted form; the tool itself needed no change) |
| `shellcheck -S warning` | webserver-101 | no new warnings; `f5-cert-sort.sh` and the emulator scripts clean |
| `tools/check-docs.py` | Windows, Python 3 | OK |

The lab pair's licence had lapsed during development, so the new scenarios were written and first run against
the emulator; the live runs above came after the licence was renewed.

## Results for 2.3.1

| Suite | Where | Result |
|---|---|---|
| **The complete lab, as written** | webserver-101, as a new Linux user, against the lab pair (f5a active, f5b standby, BIG-IP 17.1.3.4 VE) | every `bash` block of `docs/LAB.md` 2.3.0 run in order and verbatim (download from GitHub and `SHA256SUMS`, build answering the prompts with the fingerprints compared against each BIG-IP's own, then sections 2-16), with only a person's choices filled in (one download method, the timestamp in section 13). Every result and exit code as the guide says: drafts (a second draft refused, then "already covered"), `--check` exit 4, one deployment `UPDATED` + `IN_SYNC`, four bad sets refused with their reasons before connecting, `--all`, RSA and ECDSA served, rollback `RESTORED` then exit 4 then redeployed, the out-of-sync pair refused with nothing changed, the failover deployment to bigip-b and back, and `remove-lab.sh --cleanup` leaving both units with no lab items, backups, keys, staging or locks, In Sync, and the real profile untouched |
| `offline.sh` | webserver-101 (Ubuntu 22.04, bash 5.1, OpenSSL 3.0.2), as root | 236 passed |
| `install.sh` | webserver-101, as root | 154 passed |
| `regress.sh` | webserver-101, as root | 73 passed |
| `build-lab.sh` stopping part way | webserver-101, against the lab pair | a build that fails after authorising its key prints the `remove-lab.sh --host ... --peer ...` command; that command removes the key from both units |
| `lab/*.sh` | webserver-101 | `bash -n` and `shellcheck -S warning` clean |
| `tools/check-docs.py` | Windows, Python 3 | OK |

## Results for 2.3.0

`f5-cert-push.sh` and `f5-cert-install.sh` behave as in 2.2.4 (version, help text and header comment only), so
the BIG-IP suite was not rerun; its 2.2.2 result stands. The lab scripts changed only in messages and one line
of `lab-env.sh`; the complete lab was last run end to end against the pair on 2.2.4 (from webserver-102,
Ubuntu 24.04, bash 5.2, OpenSSL 3.0.13).

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu 22.04, bash 5.1, OpenSSL 3.0.2), as root | 236 passed |
| `install.sh` | webserver-101, as root | 154 passed |
| `regress.sh` | webserver-101, as root | 73 passed |
| `lab/*.sh` | webserver-101 | `bash -n` and `shellcheck -S warning` clean; the new `lab-env.sh` (with `R`) written and loaded with `source` |
| Example configurations | webserver-101 | `f5-cert-push.conf.example` and `examples/manual-upload/f5-cert-push.conf` accepted by `--list` |
| `tools/check-docs.py` | Windows, Python 3 | OK |

## Results for 2.2.4

`f5-cert-push.sh` and `f5-cert-install.sh` are unchanged apart from the version (BIG-IP suite: see 2.2.2).

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3), as root | 236 passed |
| `install.sh` | webserver-101, as root | 154 passed |
| `regress.sh` | webserver-101, as root | 73 passed |
| `build-lab.sh` with an existing lab directory | webserver-101 (offline) | refused before the prompts and described: a finished lab (built when, for which BIG-IP, contents, size), a half-built one, one it did not make (never deleted); kept on `n`, with `--yes`, and after `y` when the build then stops (an unreachable BIG-IP) |
| `remove-lab.sh --cleanup` with a half-built lab directory | webserver-101, against the lab pair | the other unit found, nothing on either unit, the directory removed |
| `tools/check-docs.py` | Windows, Python 3 | OK |

## Results for 2.2.3

`f5-cert-push.sh` and `f5-cert-install.sh` are unchanged since 2.2.2 apart from the version, so the BIG-IP
suite (`f5.sh`) was not rerun; its 2.2.2 result below stands.

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3), as root | 236 passed |
| `install.sh` | webserver-101, as root | 154 passed |
| `regress.sh` | webserver-101, as root | 73 passed |
| `lab/build-lab.sh` and `lab/remove-lab.sh` | webserver-101, as a new user, against the lab pair | build answering the prompts (host keys confirmed and pinned, tool key created, authorised on and tested against both units, `lab-env.sh` written); the guide's section 1-2 commands; `--cleanup --dry-run`; `--cleanup` (both units and the local files); rebuild reusing the key (`--host`/`--peer`/`--yes`); removal with `--host` only (the standby found from the device group, its key line removed); `--cleanup` of the local leftovers; pair In Sync, nothing left |
| `build-lab.sh` host keys | webserver-101, against the lab pair (nothing built) | a new host key refused without confirmation, with `--yes` and no `--host-fp`, or with a wrong `--host-fp`; pinned after `y` or a matching `--host-fp`, before any login; with real root access: keys confirmed, both units logged in, plan shown, build declined, nothing changed |
| `tools/check-docs.py` | Windows, Python 3 | OK |

## Results for 2.2.2

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3), as root | 236 passed |
| `install.sh` | webserver-101, as root | 154 passed |
| `regress.sh` | webserver-101, as root | 73 passed (the earlier reviews' cases plus H1-H4: long profile entry names, unused certificates in discovery, the key-type endpoint probe, `--validate` with disabled deployments) |
| `f5.sh` s1-s23 + p1-p9 | lab HA pair of BIG-IP 17.1.3.4 VE (f5a active, f5b standby) | **403 passed, 0 failed** |
| `lab/build-lab.sh` and `lab/remove-lab.sh` | webserver-101 against the lab pair | build, refusal of a second build, remove, rebuild, remove: all as expected, pair In Sync afterwards |
| `tools/check-docs.py` | Windows, Python 3 | OK: every document has an up-to-date page and every link resolves |

## Results for 2.2.1

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3) | 236 passed |
| `install.sh` | webserver-101 | 154 passed |
| `regress.sh` | webserver-101, as root | 69 passed (every case of the four reviews, the sync/discovery cases, and the real-permission uploader case) |
| `regress.sh` | the lab BIG-IP itself (bash 4.2.46, OpenSSL 1.0.2za), as root | 69 passed |
| `offline.sh` with `T_SKIP_CERTS=1` | the lab BIG-IP itself | 193 passed |
| `f5.sh` s1-s23 + p1-p9 | lab HA pair of BIG-IP 17.1.3.4 VE (f5a active, f5b standby) | **403 passed, 0 failed** (including the p7 failover and back, and p9: nine bad certificates refused with the pair untouched, then a good one deployed, synced and served) |
| The new G1-G7 cases against the 2.2.0 scripts | webserver-101 | all seven fail, as they should |
| The fourth review's demonstrations | webserver-101 | none reproduces (its unknown-sync case now stops earlier, at the missing baseline commit, which its harness does not set; regress G3 covers the real flow) |

## Results for 2.2.0

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3) | 236 passed |
| `install.sh` | webserver-101 | 154 passed |
| `regress.sh` | webserver-101 | 61 passed, 1 skipped (the root-only case; it passed as root for 2.1.2 and the wrapper is unchanged) |
| `regress.sh` | the lab BIG-IP itself (bash 4.2.46, OpenSSL 1.0.2za), as root | 62 passed |
| `offline.sh` with `T_SKIP_CERTS=1` | the lab BIG-IP itself | 193 passed |
| `f5.sh` s1-s23 + p1-p8 | lab **HA pair** of BIG-IP 17.1.3.4 VE (f5a active, f5b standby, sync-failover group, manual sync) | **342 passed, 0 failed**; p1 and p2 re-run on the final code: 30 passed |

The pair was left as found: f5a active, f5b standby, In Sync, no `zzz-*` objects, locks or staging directories,
and the real profile untouched on both units. p7 failed the pair over to f5b and back.

## Results for 2.1.2

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3) | 236 passed |
| `install.sh` | webserver-101 | 154 passed |
| `regress.sh` | webserver-101, as root | 56 passed (every case of the three reviews, including the real-permission uploader case) |
| `regress.sh` | the lab BIG-IP itself (bash 4.2.46, OpenSSL 1.0.2za), as root | 56 passed (F2's clean-install step is skipped there: the wrapper's chain check needs OpenSSL 1.1) |
| `offline.sh` with `T_SKIP_CERTS=1` | the lab BIG-IP itself | 193 passed |
| `f5.sh` s1-s23 | lab BIG-IP 17.1.3.4 | **277 passed, 0 failed** |
| The third review's own demonstrations (`review-evidence/tests.sh`) | webserver-101 | 4 of its 5 demonstrations no longer reproduce; its F5 test still "passes" only because it calls `trusted_tree` inside `$(...)`, which the wrapper no longer does (regress F5 checks the real message) |
| The new F1-F5 cases against the 2.1.1 scripts | webserver-101 | all five fail, as they should |

## Results for 2.1.1

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3) | 236 passed |
| `install.sh` | webserver-101 | 154 passed |
| `regress.sh` | webserver-101, as root | 51 passed (every case of both reviews, including the real-permission uploader case) |
| `regress.sh` | the lab BIG-IP itself (bash 4.2.46, OpenSSL 1.0.2za), as root | 51 passed |
| `offline.sh` with `T_SKIP_CERTS=1` | the lab BIG-IP itself | 193 passed |
| `f5.sh` s1-s23 | lab BIG-IP 17.1.3.4 | **277 passed, 0 failed** |
| The second review's own demonstrations (`review-evidence/tests.sh`) | webserver-101 | none of its 11 demonstrations reproduces |

## Results for 2.1.0

| Suite | Where | Result |
|---|---|---|
| `offline.sh` | webserver-101 (Ubuntu, bash 5.1, OpenSSL 3) | 236 passed |
| `install.sh` | webserver-101 | 154 passed |
| `regress.sh` | webserver-101, as root | 40 passed (all cases, including the real-permission uploader case) |
| `regress.sh` | the lab BIG-IP itself (bash 4.2.46, OpenSSL 1.0.2za), as root | 40 passed |
| `offline.sh` with `T_SKIP_CERTS=1` | the lab BIG-IP itself | 193 passed |
| `f5.sh` s1-s22 | lab BIG-IP 17.1.3.4 | 262 passed, 6 failed: the 6 were a bug **in the new s12 check** (it read `timeout`'s own exit code 124 instead of the tool's); fixed with `timeout --preserve-status`, then s12 alone: **55 passed** |
| `f5.sh` s23 | lab BIG-IP | 9 passed |
| The first review's own harness (`review-evidence/reproduce.sh`) | webserver-101 | 13 of 14 no longer reproduce. The remaining one ("backup accepted without checksums") only checks that no local `SHA256SUMS` file was written; the backup is in fact refused (see `regress.sh` R10) |

## Old platforms (bash 4.2, OpenSSL 1.0.2)

The script targets bash 4.2 or newer (RHEL 7 class) and the BIG-IP-side scripts run under the BIG-IP's bash 4.2.
The BIG-IP itself is such a platform (bash 4.2.46, OpenSSL 1.0.2za), so the suites can be run **on it** to
exercise that claim: copy `f5-cert-push.sh` and `tests/` to `/var/tmp/` and run

```bash
T_SKIP_CERTS=1 bash tests/offline.sh      # config parsing, validation, selection (no PKI needed)
REGRESS_PKI=/var/tmp/pki bash tests/regress.sh   # with a test PKI made on a modern host (below)
```

`T_SKIP_CERTS=1` skips the certificate cases, because building the test PKI needs OpenSSL 1.1.1 (`req -addext`).
For `regress.sh`, make the PKI on a modern host (`source tests/lib.sh; pki_init DIR; pki_leaf DIR a a.test
DNS:a.test; pki_leaf DIR b b.test DNS:b.test`), copy `DIR` over and point `REGRESS_PKI` at it.

**2.1.0** (bash 4.2.46, OpenSSL 1.0.2za, run as root on the lab BIG-IP): offline 193 passed (1 skipped);
regress **40 of 40 passed**, including the real-permission uploader case (the BIG-IP has `setpriv`). The run
also caught a bash 4.2 difference in a test (an empty array is "unbound" under `set -u` in 4.2), fixed in the
test; the tool's own code always fills that array first.

**2.0.0** (same platform): all 193 non-certificate assertions passed; RSA,
ECDSA, fullchain-only, expired and mismatched-key certificates behaved correctly. It also found a real bug that
the modern-platform tests could not: OpenSSL 1.0.x's `verify -partial_chain` accepts a mismatched chain and exits
0 on failure. The chain check is therefore skipped on OpenSSL older than 1.1.0 (warning, or refusal under
`chain_check = fail`) instead of pretending to verify.

## What the suites do **not** cover

Stated plainly so you can decide how much to trust them:

- **A device whose configuration is not loaded** (mid-restart, a failed load). The refusal is implemented
  (`job_gate`) but could not be produced on the test devices.
- **Device groups with auto-sync enabled**, sync-only groups, and pairs of more than two units. The HA tests
  (p1-p9) use a two-unit sync-failover group with **manual** sync.
- **BIG-IP versions other than 17.1.3.4**, hardware appliances, VIPRION/vCMP and F5OS (rSeries, VELOS)
  tenants. Only the virtual edition (VE) was tested. (A customer has used it on 17.5.1 on an rSeries tenant,
  outside these suites.)
- **Host operating systems other than Ubuntu 22.04 and 24.04** for the full suites (the offline and
  regression suites also ran on the BIG-IP's own CentOS-based shell, bash 4.2, OpenSSL 1.0.2).
- **Chain verification on OpenSSL older than 1.1.0** (deliberately skipped there; see above).
- **Profiles with a key passphrase** (refused by design; the detection path is not tested against a device).
- **A very large number of profiles or objects**, or a slow WAN link to the BIG-IP.
- **Concurrent human changes** to the same profiles during a run.
- **Power loss or `kill -9` mid-run.** Cleanup cannot run; the recovery (stale lock removal, staging sweep) is
  described in the operations guide, and the atomic transaction means the BIG-IP is never left half-switched.

## Static analysis

`shellcheck` 0.11.0 over `f5-cert-push.sh`, `f5-cert-install.sh` and `tests/*.sh` reports **no errors**. In the
two production scripts it reports 10 warnings, all reviewed by hand and none a defect: variables that are set
but not used later, `ls | grep` over directory names already restricted to `YYYYMMDD-HHMMSS`, and a one-item
loop kept for readability. Its notes are of the same kind, plus `a && b || die` patterns where the right-hand
side is the error exit, and functions that are only called from traps or through the remote scripts. For 2.1.2,
`shellcheck` 0.8.0 on webserver-101 again reports no errors, and exactly the same findings as for 2.1.1: the
2.1.2 changes add none. For 2.2.0: no errors; one new note, a false positive (`R_SYNC` is assigned by `define`,
like every other remote script). Run it
yourself: `pip install shellcheck-py` (or your package manager), then
`shellcheck f5-cert-push.sh f5-cert-install.sh tests/*.sh`. The remote scripts are embedded as text; to check
them, extract them (`define R_... <<'REMOTE_EOF'` blocks) and run `bash -n` and shellcheck on each.

## Documentation

`python tools/check-docs.py` checks that the HTML pages match the Markdown (what GitHub shows): every document
has a page, `html/` is exactly what `tools/build-html.py` produces from the current Markdown, and every relative
link and anchor resolves, in the HTML and in the Markdown. Run it after editing any document. The lab scripts
(`lab/`) are checked by shellcheck and exercised by running the lab itself ([LAB.md](LAB.md)).

## Adding a test

Both suites use the helpers in `tests/lib.sh`: `run CMD...` captures `OUT` and `RC`; `expect_rc`, `expect_has`,
`expect_lacks`, `expect_eq`, `expect_true`, `expect_false` assert; `t_case` names the current case. A new
hostile-input case for the parser is one line in `offline.sh`:

```bash
inj "host with a newline-ish thing" host "10.0.0.1%0a"
```

A new BIG-IP scenario belongs in `f5.sh` as a `if want sNN; then ... fi` block; **snapshot the BIG-IP
(`snapshot`) before a failure-path test and assert it is unchanged afterwards**; that is the property that matters.
