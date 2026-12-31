# Scripts: which one, when, and in what order

f5-cert-push comes with several scripts. This page says what each one is for, when to use it (and when not
to), who runs it, and which guide has the step-by-step instructions. If you are new, read
[Pick your path](#1-pick-your-path) first: it sends you to the one procedure that fits how you get your
certificates.

1. [Pick your path](#1-pick-your-path)
2. [The scripts at a glance](#2-the-scripts-at-a-glance)
3. [The four paths, step by step](#3-the-four-paths-step-by-step)
4. [Each script in detail](#4-each-script-in-detail)
5. [From the lab to production](#5-from-the-lab-to-production)

---

## 1. Pick your path

| Your situation | Path | Main guide |
|---|---|---|
| You want to learn the tool or rehearse a change, on a **lab** BIG-IP | **A. Lab** | [LAB.md](LAB.md), or [LAB-WEB.md](LAB-WEB.md) in the web interface |
| **You** renew certificates by hand (a CA emails you the files) and push them from your own Linux machine | **B. By hand** | [USER-GUIDE.md](USER-GUIDE.md) |
| A Linux server renews certificates **automatically with certbot** (Let's Encrypt or another ACME CA) | **C. certbot** | [SETUP.md](SETUP.md) + [OPERATIONS.md](OPERATIONS.md) |
| Certificates are bought or issued elsewhere and **several people upload them** to a server, which pushes them from cron | **D. Upload server** | [SETUP.md](SETUP.md) + [MANUAL-UPLOAD.md](MANUAL-UPLOAD.md) |

Not sure? Do path A first: it runs on a lab BIG-IP, uses the same commands as the other paths, and leaves
nothing behind.

## 2. The scripts at a glance

| Script | What it does | Use it when | Who runs it, where | Step by step |
|---|---|---|---|---|
| [`f5-cert-push.sh`](../f5-cert-push.sh) | **The tool.** Reads the BIG-IPs, then installs a certificate into their client-ssl (and server-ssl) profiles in one transaction, with backup, verification, rollback and HA sync | Every deployment, check, discovery, rename or rollback | You (paths A, B) or root (paths C, D), on the Linux machine that has SSH to the BIG-IPs | [USER-GUIDE.md](USER-GUIDE.md), [OPERATIONS.md](OPERATIONS.md) |
| [`f5-cert-sort.sh`](../f5-cert-sort.sh) | Turns the files a CA sends (any names; PEM, DER, `.p7b`, `.pfx`) into `cert.pem`, `chain.pem` and `privkey.pem`, checked | The files are not already called `cert.pem`, `chain.pem` and `privkey.pem`, or you are not sure which file is which | Whoever received the files, on any Linux machine with openssl. No BIG-IP access needed | [User guide 5.2](USER-GUIDE.md#52-the-quick-way-let-f5-cert-sortsh-sort-them), [Manual upload 2](MANUAL-UPLOAD.md#2-uploading-a-certificate-operator) |
| [`f5-cert-install.sh`](../f5-cert-install.sh) | Picks up uploads marked `READY`, validates and installs them, then runs `f5-cert-push.sh`; retries a failed push | Path D only: people upload certificates to a server | root, from cron (every 15 minutes), on the upload server | [MANUAL-UPLOAD.md](MANUAL-UPLOAD.md) |
| [`lab/build-lab.sh`](../lab/build-lab.sh) | Builds a disposable lab (`lab-*` objects) on a lab BIG-IP or pair, a lab CA, and the tool's SSH key | Path A only. **Never on a production BIG-IP** | You, on a Linux machine with root SSH to the lab BIG-IP | [Lab 1](LAB.md#1-build-the-lab-it-also-sets-up-the-tools-ssh-access) |
| [`lab/remove-lab.sh`](../lab/remove-lab.sh) | Removes every lab item from the BIG-IP(s) and this machine, at any point | At the end of the lab, or to start the lab again | You, on the machine that built the lab | [Lab 16](LAB.md#16-remove-the-lab) |
| [`f5-cert-push-gui-install.sh`](../f5-cert-push-gui-install.sh) | Installs, upgrades or removes the optional web interface as a service | You would rather work in a browser than at a console (paths B and C) | root, on the Linux machine that has SSH to the BIG-IPs | [Web interface](../gui/README.md) |
| [`examples/gui/certbot-deploy-hook.sh`](../examples/gui/certbot-deploy-hook.sh) | certbot hook for a configuration that the web interface keeps | certbot runs on the same server and the interface owns the configuration | certbot, as root, after each renewal | [With cron and certbot](../gui/README.md#with-cron-and-certbot) |
| `tests/*.sh` | The test suites: offline, regression, install, sorting helper, the BIG-IP suite, and the BIG-IP suite against an emulated BIG-IP (`tests/sim.sh`) | After changing the scripts, or to check a new Linux platform. Not needed to use the tool | A maintainer. `tests/f5.sh` needs a **lab** BIG-IP; the others need none | [TESTING.md](TESTING.md) |
| `tools/build-html.py`, `tools/check-docs.py` | Rebuild the HTML copies of the guides, and check that they match and every link works | After editing any `.md` file | A maintainer, anywhere with Python 3 | [Testing: documentation](TESTING.md#documentation) |

Nothing is ever installed on the BIG-IP: every script that touches one does it over SSH, as root, with a key.

## 3. The four paths, step by step

Each step names the script you run and the section that explains it. Do them in order; the first run of
each path is always read-only or a rehearsal before anything changes.

### Path A: the lab

| Step | Run | Guide |
|---|---|---|
| 1 | Download and check the release (`sha256sum -c SHA256SUMS`) | [Lab 0](LAB.md#0-download-the-files) |
| 2 | `lab/build-lab.sh`: build the lab and set up the tool's SSH key | [Lab 1-2](LAB.md#1-build-the-lab-it-also-sets-up-the-tools-ssh-access) |
| 3 | Save the "renewed" certificates the lab left for you: renamed, and a `.pfx` converted, by hand (outside the lab, `f5-cert-sort.sh` does this in one command) | [Lab 4](LAB.md#4-save-the-certificate-files-you-were-sent) |
| 4 | `f5-cert-push.sh --discover --write-config`: draft the configuration from what is on the BIG-IP | [Lab 5-7](LAB.md#5-write-the-starting-configuration-just-the-big-ips) |
| 5 | `f5-cert-push.sh --validate`, then `--check`: no changes | [Lab 8-9](LAB.md#8-check-the-files-and-the-configuration-no-network) |
| 6 | `f5-cert-push.sh --dry-run`, then a real deploy | [Lab 10-12](LAB.md#10-rehearse-then-deploy-one-certificate) |
| 7 | `f5-cert-push.sh --rollback`, then forward again; an out-of-sync pair; a failover | [Lab 13-15](LAB.md#13-roll-back-and-forward-again) |
| 8 | `lab/remove-lab.sh --cleanup`: remove everything | [Lab 16](LAB.md#16-remove-the-lab) |

### Path B: by hand, from your own Linux machine

One-time:

| Step | Run | Guide |
|---|---|---|
| 1 | Download into `~/f5-cert-push` | [User guide 2](USER-GUIDE.md#2-one-time-setup) |
| 2 | `ssh-keygen`: a key for the tool only | [User guide 3](USER-GUIDE.md#3-create-the-ssh-key) |
| 3 | Authorise the key on each BIG-IP (once, with your admin access) | [User guide 4](USER-GUIDE.md#4-authorise-the-key-on-each-big-ip) |
| 4 | `f5-cert-push.sh --discover --write-config draft.conf`, check it, rename it to `f5-cert-push.conf` | [User guide 6](USER-GUIDE.md#6-write-the-configuration) |
| 5 | Optional: `f5-cert-push.sh --rename-profile` for a profile named after a date | [User guide 6.1](USER-GUIDE.md#61-a-profile-with-an-awkward-name-renaming-it-first) |

Each renewal:

| Step | Run | Guide |
|---|---|---|
| 1 | `f5-cert-sort.sh NAME ~/Downloads/files/ --replace`: the new files into `certs/incoming/NAME/` | [User guide 5.2](USER-GUIDE.md#52-the-quick-way-let-f5-cert-sortsh-sort-them) |
| 2 | `f5-cert-push.sh --validate`, `--deploy NAME --check`, `--dry-run`, then `--deploy NAME` | [User guide 7](USER-GUIDE.md#7-renewing-a-certificate-the-routine) |
| 3 | If something is wrong: `f5-cert-push.sh --deploy NAME --rollback --set TIME` | [User guide 8](USER-GUIDE.md#8-if-something-is-wrong-rolling-back) |

### Path C: a certbot server

| Step | Run | Guide |
|---|---|---|
| 1 | Download, install into `/opt/f5-cert-push` | [Setup 0](SETUP.md#0-download-the-files), [Setup 4.1](SETUP.md#41-install-the-tools) (skip the upload folders and accounts, 4.2-4.3) |
| 2 | The tool's SSH key, authorised and its host key pinned on each BIG-IP | [Setup 5](SETUP.md#5-ssh-key-and-trust), [Setup 6](SETUP.md#6-big-ip-setup) |
| 3 | `/etc/f5-cert-push.conf`, with each `[cert:]` pointing at certbot's folder: `le_dir = /etc/letsencrypt/live/NAME` | [Setup 7](SETUP.md#7-configuration-file), [CONFIGURATION.md](CONFIGURATION.md) |
| 4 | `f5-cert-push.sh --validate`, `--all --check`, one `--dry-run` and one real deploy by hand | [Setup 8](SETUP.md#8-first-run-prove-it-then-schedule-it) |
| 5 | The certbot deploy hook: `f5-cert-push.sh --lineage "$RENEWED_LINEAGE" --quiet` | [Operations 3.1](OPERATIONS.md#31-from-certbot) |
| 6 | A daily `f5-cert-push.sh --all --check --quiet` from cron or monitoring (exit 4 = out of date) | [Operations 3.2](OPERATIONS.md#32-catch-drift-a-scheduled-check) |

`f5-cert-sort.sh` and `f5-cert-install.sh` are not used on this path: certbot already writes the files the
tool reads.

### Path D: an upload server

Administrator, one-time:

| Step | Run | Guide |
|---|---|---|
| 1 | Download, install into `/opt/f5-cert-push`, create the upload folders (mode 3770) and accounts | [Setup 0-4](SETUP.md#0-download-the-files), [Manual upload 1](MANUAL-UPLOAD.md#1-one-time-setup-administrator) |
| 2 | The tool's SSH key, authorised and its host key pinned on each BIG-IP | [Setup 5-6](SETUP.md#5-ssh-key-and-trust) |
| 3 | `/etc/f5-cert-push.conf`, with `le_dir = /etc/f5-certs/NAME/current` | [Setup 7](SETUP.md#7-configuration-file) |
| 4 | `f5-cert-install.sh --dry-run`, then one real upload and push by hand | [Setup 8](SETUP.md#8-first-run-prove-it-then-schedule-it), [Manual upload 3](MANUAL-UPLOAD.md#3-running-it-by-hand) |
| 5 | The cron file: `f5-cert-install.sh --quiet` every 15 minutes | [Setup 8.4](SETUP.md#84-schedule-it) |

Operator, each certificate:

| Step | Run | Guide |
|---|---|---|
| 1 | `f5-cert-sort.sh NAME files/ --dest ~/upload/NAME` on your machine (or `--dest` the upload folder `--ready` on the server) | [Manual upload 2](MANUAL-UPLOAD.md#2-uploading-a-certificate-operator) |
| 2 | Upload `cert.pem`, `chain.pem`, `privkey.pem` by SFTP, then create `READY` **last** | [Manual upload 2](MANUAL-UPLOAD.md#2-uploading-a-certificate-operator) |
| 3 | Within 15 minutes the cron run installs and pushes it; a `FAILED` file in the folder says why if it did not | [Common rejections](MANUAL-UPLOAD.md#common-rejections) |
| 4 | Going back to the previous certificate, if needed | [Manual upload 5](MANUAL-UPLOAD.md#5-going-back-to-a-previous-certificate) |

## 4. Each script in detail

### f5-cert-push.sh

The only script that changes a production BIG-IP. Everything else prepares files for it or runs it.

| You want to | Run | Changes the BIG-IP? |
|---|---|---|
| Check the configuration and certificate files | `--validate` | No (no network) |
| See the profiles, certificates, virtual servers and sync status | `--discover [--f5 NAME]` | No |
| Draft a configuration from what is there | `--discover --write-config FILE` | No |
| Know whether a BIG-IP is out of date | `--deploy NAME --check` or `--all --check` (exit 4 = out of date) | No |
| See exactly what a deploy would do | `--deploy NAME --dry-run` | No |
| Deploy | `--deploy NAME` (or `--env LABEL`, `--all`, `--lineage DIR`) | Yes, in one transaction, rolled back if verification fails |
| Give a profile a better name | `--rename-profile OLD --to NEW --f5 NAME` (try `--dry-run` first) | Yes; keeps the old profile and an undo script |
| Go back to before a run | `--deploy NAME --list-backups`, then `--deploy NAME --rollback --set TIME` | Yes |

Every option and exit code: [README: Actions](../README.md#actions), [Exit codes](../README.md#exit-codes).
Every setting: [CONFIGURATION.md](CONFIGURATION.md). Day-to-day use, rollback, HA pairs, troubleshooting:
[OPERATIONS.md](OPERATIONS.md).

**Do not** run it against a pair that is not In Sync (it refuses), edit the profiles by hand while it runs,
or point `le_dir` at an upload folder.

### f5-cert-sort.sh

```bash
f5-cert-sort.sh NAME FILE|DIR... [--dest DIR] [--replace] [--ready] [--dry-run]
```

`NAME` is the certificate's folder and, normally, its `[cert:NAME]` section. It finds the certificate that
matches the key, builds the chain by signature (not by file name), leaves out the root, checks the result, and
only then writes. Without `--dest` it writes to `~/f5-cert-push/certs/incoming/NAME/`. Use `--dry-run` to see
what it found; `--replace` to overwrite an earlier set (the old files are kept); `--ready` when writing straight
into an upload folder of path D. A `.pfx` asks for its password, so run it at a terminal.

It does not contact a BIG-IP and does not deploy: run `f5-cert-push.sh` (path B) or let the upload server do it
(path D) afterwards. Details: [User guide 5.2](USER-GUIDE.md#52-the-quick-way-let-f5-cert-sortsh-sort-them).

### f5-cert-install.sh

Run by cron as root on the upload server; by hand only to test or to see the state:

```bash
sudo /opt/f5-cert-push/f5-cert-install.sh --status      # installed certificates and upload folders
sudo /opt/f5-cert-push/f5-cert-install.sh --dry-run     # validate what is waiting, change nothing
sudo /opt/f5-cert-push/f5-cert-install.sh               # install what is waiting and push now
```

It refuses to run if the upload area can be changed by anyone but root, and skips an upload folder that is not
root-owned and sticky. Options and exit codes: [Manual upload 4](MANUAL-UPLOAD.md#4-options). Not used on paths
A, B or C.

### lab/build-lab.sh and lab/remove-lab.sh

Lab only: everything they create on the BIG-IP is named `lab-*`, and `remove-lab.sh` removes every `lab-*`
item it finds, whoever made it. **Do not run either on a BIG-IP that has objects of its own named `lab-*`.**
`build-lab.sh` asks you to confirm each BIG-IP's SSH host key before logging in; `remove-lab.sh --cleanup` can
be run at any point, even after a lab that stopped halfway, and `remove-lab.sh --reset` puts the lab back to its
starting certificates instead. The web interface can run both ([The lab pages](../gui/README.md#the-lab-pages)). Options: `--help` of each, and
[The lab scripts](LAB.md#the-lab-scripts).

### The test suites and the documentation tools

For maintainers. Before changing a script, run the suites that need no BIG-IP (`tests/offline.sh`,
`tests/regress.sh`, `tests/install.sh` as root, `tests/sort.sh`, and `tests/sim.sh` for the BIG-IP scenarios
against an emulated BIG-IP); before a release, also `tests/f5.sh` against a lab BIG-IP or pair. After editing a
document, run `python tools/build-html.py` and then `python tools/check-docs.py`. See [TESTING.md](TESTING.md).

## 5. From the lab to production

The lab uses the same tool and the same commands; what changes is the BIG-IP, the key and the configuration.

1. Run `lab/remove-lab.sh --cleanup`. It also removes the lab's SSH key from the BIG-IPs and this machine.
2. Pick path B, C or D above and follow its one-time steps: a **new** key for the tool, authorised on the
   production BIG-IPs, and their host keys pinned.
3. Draft the configuration from the production BIG-IP with `--discover --write-config`, as in the lab, and
   check every deployment before renaming the draft.
4. Prove it read-only first (`--validate`, `--check`), rehearse with `--dry-run`, and deploy one certificate by
   hand before scheduling anything.
