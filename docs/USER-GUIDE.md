# User guide: updating certificates by hand

For the person who runs the tool **manually** from their own Linux machine (or Windows with WSL) when a
certificate is renewed. Nothing here runs by itself: you start it, you read what it is going to do, you
confirm the result. For an unattended, cron-based setup see [SETUP.md](SETUP.md) and
[MANUAL-UPLOAD.md](MANUAL-UPLOAD.md).

1. [What you need](#1-what-you-need)
2. [One-time setup](#2-one-time-setup)
3. [Create the SSH key](#3-create-the-ssh-key)
4. [Authorise the key on each BIG-IP](#4-authorise-the-key-on-each-big-ip)
5. [Save the certificate files](#5-save-the-certificate-files)
6. [Write the configuration](#6-write-the-configuration) (6.1: [renaming a profile](#61-a-profile-with-an-awkward-name-renaming-it-first))
7. [Renewing a certificate: the routine](#7-renewing-a-certificate-the-routine)
8. [If something is wrong: rolling back](#8-if-something-is-wrong-rolling-back)
9. [High-availability pairs](#9-high-availability-pairs)
10. [Quick reference](#10-quick-reference)

---

> **New to the tool?** The [lab](LAB.md) builds a disposable practice setup on a lab BIG-IP and walks through
> everything in this guide, hands on.

## 1. What you need

Full list, with the tested Linux distributions and BIG-IP versions: [README, System requirements](../README.md#system-requirements).

| Need | Notes |
|---|---|
| A Linux machine, or Windows 10/11 with **WSL** (Ubuntu) | The script is a bash script and was tested on Linux. macOS ships an old bash (3.2) that is too old; install a current one with Homebrew and treat it as untested. Plain Windows without WSL is not supported. |
| `bash` 4.2+, `openssl`, `ssh`, `ssh-keygen` | Already on almost every Linux. Check: `bash --version && openssl version && ssh -V` |
| Network access to each BIG-IP's **management** address on TCP 22 | Ask your network team if unsure. |
| The BIG-IP's `root` account (once) | Needed one time, to add your SSH key. After that the tool logs in with the key. |
| The certificate files from your CA | The server certificate, the intermediate (chain) certificate(s) and the private key. |
| An existing client-ssl profile on the BIG-IP | The tool changes the certificate **inside** an existing profile; it does not create one. A server-ssl profile (the BIG-IP's certificate towards the servers behind it) can be updated in the same run (section 6). |

On Windows, open **Ubuntu (WSL)** and do everything below in that window. Keep the files inside the Linux
home folder (`~`), not under `/mnt/c`, so file permissions work.

## 2. One-time setup

```bash
mkdir -p ~/f5-cert-push/certs ~/f5-cert-push/backups
cd ~/f5-cert-push
curl -fsSL https://github.com/lothortech/f5-cert-push/archive/refs/tags/v2.4.1.tar.gz | tar xz --strip-components=1
# or, from a downloaded copy: tar xzf /path/to/f5-cert-push-2.4.1.tar.gz --strip-components=1
chmod 700 ~/f5-cert-push
chmod 750 f5-cert-push.sh f5-cert-sort.sh
./f5-cert-push.sh --version
```

You end up with:

```
~/f5-cert-push/
    f5-cert-push.sh          the tool
    f5-cert-sort.sh          helper: sorts certificate files you were sent (section 5.2)
    f5-cert-push.conf        your settings (you create it in section 6)
    certs/
        incoming/
            www/             one folder per certificate (section 5)
                cert.pem
                chain.pem
                privkey.pem
    backups/                 the tool puts a copy of what it replaced here
```

The private key is the sensitive part. Keep `~/f5-cert-push` readable only by you (`chmod 700`, as above),
and delete the key files from `certs/` once the BIG-IP is updated and you have a backup elsewhere that your
security policy allows. The tool keeps its own backup copies under `backups/`.

## 3. Create the SSH key

The tool logs in to the BIG-IP with an SSH key. Create one for this tool only.

> **Where each command runs.** The key pair is created on the **Linux machine** that runs f5-cert-push, never on
> the BIG-IP; the private key stays there. Only the one-line **public** key (`.pub`) is added on each BIG-IP.
> Each command block below says where to run it.

**Run on: the Linux machine** (the one that runs f5-cert-push), as yourself:

```bash
ssh-keygen -t ecdsa -b 384 -C "f5-cert-push $(whoami)" -f ~/.ssh/f5_push_ecdsa
```

- When asked for a **passphrase**, you may leave it empty (press Enter twice) or set one. An empty
  passphrase is simplest; a key with no passphrase **is root access to the BIG-IP**, so keep the file private
  (`ssh-keygen` already sets mode 600) and never email or copy it around. If you set a passphrase, see
  "Using a passphrase" below.
- **Use ECDSA (or RSA), not ed25519.** BIG-IP's SSH commonly refuses ed25519 keys without telling you why.

Show the **public** half (still on the Linux machine). This one line is what you give the BIG-IP:

```bash
cat ~/.ssh/f5_push_ecdsa.pub
```

It looks like `ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ... f5-cert-push you`. Never share the file
without `.pub`.

**Using a passphrase.** Start an agent for your session and add the key; the tool then uses the agent:

```bash
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/f5_push_ecdsa
```

and leave the `ssh_key =` line **out** of the configuration.

## 4. Authorise the key on each BIG-IP

Do this once per BIG-IP. **Run on: the BIG-IP**, as root, in its bash shell: from the Linux machine `ssh root@BIGIP_ADDRESS` (or the console); if you land at a `(tmos)#` prompt, type `bash` first. Run these three lines, pasting your `.pub` line inside the quotes:

> **Before you type the root password over SSH:** the first time you connect, `ssh` shows the BIG-IP's
> fingerprint (`ECDSA key fingerprint is SHA256:...`) and asks `Are you sure you want to continue connecting`.
> Compare it with the one the BIG-IP shows on its console (`ssh-keygen -lf /config/ssh/ssh_host_ecdsa_key.pub`,
> or ask whoever has console access) before you answer `yes`, so the password only goes to the real BIG-IP.

```bash
echo 'ecdsa-sha2-nistp384 AAAA...your whole public key line... f5-cert-push you' >> /var/ssh/root/authorized_keys
chmod 600 /var/ssh/root/authorized_keys
restorecon -v /var/ssh/root/authorized_keys
```

The `restorecon` line matters: without it the BIG-IP can silently ignore the key.

Then, back on **the Linux machine** (type `exit` to log out of the BIG-IP), **trust the BIG-IP's identity**
(once per BIG-IP) and test the login. The tool only talks to a BIG-IP whose SSH **host key** you have checked
and saved; that is what stops it from sending keys to an impostor. Replace `10.0.0.11` with the BIG-IP's
management address. **Run on: the Linux machine** (the one that runs f5-cert-push):

```bash
ssh-keyscan -t ecdsa 10.0.0.11 2>/dev/null > ~/bigip-hostkey.txt     # fetch the BIG-IP's host key
ssh-keygen -lf ~/bigip-hostkey.txt                                    # show its fingerprint
```

The second command prints a fingerprint such as `256 SHA256:Xy3k... 10.0.0.11 (ECDSA)`. Now look at the
BIG-IP's own fingerprint: **on the BIG-IP** (bash, as root, from the console or the SSH session you used
above) run `ssh-keygen -lf /config/ssh/ssh_host_ecdsa_key.pub`. The two `SHA256:...` values **must be
identical**. If they differ, stop: something else is answering at that address; ask your network team.

Only if they match, save the key and delete the temporary file, **on the Linux machine**:

```bash
cat ~/bigip-hostkey.txt >> ~/.ssh/known_hosts && rm ~/bigip-hostkey.txt
```

(If `ssh-keygen -lf` says the file "is not a public key file", the file is empty: the address is wrong, or TCP
22 to it is blocked.) Then test the login, **on the Linux machine**:

```bash
ssh -i ~/.ssh/f5_push_ecdsa -o IdentitiesOnly=yes root@10.0.0.11 'tmsh show sys version | head -5'
```

You should see the BIG-IP version and **no password prompt**. If you get "Permission denied (publickey)",
check the three lines above ran as root, that the key is the `ecdsa` one, and read
[OPERATIONS.md](OPERATIONS.md) section 8. If the BIG-IP's SSH access is limited by address
(**System > Platform > SSH IP Allow**), your machine's address must be listed.

## 5. Save the certificate files

### 5.1 Where to put them

One folder per certificate, under `~/f5-cert-push/certs/`. The name is your choice (`www`, `api`,
`wildcard`...). Save the three PEM files there with **these names**:

| File | Content |
|---|---|
| `cert.pem` | the server certificate only |
| `chain.pem` | the intermediate certificate(s) from your CA (leave it out if the CA gave none) |
| `privkey.pem` | the private key, **without** a passphrase |

The folder can be anywhere, as long as the `[cert:]` section points at it (section 6). The sorting helper below
and the draft configuration from `--discover --write-config` both use `~/f5-cert-push/certs/incoming/<name>/`,
so that is the easiest choice for a new setup.

### 5.2 The quick way: let `f5-cert-sort.sh` sort them

CAs and colleagues send certificates under any name (`STAR_example_com.crt`, `DigiCertCA.crt`, `2026.key`,
`bundle.p7b`, a `.pfx`...). `f5-cert-sort.sh` (it comes with the tool) reads them **by content, not by name**,
works out which file is what, and writes the three files with the right names into the right folder:

```bash
cd ~/f5-cert-push
./f5-cert-sort.sh www ~/Downloads/new-cert-files/ --dry-run     # show what it found; writes nothing
./f5-cert-sort.sh www ~/Downloads/new-cert-files/               # write ~/f5-cert-push/certs/incoming/www/
```

`www` is the certificate's name (the folder, and normally the `[cert:www]` section). After it, name the files
you were given, or a folder (every file in it is read). It:

- reads PEM and DER files, bundles, `.p7b`/`.p7c` (PKCS#7) and `.pfx`/`.p12` (PKCS#12: it asks for the
  password, and retries with OpenSSL's `-legacy` option for old files), and Windows (CRLF) line endings;
- picks the certificate that matches the private key (if there are several, the one that expires last), builds
  the chain from it by issuer and signature, and leaves the root out (browsers and the BIG-IP already have it);
- refuses, and writes **nothing**, if there is no key, the key does not match, an intermediate is missing, the key
  has a passphrase, or the certificate has expired. The message says which;
- will not overwrite `cert.pem`/`chain.pem`/`privkey.pem` already in the folder unless you add `--replace`, and
  then moves the old ones to `~/f5-cert-push/certs/previous/www-<time>/` first;
- writes the files readable only by you (0600).

Other options: `--dest DIR` (another folder, for example the one your configuration already uses),
`--allow-no-chain` (a certificate with no intermediate), `--include-root`, and `--ready` for an SFTP upload
folder ([MANUAL-UPLOAD.md](MANUAL-UPLOAD.md)). `./f5-cert-sort.sh --help` lists them all. Then continue with
`./f5-cert-push.sh --validate` (section 7, step 2).

**No files, only the certificate that is on the BIG-IP now?** You do not need them to start: the tool only reads
the files when it deploys a **new** certificate. If you want a copy anyway (to test with, or because the
original files are lost), the BIG-IP keeps them in its file store. On the BIG-IP (bash, as root), list them
with `tmsh list sys file ssl-cert NAME` and `tmsh list sys file ssl-key NAME` (the `cache-path` line is where the
file is), then copy them off with `scp` and sort them as above. They are in PEM; the key is the live private
key, so treat it like one (copy it only to the machine that runs the tool, mode 0600).

The rest of this section is the same job done by hand, for when you want to see each step.

### 5.3 Example: from a download, by hand

Your CA usually sends a zip or several files. Typical names are `www_example_com.crt` (your certificate),
`ca-bundle.crt` or `intermediate.crt` (the chain) and `www.example.com.key` (the key you generated with the
request). Copy them into place:

```bash
mkdir -p ~/f5-cert-push/certs/incoming/www
cd ~/f5-cert-push/certs/incoming/www
cp ~/Downloads/www_example_com.crt   cert.pem
cp ~/Downloads/ca-bundle.crt         chain.pem
cp ~/Downloads/www.example.com.key   privkey.pem
chmod 600 privkey.pem
```

(From Windows, your Downloads folder is at `/mnt/c/Users/<you>/Downloads` inside WSL.)

If the CA gave you **one** file containing the certificate followed by the intermediates (often called
`fullchain.pem` or a "bundle"), save it as `fullchain.pem` instead of `cert.pem` + `chain.pem`; the tool splits
it for you.

### 5.4 What kind of file do I have? Do I need to convert it?

Certificates and keys come in several **formats**, and the file name does not tell you which one you have.
`.crt`, `.cer`, `.pem`, `.key` and `.cert` are only names; the same name can hold different formats, and the
same format can have different names. The tool needs the **PEM** format, which is plain text. If your file is
already PEM you only have to **rename or copy it** to the name in section 5.1 (for example `cp www.crt
cert.pem`). If it is not, it has to be **converted**; renaming a non-PEM file does not work.

**Step 1: look at the file.** Open it in a text editor (Notepad is fine, but do not save it), or run
`head -2 FILE`.

| What you see | Format | What to do |
|---|---|---|
| First line `-----BEGIN CERTIFICATE-----` | PEM certificate | Rename or copy to `cert.pem` (or `chain.pem` for an intermediate). |
| First line `-----BEGIN PRIVATE KEY-----`, `-----BEGIN RSA PRIVATE KEY-----` or `-----BEGIN EC PRIVATE KEY-----` | PEM private key | Rename or copy to `privkey.pem`. |
| `-----BEGIN ENCRYPTED PRIVATE KEY-----`, or a line `Proc-Type: 4,ENCRYPTED` | PEM key **with a passphrase** | Remove the passphrase first (below). The tool refuses these. |
| Several `-----BEGIN CERTIFICATE-----` blocks | PEM bundle | Your certificate first, then the intermediates. Save it as `fullchain.pem`. |
| Unreadable symbols (binary) | DER | Convert it (below). |
| The file is a `.pfx` or `.p12`, or the CA called it a "PKCS#12" or "PFX" bundle | PKCS#12 | Convert it (below). It holds the certificate, the chain and the key together and is protected by a password. |
| First line `-----BEGIN PKCS7-----` or the file is a `.p7b` | PKCS#7 | Convert it (below). Contains certificates only, never the key. |

**Common file types, and what is usually inside**

| Extension | Usually | Check anyway? |
|---|---|---|
| `.pem` | PEM | Rarely wrong, but a `.pem` can hold a cert, a key, or both. Look. |
| `.crt`, `.cert` | PEM certificate, sometimes DER | Yes. |
| `.cer` | DER or PEM, about equally often | **Yes.** |
| `.key` | PEM private key | Yes: it may have a passphrase. |
| `.der` | DER | It is binary: convert. |
| `.pfx`, `.p12` | PKCS#12 | Always convert. |
| `.p7b`, `.p7c` | PKCS#7 (certificates only) | Always convert. |
| `.csr` | A certificate **request**, not a certificate | Not usable here. Do not upload it as `cert.pem`. |

**Step 2: convert if needed.** (`openssl` is installed on Linux and WSL.) These commands read the original
and write a new file; the original is left alone.

```bash
# DER certificate (binary .cer/.crt/.der) -> PEM
openssl x509 -inform der -in site.cer -out cert.pem

# DER private key (binary) -> PEM
openssl pkey -inform der -in site.key -out privkey.pem

# Key with a passphrase -> key without one (asks for the passphrase once)
openssl pkey -in encrypted.key -out privkey.pem

# PFX / PKCS#12 (.pfx, .p12) -> separate PEM files (asks for the bundle's password)
openssl pkcs12 -in site.pfx -nokeys -clcerts -out cert.pem
openssl pkcs12 -in site.pfx -nokeys -cacerts -out chain.pem
openssl pkcs12 -in site.pfx -nocerts -nodes   -out privkey.pem      # -nodes = no passphrase

# PKCS#7 (.p7b) -> PEM certificates (then split: your cert -> cert.pem, the rest -> chain.pem)
openssl pkcs7 -in site.p7b -print_certs -out all-certs.pem
```

If you run `pkcs12` with OpenSSL 3 and see "unsupported" or "legacy" errors on an old `.pfx`, add `-legacy` to
the command.

**Things that trip people up**

- **Keep your certificate first in a bundle.** `fullchain.pem` must start with your server certificate,
  followed by the intermediates. Putting an intermediate first makes the key not match.
- **Do not paste into Notepad and save.** Notepad can add an invisible marker at the start of the file that
  OpenSSL cannot read. If you must copy text, use a plain text editor set to UTF-8 **without** BOM, or rewrite
  the file cleanly: `openssl x509 -in file -out cert.pem`.
- **Include the dashes.** The `-----BEGIN ...-----` and `-----END ...-----` lines are part of the file.
- **Extra text around the PEM blocks** (for example "Bag Attributes" or "subject=" lines, which `openssl
  pkcs12` adds) is best removed, because the tool may refuse it. `openssl x509 -in file -out cert.pem` rewrites
  a certificate cleanly (use `openssl pkey -in file -out privkey.pem` for a key).
- **Never upload a `.csr`.** It is the request you sent to the CA, not the certificate they gave back.
- **Cert and key must belong together.** If you have several of each, 5.5 shows how to check which pair
  matches.

### 5.5 Check the files yourself (optional, and the tool checks again)

```bash
cd ~/f5-cert-push/certs/incoming/www
openssl x509 -in cert.pem -noout -subject -issuer -enddate          # right name, right CA, new expiry?
diff <(openssl x509 -in cert.pem -noout -pubkey) <(openssl pkey -in privkey.pem -pubout) && echo "key matches"
openssl verify -untrusted chain.pem cert.pem                        # needs the root in your system store
```

The tool will refuse to continue if the key does not match, the certificate is expired or too close to expiry,
or the chain does not verify.

## 6. Write the configuration

Copy the example and edit it:

```bash
cd ~/f5-cert-push
cp f5-cert-push.conf.example f5-cert-push.conf     # the example came with the download (section 2)
chmod 600 f5-cert-push.conf                         # private: the tool refuses a file others can change
nano f5-cert-push.conf
```

The example is long and shows every setting. For a first setup it is easier to delete its contents and type in
the small configuration below instead (`nano`: Ctrl+K deletes a line, Ctrl+O saves, Ctrl+X quits).

A small, complete configuration for **one BIG-IP, one certificate, one profile**. Replace `YOURNAME` with
your Linux user name (`whoami`) and use your own addresses and names:

```ini
[defaults]
chain_check              = fail        # refuse a chain that does not verify
min_days_valid           = 7
auto_rollback            = yes         # put the old certificate back if the check afterwards fails
strict_host_key_checking = yes         # only talk to BIG-IPs you trusted in section 4
backup_dir_local         = /home/YOURNAME/f5-cert-push/backups
log_file                 = /home/YOURNAME/f5-cert-push/f5-cert-push.log

[f5:prod-a]
host    = 10.0.0.11                    # the BIG-IP management address
ssh_key = /home/YOURNAME/.ssh/f5_push_ecdsa

[cert:www]
cert          = /home/YOURNAME/f5-cert-push/certs/incoming/www/cert.pem
chain         = /home/YOURNAME/f5-cert-push/certs/incoming/www/chain.pem
key           = /home/YOURNAME/f5-cert-push/certs/incoming/www/privkey.pem
object_prefix = www-example            # the name used for the objects on the BIG-IP

[deploy:www]
f5      = prod-a
cert    = www
profile = www-clientssl                # the existing client-ssl profile on the BIG-IP
verify  = 10.1.10.10:443 www.example.com    # after the change, check this virtual server serves the new cert
```

What each part means:

- `[f5:NAME]` is one BIG-IP. Add one per device.
- `[cert:NAME]` is one certificate: where its files are, and `object_prefix`, the name its objects get on the
  BIG-IP (new objects are named `www-example-cert-<date-time>.pem`, so old ones are never overwritten).
- `[deploy:NAME]` says **which profiles on which BIG-IPs get which certificate**. `f5 = prod-a, prod-b`
  deploys to several BIG-IPs. `profile =` may be repeated for several profiles. `verify =` takes
  `address:port server-name` and is repeatable.
- `server_profile =` (optional, repeatable) names a **server-ssl** profile that should get the same
  certificate, for example when the BIG-IP re-encrypts to the servers behind it and presents this certificate
  to them. It is switched in the **same step** as the client-ssl profiles, backed up, checked and rolled back
  with them. The server-ssl profile must already have a certificate and key of its own (the tool replaces
  them; it does not add one to a profile that has none).
- Write **full paths** (`/home/you/...`), not `~`, and avoid spaces in names. If something is wrong the tool
  prints exactly what it does not like and changes nothing.

To find the profile names on the BIG-IP:

```bash
./f5-cert-push.sh --config f5-cert-push.conf --discover --f5 prod-a
```

It shows each profile with its certificate (name, CN, expiry), chain and key, the virtual servers that use
it, and the unit's device groups and sync status. **Shortcut for a new setup:** write only the `[defaults]`
and `[f5:]` sections, then let the tool draft the rest from what is on the BIG-IPs:

```bash
./f5-cert-push.sh --config f5-cert-push.conf --discover --write-config draft.conf
```

`draft.conf` is your file plus a `[cert:]` and a `[deploy:]` section for every certificate it found in use:
the profiles that share one certificate end up in one deployment (client-ssl as `profile =`, server-ssl as
`server_profile =`), both units of a pair in one deployment, the cert section named after the first profile,
its file paths under `certs/incoming/<name>/` next to the draft, and up to three `verify` lines from the
virtual servers (the others are written as comments, to enable if you want them). Then:

1. Read it. Delete what you do not want managed, check the `verify` lines, and set `enabled = yes` on the rest.
2. Put the certificate files in the folders it names (section 5.2 does this for you).
3. **Make it your configuration:** `mv draft.conf f5-cert-push.conf` (keep a copy of the old one if you had
   one). The tool reads `f5-cert-push.conf` next to it unless you give `--config`; a draft left under its own
   name is never used.
4. `./f5-cert-push.sh --validate`, then `--check` (section 7).

**Later, when someone adds a profile or a virtual server on the BIG-IP:** run the same command again (to a new
file name). It keeps your configuration exactly as it is and adds sections only for profiles no deployment covers
yet; a new virtual server on a profile you already manage needs nothing. Details: OPERATIONS.md, section 2,
["When the BIG-IP changes"](OPERATIONS.md#when-the-big-ip-changes-new-virtual-servers-or-profiles).

Many certificates, many BIG-IPs and several environments (`env = prod` / `env = test`) are all just more
sections; every setting is in [CONFIGURATION.md](CONFIGURATION.md) and a full example is in
`f5-cert-push.conf.example`.

### 6.1 A profile with an awkward name: renaming it first

Profiles are often named after the day they were made (`wildcard-2024-03-11`), which reads wrongly after the
next renewal. The BIG-IP cannot rename a profile, and changing it by hand means editing every virtual server.
The tool does it for you, on the **active** unit, without a moment where a virtual server has no profile:

```bash
./f5-cert-push.sh --rename-profile wildcard-2024-03-11 --to wildcard-clientssl --f5 prod-a --dry-run
./f5-cert-push.sh --rename-profile wildcard-2024-03-11 --to wildcard-clientssl --f5 prod-a
```

1. It copies the profile to the new name with **every setting** (certificate, ciphers, options, parent profile),
   either kind: client-ssl or server-ssl.
2. It moves **every virtual server** that uses the old profile to the new one in **one transaction**: all of them
   move, or none does.
3. It saves the configuration, reads it back to confirm, and keeps the old profile (now unused) so you can go
   back. A copy of both profiles, the list of virtual servers and an **undo script** are kept on the BIG-IP in
   `/shared/cert-backups/_profile-renames/<time>/` and on your machine under `backups/<f5>/_profile-renames/`.

The dry run shows the copy it would load (passphrases hidden) and the transaction. The tool stops without
changing anything if the unit is not active, the profile belongs to an iApp, or the new name already exists
(`--force` uses an existing profile of the same kind as it is). It warns about profiles that inherit from the
old one (`defaults-from`) and iRules that mention its name, which it does not change.

At the end it prints what to do next: the `profile =` / `server_profile =` lines in your configuration to
change to the new name, the config-sync command for a pair, the undo command, and the command to delete the
old profile once you are happy. Rename **before** you deploy a new certificate, then deploy as usual.

## 7. Renewing a certificate: the routine

Do it in a change window, the same way each time. **Nothing changes on the BIG-IP until step 5.** Steps 1 to 4
are read-only. (From the folder `~/f5-cert-push`; add `--config f5-cert-push.conf` if the file is not in
the current folder, which it is here.)

1. **Save the new files** over the old ones in `certs/incoming/<name>/` (section 5).
   `./f5-cert-sort.sh <name> FILES... --replace` does it and keeps the old ones.

2. **Check the files and the configuration. No network.**

   ```bash
   ./f5-cert-push.sh --validate
   ```

   Look for: the right certificate (subject and expiry), `OK`, and no errors. Fix anything it reports first.

3. **Compare with what is on the BIG-IP now. Read-only.**

   ```bash
   ./f5-cert-push.sh --deploy www --check
   ```

   It says, for each BIG-IP, whether the profile already has the new certificate (`UPTODATE`) or not
   (`OUTDATED`, exit code 4: expected before a renewal).

4. **Rehearse. Prints every step, changes nothing.**

   ```bash
   ./f5-cert-push.sh --deploy www --dry-run
   ```

   Read the list: the BIG-IP, the profile, the objects it would create, the verification it would do.

5. **Do it.**

   ```bash
   ./f5-cert-push.sh --deploy www
   ```

   It backs up what is there (on the BIG-IP in `/shared/cert-backups/` and on your machine under `backups/`),
   uploads and installs the new certificate, switches the profile(s) in one step, saves the configuration,
   and checks that the virtual server now serves the new certificate. It prints a summary at the end.
   If the check fails and `auto_rollback = yes`, it puts the old certificate back by itself and tells you
   (exit code 3).

6. **Confirm from outside** (the tool already checked the `verify =` addresses; this is your own check). The
   `-enddate` line should show the new expiry date:

   ```bash
   echo | openssl s_client -connect 10.1.10.10:443 -servername www.example.com 2>/dev/null \
     | openssl x509 -noout -subject -enddate -fingerprint -sha256
   ```

   And open the site in a browser.

7. **Tidy up.** Keep the `backups/` folder. Remove the key from `certs/incoming/<name>/` if your policy says
   so.

Because you run this by hand, there is **no cron job and no automatic push**: the tool does nothing until you
run step 5. Running step 5 again with the same certificate does nothing (`UPTODATE`).

Several deployments at once: `./f5-cert-push.sh --all`, or `--env prod`. Use `--deploy NAME` while you are
learning; it touches exactly one thing.

## 8. If something is wrong: rolling back

Automatic: if the post-change check fails, the tool already rolled back (read its message).

Manual, any time later:

```bash
./f5-cert-push.sh --deploy www --list-backups                 # shows the backup sets, newest first
./f5-cert-push.sh --deploy www --rollback --set 20261005-143015     # choose a set from that list
```

It checks the backup set first (every file present and matching its checksums), puts the previous
certificate back, and then **re-reads the BIG-IP to confirm** every profile and object is exactly as it was:
the summary says `RESTORED` only when that is confirmed. It does not need the new certificate's files, so it
works even if you have already deleted or replaced them. Each backup also contains a
`restore-<time>.sh` you can run directly on the BIG-IP.

## 9. High-availability pairs

Put **both units** of the pair in the configuration and in the deployment:

```ini
[f5:dc1-a]
host    = 10.0.0.11
ssh_key = /home/YOURNAME/.ssh/f5_push_ecdsa
[f5:dc1-b]
host    = 10.0.0.12
ssh_key = /home/YOURNAME/.ssh/f5_push_ecdsa

[deploy:www-dc1]
f5      = dc1-a, dc1-b
cert    = www
profile = www-clientssl
verify  = 10.1.10.10:443 www.example.com
```

Then run the routine in section 7 as usual. The tool:

1. deploys to whichever unit is **active** (after a failover, the other one: nothing to edit);
2. **synchronises the pair** (config-sync) and waits until both units report the same configuration;
3. checks the **standby** now has the new certificate. The summary shows `UPDATED` for the active unit and
   `IN_SYNC` for the standby.

Two things to know:

- **The pair must be In Sync before you start.** If someone changed a unit without syncing, the tool stops
  without changing anything and says so, because a sync would also copy their change. Sort that out first
  (**Device Management > Overview** shows what is pending).
- **Authorise your key on both units** (section 4). Keys are not part of what the pair synchronises.

For several pairs (for example a main data centre and a DR site), make one deployment per pair, each listing
that pair's two units, and give them `env` labels so `--env dc1` or `--env dr` runs one site. If your pair
does not use config-sync, set `sync = no` and list only the active unit; then sync yourself.

## 10. Quick reference

```bash
cd ~/f5-cert-push
./f5-cert-push.sh --validate                          # check files + config (no network)
./f5-cert-push.sh --list                              # what the configuration defines
./f5-cert-push.sh --discover                          # every BIG-IP: groups, sync, profiles, certificates
./f5-cert-push.sh --discover --write-config draft.conf  # ... plus a draft configuration
./f5-cert-push.sh --deploy www --check                # compare with the BIG-IP (read-only)
./f5-cert-push.sh --deploy www --dry-run              # rehearsal (changes nothing)
./f5-cert-push.sh --deploy www                        # do it
./f5-cert-push.sh --deploy www --list-backups
./f5-cert-push.sh --deploy www --rollback --set TIME
./f5-cert-push.sh --rename-profile OLD --to NEW --f5 prod-a --dry-run   # rename a profile (6.1)
./f5-cert-sort.sh www ~/Downloads/files/ --dry-run   # sort files you were sent (5.2)
./f5-cert-push.sh --help
```

| Message | Meaning / fix |
|---|---|
| `Permission denied (publickey)` | The key is not authorised on the BIG-IP (section 4), or it is not an ECDSA/RSA key. |
| `Host key verification failed` | You have not trusted the BIG-IP (section 4), or its host key changed. Compare fingerprints before updating `known_hosts`. |
| `the private key does not match the certificate` | The key is from a different request than the certificate. |
| `does not verify against the supplied chain` | Wrong or old intermediate. Download the current chain from your CA. |
| `the certificate expires in N day(s); min_days_valid is ...` | The new certificate is about to expire; get a newer one. |
| `this BIG-IP is 'standby', not active` | Only the standby is in the deployment. List both units of the pair (section 9). |
| `another run holds the lock` (exit 6) | Someone else (or an earlier run) is using that BIG-IP. Wait; if it is stuck, see [OPERATIONS.md](OPERATIONS.md) section 8. |
| exit 3 | The change was rolled back automatically. The BIG-IP is back on the old certificate. |

Exit codes: `0` success, `1` a failure (the message says why), `2` usage error, `3` the change was rolled back,
`4` `--check` found a certificate that is out of date, `5` CRITICAL: the BIG-IP's state could not be
confirmed (follow the printed instructions and call your BIG-IP administrator; see OPERATIONS.md section 8),
`6` another run is in progress, `130` you interrupted it (Ctrl-C) before anything was changed, or after it
had finished. Interrupting it in the middle of a change is safe: it finishes the step and puts the previous
certificate back (exit 3). After any command, `echo $?` shows its exit code.
