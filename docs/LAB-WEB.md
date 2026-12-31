# Lab guide: the web interface

What you can try on the training lab, in the order that works best. Everything is done in the browser; three
exercises also need one command, and they say where to type it. To learn the command line instead, see [LAB.md](LAB.md).

> **Use a lab BIG-IP, not a production one.** The lab makes and removes only objects named `lab-*`, but on an HA pair it
> runs config-sync, which copies the **whole** configuration. **Remove** deletes everything named `lab-*`, whoever made it.

| Exercise | What it shows |
|---|---|
| [1. Build the lab](#1-build-the-lab) | three virtual servers with certificates that are about to be renewed |
| [2. Discover](#2-discover-what-is-on-the-big-ip) | reading a BIG-IP without changing it |
| [3. Draft the configuration](#3-draft-the-configuration) | going from "what is there" to a configuration you review |
| [4. Load the certificates](#4-load-the-renewed-certificates) | files with any name, bundles, a `.pfx` |
| [5. Check](#5-check-what-is-out-of-date) | what is out of date, on both units |
| [6. Deploy one](#6-deploy-one-certificate) | dry run, confirm, sync, and the check of the standby |
| [7. Bad certificates](#7-try-the-bad-certificates) | what is refused, and when |
| [8. Roll back](#8-roll-back-and-forward-again) | undoing a deployment |
| [9. Out of sync](#9-a-pair-that-is-not-in-sync) | why a pair with pending changes is refused (HA pair) |
| [10. Failover](#10-after-a-failover) | nothing to edit when the other unit is active (HA pair) |
| [11. The rest](#11-the-rest-of-the-interface) | notifications, accounts, the audit log |
| [12. Reset or remove](#12-reset-or-remove-the-lab) | starting again, or cleaning up |

## Before you start

1. On **SSH keys**, add the BIG-IP. **For an HA pair add both units**, with the same key. **Test the login** must work on
   each. If one unit is missing, the page tells you.
2. As the manager, turn on **Settings > Training lab**. **Lab** then appears in the menu, for the manager and admins.
3. The pair must be **In Sync**, and you need three unused addresses on the BIG-IP's client-side network.

In this guide the active unit is called `bigip-a` and the standby `bigip-b`. Yours have the names you gave them.

## 1. Build the lab

On **Lab**, choose the active and the standby unit, give the three addresses (or leave them empty: the build then takes
`.201`-`.203` of the BIG-IP's first `/24` self IP), type the active unit's name and press **Build the lab**.

You get:

| Virtual server | Profile | Certificate now | What you were "sent" |
|---|---|---|---|
| `lab-vs1` | `lab-app1-clientssl` | `app1.lab.test` | `app1/`: three files with the CA's own names |
| `lab-vs2` | `lab-app2-clientssl` | `app2.lab.test` | `app2/`: one `.pfx`, password `lab` |
| `lab-vs3` | `lab-wild-clientssl`, two entries: `ecdsa` and `rsa` | `*.lab.test`, twice | `wildcard-ec/` (ECDSA) and `wildcard/` (RSA) |

There are also two certificates nothing uses, and `bad/`, four sets that must be refused. On the **Lab** page, use
**Download all (zip)** and unpack it on your computer.

## 2. Discover what is on the BIG-IP

**Discover**, choose the active unit. It only reads. Find:

- the unit's state (active) and its device group, In Sync;
- the three `lab-` profiles, their certificates, and the virtual server that uses each. `lab-wild-clientssl` is there twice;
- **Certificates no profile uses**: `lab-spare.crt` and `lab-legacy.crt`.

## 3. Draft the configuration

1. **Configuration > Draft from a BIG-IP**, leave **all of them** selected, **Make a draft**, then **Open the draft in the editor**.
2. Look at one certificate and its deployment. Both units are in `f5`, and every deployment is `enabled = no`:

   ```ini
   [deploy:lab-app1-clientssl-bigip-a]
   enabled = no
   f5      = bigip-a, bigip-b
   cert    = lab-app1-clientssl
   profile = lab-app1-clientssl
   ```

3. Change `enabled = no` to `enabled = yes` in the **four** `[deploy:lab-...]` sections. Leave everything else on `no`: the tool
   then never touches it.
4. In `[defaults]`, add the line `min_days_valid = 7`. Exercise 7 uses it.
5. **Review the change**, look at the differences, and save.

`lab-wild-clientssl` has two certificates, so the draft makes two: `lab-wild-clientssl` and `lab-wild-clientssl-2`. The comment
above each one says which certificate it is now: `lab-wild-ec.crt` is the ECDSA one, `lab-wild.crt` the RSA one.

## 4. Load the renewed certificates

On **Certificates**, choose the certificate, pick **all** the files of its folder, press **Check the files**, read what was
found, and **Write the files**. The names do not matter: the certificate that fits the key is found, and the chain is built.

| Certificate | Files |
|---|---|
| `lab-app1-clientssl` | everything in `app1/` |
| `lab-wild-clientssl` (ECDSA) | everything in `wildcard-ec/` |
| `lab-wild-clientssl-2` (RSA) | everything in `wildcard/` |
| `lab-app2-clientssl` | the `.pfx`, after converting it (below) |

Upload the `.pfx` as it is first: it is refused, because it has a password. Convert it on any computer with `openssl`, in the
folder where it is, then upload `app2.pem`, which holds the key, the certificate and the chain together:

```bash
openssl pkcs12 -in app2.lab.test.pfx -passin pass:lab -nodes -out app2.pem
```

Delete `app2.pem` afterwards: the key in it is not protected. Nothing has reached a BIG-IP yet.

## 5. Check what is out of date

**Dashboard > Check every deployment now**. It compares and changes nothing. Every lab deployment is `OUTDATED`, on both
units: your files are newer than what the BIG-IPs use.

## 6. Deploy one certificate

1. **Deploy**, `lab-app1-clientssl-bigip-a`, **Dry run**. Read what would happen. Nothing has changed so far.
2. **Confirm and run**. The result is `UPDATED` for the active unit and `IN_SYNC` for the standby. The tool saved a backup,
   installed the certificate, switched the profile, tested it on `lab-vs1`, synchronised the pair and checked the other unit.
3. Run the check again: `lab-app1` is up to date, the others are not.

If your computer can reach the virtual servers, open `https://` and the address of `lab-vs1` and look at the certificate. The
browser warns, because it does not know the lab's CA. That is expected.

## 7. Try the bad certificates

Upload each set of `bad/` for `lab-app1-clientssl`, as in exercise 4:

| Set | What happens |
|---|---|
| `expired` | refused at the upload: the certificate has expired |
| `wrong-key` | refused at the upload: no certificate matches the key |
| `encrypted-key` | refused at the upload: the key has a passphrase |
| `expires-soon` | accepted at the upload, because it is a valid certificate (3 days left). Write the files, then do a **Dry run**: it is refused, because `min_days_valid` is 7 |

None of them reaches the BIG-IP. **Afterwards load the good files of `app1/` again.**

## 8. Roll back, and forward again

1. Deploy `lab-app2-clientssl-bigip-a`: dry run, then confirm.
2. **Backups**, choose that deployment, **List backups**. The newest set holds what was there before.
3. **Roll back to this set...** on the active unit, and confirm. The result is `RESTORED`: `lab-app2.crt` is back, on both units.
4. Run the check: `lab-app2` is `OUTDATED` again. Leave it so for the next exercise.

## 9. A pair that is not In Sync

*HA pair only.* Make a change on the active unit without synchronising it. Type this **on the active BIG-IP**, as root:

```bash
tmsh modify ltm profile client-ssl lab-app1-clientssl description "unsynced change"
```

Now deploy `lab-app2-clientssl-bigip-a`. The dry run already warns that the group is `Changes Pending`; if you confirm anyway, the
run is refused and nothing changes. A sync would have copied the other change too, and it may be someone's unfinished
work. Synchronise, on the same BIG-IP (your group's name is on the Discover page):

```bash
tmsh run cm config-sync to-group YOUR-GROUP
```

Deploy again: `UPDATED`.

## 10. After a failover

*HA pair only.* Make the active unit standby. Type this **on the active BIG-IP**, as root:

```bash
tmsh run sys failover standby
```

Wait a few seconds, then deploy `lab-wild-clientssl-bigip-a` and `lab-wild-clientssl-2-bigip-a`. The tool finds that `bigip-b` is active now,
changes that one and checks `bigip-a`. (`bigip-a` in a deployment's name is only a name.) Nothing in the configuration had to
change: this is why both units are listed.

Then run the same command on `bigip-b` to go back, and check once more: everything is up to date.

## 11. The rest of the interface

- **Notifications**: what needs attention, for example a deployment that is out of date or a certificate that is about to expire.
- **Accounts**: make a *viewer* and a *user*, sign in as each in another browser, and see which pages and buttons they have.
- **Audit log**: everything you just did, with the time and the account.
- **Configuration**: change a value to nonsense and review it. The tool checks the file first, and does not let you save it.

## 12. Reset or remove the lab

- **Reset the lab** gives the three profiles their first certificates again and deletes what you installed. The files and your
  configuration stay, so a check shows everything `OUTDATED` again, and you can start from exercise 5.
- **Remove the lab** deletes everything named `lab-*` from both units, and the lab's files on this server.

Your configuration is not changed by either. After removing the lab, open **Configuration**, tick **remove this section** at
each `[cert:lab-...]` and `[deploy:lab-...]`, and save. If you added `min_days_valid` only for the lab, remove that too.

## If something goes wrong

| What you see | What to do |
|---|---|
| The build is refused: not In Sync | Look at the pending change on the BIG-IP, synchronise, and build again |
| The build is refused: `lab-*` objects exist | An earlier lab is still there: **Remove the lab** |
| The build stopped part way | **Remove the lab**, then build again |
| "must be reached the same way" | Both units need the same port, account and SSH key: set them on **SSH keys** |
| A lab virtual server did not answer | The address may be in use, or on the wrong network: remove the lab and build it with other addresses |
| "Another run is in progress" | The interface checks the BIG-IPs by itself, the first time a minute after it starts, and changes wait for that: try again shortly |
| A deployment says "not active" after a failover | Wait a few seconds and run it again |
