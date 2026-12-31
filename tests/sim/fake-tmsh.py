#!/usr/bin/env python3
"""A stand-in for a BIG-IP's tmsh, for tests/sim.sh. Not a BIG-IP: a model of the
parts of LTM and device management that f5-cert-push and tests/f5.sh use, with the
output formats they parse, and the BIG-IP's own refusals (a key that does not match
its certificate, an object still in use, two entries of one key type, a missing
reference). Each emulated unit is a directory (SIM_DEV) holding state.json and its
file store; the units of a pair share SIM_ROOT.

    fake-tmsh.py [-q] COMMAND...      one command
    fake-tmsh.py [-q]                 commands from stdin (cd /, transactions)
    fake-tmsh.py --admin DEV set KEY JSON | get KEY      (test harness)
    fake-tmsh.py --openssl ARGS...    s_client stand-in (the data plane)
"""
import copy
import datetime
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

DEV = os.environ.get("SIM_DEV", "")
ROOT = os.path.dirname(DEV.rstrip("/")) if DEV else ""
BASE_EPOCH = 1796205600  # 2026-12-02 10:00:00 UTC

CLIENT_DEFAULTS = {
    "alert-timeout": "indefinite", "app-service": "none", "cache-size": "262144",
    "ciphers": "DEFAULT", "description": "none", "inherit-certkeychain": "false",
    "options": "{ dont-insert-empty-fragments no-tlsv1.3 }", "renegotiation": "enabled",
    "server-name": "none", "sni-default": "false",
}
SERVER_DEFAULTS = {
    "alert-timeout": "indefinite", "app-service": "none", "cert": "none", "chain": "none",
    "ciphers": "DEFAULT", "description": "none", "key": "none", "passphrase": "none",
    "options": "{ dont-insert-empty-fragments no-tlsv1.3 }", "peer-cert-mode": "ignore",
    "server-name": "none",
}
REF_KEYS = ("cert", "chain", "key", "defaults-from")
PROFILE_PROPS = set(CLIENT_DEFAULTS) | set(SERVER_DEFAULTS) | {"cert-key-chain", "defaults-from", "inherit-certkeychain"}
FILE_PROPS = {"fingerprint", "expiration-date", "subject", "key-type", "key-size", "cache-path"}


def names_props(rest, known):
    """Split 'NAME prop prop' / 'prop prop' (a listing of every object)."""
    if rest and rest[0] not in known:
        return rest[:1], rest[1:]
    return [], rest


class TmshError(Exception):
    pass


# ---------------------------------------------------------------- state
def lock():
    fd = os.open(os.path.join(ROOT, ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def load(dev):
    with open(os.path.join(dev, "state.json")) as f:
        return json.load(f)


def store(dev, st):
    p = os.path.join(dev, "state.json")
    with open(p + ".tmp", "w") as f:
        json.dump(st, f, indent=1, sort_keys=True)
    os.replace(p + ".tmp", p)


def clock():
    p = os.path.join(ROOT, "clock")
    n = int(open(p).read()) + 1 if os.path.exists(p) else 1
    open(p, "w").write(str(n))
    return n


def cfg_hash(st):
    c = st["cfg"]
    h = {"certs": {k: [v["fp"], v["subject"], v["exp"], v.get("chainfps", [])] for k, v in c["certs"].items()},
         "keys": {k: v["pub"] for k, v in c["keys"].items()},
         "profiles": c["profiles"], "virtuals": c["virtuals"], "rules": c["rules"],
         "partitions": c["partitions"], "other": c["other"]}
    return hashlib.sha256(json.dumps(h, sort_keys=True).encode()).hexdigest()


# ---------------------------------------------------------------- names
def fq(name, part="Common"):
    if name in ("none", ""):
        return "none"
    if name.startswith("/"):
        return name
    return "/%s/%s" % (part, name)


def split(fqn):
    _, p, b = fqn.split("/", 2)
    return p, b


def show(fqn, folder):
    """A name as tmsh prints it from FOLDER ('/Common' or '/')."""
    if fqn == "none" or not fqn.startswith("/"):
        return fqn
    if folder == "/":
        return fqn[1:]
    if fqn.startswith(folder + "/"):
        return fqn[len(folder) + 1:]
    return fqn


def resolve(cfg, name, kind, part="Common"):
    """A reference: relative names resolve in PART, then in Common."""
    if name in ("none", ""):
        return "none"
    if name.startswith("/"):
        return name
    for p in (part, "Common"):
        cand = "/%s/%s" % (p, name)
        if lookup(cfg, kind, cand) is not None:
            return cand
    return "/%s/%s" % (part, name)


def lookup(cfg, kind, n):
    if kind == "cert":
        return cfg["certs"].get(n)
    if kind == "key":
        return cfg["keys"].get(n)
    if kind == "profile":
        for t in ("client-ssl", "server-ssl"):
            if n in cfg["profiles"][t]:
                return cfg["profiles"][t][n]
        return cfg["other"].get(n)
    return None


# ---------------------------------------------------------------- openssl helpers
def ossl(*args, inp=None):
    r = subprocess.run(["openssl"] + list(args), input=inp, capture_output=True)
    return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")


def pem_blocks(path):
    txt = open(path, errors="replace").read()
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", txt, re.S)


def cert_info(path):
    blocks = pem_blocks(path)
    if not blocks:
        rc, out, _ = ossl("x509", "-inform", "DER", "-in", path)
        if rc != 0:
            return None
        blocks = [out.strip()]
    fps = []
    for b in blocks:
        rc, out, _ = ossl("x509", "-noout", "-fingerprint", "-sha256", inp=b.encode())
        if rc != 0:
            return None
        fps.append(out.strip().split("=", 1)[1])
    leaf = blocks[0].encode()
    _, end, _ = ossl("x509", "-noout", "-enddate", inp=leaf)
    _, subj, _ = ossl("x509", "-noout", "-subject", "-nameopt", "RFC2253", inp=leaf)
    _, pub, _ = ossl("x509", "-noout", "-pubkey", inp=leaf)
    _, der, _ = ossl("pkey", "-pubin", "-outform", "PEM", inp=pub.encode())
    exp = datetime.datetime.strptime(end.strip().split("=", 1)[1].replace("  ", " "), "%b %d %H:%M:%S %Y %Z")
    return {"fp": "SHA256/" + fps[0], "chainfps": fps, "subject": subj.strip().split("=", 1)[1] if "=" in subj else "",
            "exp": int(exp.replace(tzinfo=datetime.timezone.utc).timestamp()),
            "pub": hashlib.sha256(der.encode()).hexdigest()}


def key_info(path):
    rc, pub, _ = ossl("pkey", "-in", path, "-pubout", "-passin", "pass:")
    if rc != 0:
        return None
    _, der, _ = ossl("pkey", "-pubin", "-outform", "PEM", inp=pub.encode())
    _, txt, _ = ossl("pkey", "-pubin", "-noout", "-text", inp=pub.encode())
    kt = "ec-private" if ("ASN1 OID" in txt or "NIST CURVE" in txt) else "rsa-private"
    return {"pub": hashlib.sha256(der.encode()).hexdigest(), "type": kt}


# ---------------------------------------------------------------- tokens
def tokenize(line):
    line = line.replace("{", " { ").replace("}", " } ")
    lx = shlex.shlex(line, posix=True)
    lx.whitespace_split = True
    lx.commenters = ""
    return list(lx)


def parse_block(toks, i):
    """toks[i] is the token after '{'. Returns (ordered dict, index after '}')."""
    out = {}
    while i < len(toks) and toks[i] != "}":
        k = toks[i]
        if i + 1 < len(toks) and toks[i + 1] == "{":
            sub, i = parse_block(toks, i + 2)
            out[k] = sub
        elif i + 1 < len(toks) and toks[i + 1] == "}":
            out[k] = None
            i += 1
        else:
            out[k] = toks[i + 1] if i + 1 < len(toks) else None
            i += 2
    return out, i + 1


def parse_args(toks):
    """key value | key { block } | key OP { block } (cert-key-chain, profiles)."""
    out = []
    i = 0
    while i < len(toks):
        k = toks[i]
        if k in ("cert-key-chain", "profiles") and i + 1 < len(toks) and toks[i + 1] != "{":
            op = toks[i + 1]
            if op == "none":
                out.append((k, op, {}))
                i += 2
                continue
            if i + 2 >= len(toks) or toks[i + 2] != "{":
                raise TmshError("Syntax Error: \"%s %s\" needs a block" % (k, op))
            blk, i = parse_block(toks, i + 3)
            out.append((k, op, blk))
        elif i + 1 < len(toks) and toks[i + 1] == "{":
            blk, i = parse_block(toks, i + 2)
            out.append((k, "set", blk))
        else:
            if i + 1 >= len(toks):
                raise TmshError("Syntax Error: \"%s\" requires a value" % k)
            out.append((k, "set", toks[i + 1]))
            i += 2
    return out


# ---------------------------------------------------------------- listing
def fmt_value(k, v, folder):
    if k in REF_KEYS:
        return show(v, folder)
    if v is not None and " " in v and not v.startswith("{") and not v.startswith('"'):
        return '"%s"' % v
    return v


def render_profile(t, name, p, folder, props=None):
    lines = ["ltm profile %s %s {" % (t, show(name, folder))]
    keys = sorted(p.keys()) if not props else [k for k in sorted(props)]
    for k in keys:
        if k not in p:
            continue
        v = p[k]
        if k == "cert-key-chain":
            lines.append("    cert-key-chain {")
            for e in sorted(v):
                lines.append("        %s {" % e)
                for ek in sorted(v[e]):
                    lines.append("            %s %s" % (ek, show(v[e][ek], folder) if ek in REF_KEYS else v[e][ek]))
                lines.append("        }")
            lines.append("    }")
        else:
            lines.append("    %s %s" % (k, fmt_value(k, v, folder)))
    lines.append("}")
    return lines


def render_virtual(name, v, folder, props=None):
    lines = ["ltm virtual %s {" % show(name, folder)]
    allp = {"destination": None, "ip-protocol": None, "profiles": None, "description": None}
    keys = sorted(props) if props else sorted(allp)
    for k in keys:
        if k == "profiles":
            lines.append("    profiles {")
            for pn in sorted(v["profiles"]):
                ctx = v["profiles"][pn]
                if ctx == "all":
                    lines.append("        %s { }" % show(pn, folder))
                else:
                    lines += ["        %s {" % show(pn, folder), "            context %s" % ctx, "        }"]
            lines.append("    }")
        elif k == "destination":
            lines.append("    destination %s" % show(v["destination"], folder))
        elif k in v:
            lines.append("    %s %s" % (k, v[k]))
    lines.append("}")
    return lines


def one_line(lines):
    return " ".join(l.strip() for l in lines)


# ---------------------------------------------------------------- the emulator
class Tmsh:
    def __init__(self, st):
        self.st = st
        self.cfg = st["cfg"]
        self.folder = "/Common"
        self.txn = None
        self.out = []
        self.changed = False

    # ---- helpers
    def err(self, msg):
        raise TmshError(msg)

    def partitions(self):
        return self.cfg["partitions"]

    def objects(self, kind, recursive):
        """(fqname, obj) for a listing from the current folder."""
        if kind == "cert":
            src = self.cfg["certs"]
        elif kind == "key":
            src = self.cfg["keys"]
        elif kind == "virtual":
            src = self.cfg["virtuals"]
        elif kind == "rule":
            src = self.cfg["rules"]
        else:
            src = self.cfg["profiles"][kind]
        for n in sorted(src):
            if self.folder == "/" or split(n)[0] == self.folder[1:]:
                yield n, src[n]

    def check_ckc(self, name, ckc):
        types = {}
        for e, ent in ckc.items():
            c, k, h = ent.get("cert", "none"), ent.get("key", "none"), ent.get("chain", "none")
            for kind, ref in (("cert", c), ("key", k), ("cert", h)):
                if ref != "none" and lookup(self.cfg, kind, ref) is None:
                    self.err("01070712:3: Values (%s) specified for ssl profile (%s): foreign key index (%s_file_object) "
                             "do not point at an item that exists in the database." % (ref, name, kind))
            if c != "none" and k != "none":
                if self.cfg["certs"][c]["pub"] != self.cfg["keys"][k]["pub"]:
                    self.err("01071ac3:3: Key and certificate do not match for profile %s, cert-key-chain entry %s." % (name, e))
                kt = self.cfg["keys"][k]["type"]
                if kt in types:
                    self.err("010717e3:3: Client SSL profile (%s): cannot contain more than one set of same certificate/key type." % name)
                types[kt] = e

    def check_server(self, name, p):
        for kind, ref in (("cert", p.get("cert", "none")), ("key", p.get("key", "none")), ("cert", p.get("chain", "none"))):
            if ref != "none" and lookup(self.cfg, kind, ref) is None:
                self.err("01070712:3: Values (%s) specified for ssl profile (%s): foreign key index (%s_file_object) "
                         "do not point at an item that exists in the database." % (ref, name, kind))
        c, k = p.get("cert", "none"), p.get("key", "none")
        if c != "none" and k != "none" and self.cfg["certs"][c]["pub"] != self.cfg["keys"][k]["pub"]:
            self.err("01071ac3:3: Key and certificate do not match for profile %s." % name)

    def ref_users(self, ref):
        users = []
        for t in ("client-ssl", "server-ssl"):
            for pn, p in self.cfg["profiles"][t].items():
                if t == "client-ssl" and p.get("inherit-certkeychain") == "true":
                    continue
                vals = []
                if t == "client-ssl":
                    for ent in p.get("cert-key-chain", {}).values():
                        vals += [ent.get("cert"), ent.get("key"), ent.get("chain")]
                else:
                    vals += [p.get("cert"), p.get("key"), p.get("chain")]
                if ref in vals:
                    users.append(pn)
        return users

    # ---- dispatch
    def run(self, toks):
        if not toks:
            return
        if toks[0] == "-q":
            toks = toks[1:]
        if not toks:
            return
        if toks[0] == "cd":
            self.folder = "/" if toks[1] == "/" else toks[1].rstrip("/")
            return
        if toks[:3] == ["create", "cli", "transaction"]:
            self.txn = []
            return
        if toks[:3] == ["submit", "cli", "transaction"]:
            q, self.txn = self.txn or [], None
            saved = copy.deepcopy(self.st)
            try:
                for t in q:
                    self.run(t)
            except TmshError:
                self.st.clear()
                self.st.update(saved)
                self.cfg = self.st["cfg"]
                raise
            return
        verb = toks[0]
        if self.txn is not None and verb in ("modify", "create", "delete", "install"):
            self.txn.append(toks)
            return
        fn = getattr(self, "v_" + verb.replace("-", "_"), None)
        if fn is None:
            self.err('Syntax Error: "%s" unknown command' % verb)
        fn(toks[1:])

    # ---- show
    def v_show(self, a):
        s = " ".join(a)
        st = self.st
        if s.startswith("sys version"):
            self.out += ["", "Sys::Version", "Main Package", "  Product     BIG-IP",
                         "  Version     %s" % st["version"], "  Build       0.0.6", "  Edition     Point Release 4", ""]
        elif s.startswith("sys mcp-state"):
            self.out += ["sys mcp-state {", "    end-platform-id-received true",
                         "    last-load %s" % st["lastload"], "    phase %s" % st["phase"], "}"]
        elif s.startswith("sys failover"):
            self.out += ["Failover %s for 3d 04:05:06" % st["failover"]]
        elif s.startswith("cm sync-status"):
            self.show_sync("field-fmt" in a)
        elif s.startswith("cm device-group"):
            for g in sorted(st["groups"]):
                for m in st["groups"][g]["members"]:
                    c = self.member(m)["commit"]
                    t = datetime.datetime.fromtimestamp(BASE_EPOCH + c["n"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    self.out += ["cm device-group-device %s:%s {" % (g, m), "    commit-id-originator %s" % c["orig"],
                                 "    commit-id-time %s" % t, "    device %s" % m, "    device-group %s" % g, "}"]
        else:
            self.err('Syntax Error: "show %s" is not supported by the simulator' % s)

    def member(self, name):
        if name == self.st["name"]:
            return self.st
        return load(self.st["peers"][name])

    def group_status(self, g):
        grp = self.st["groups"][g]
        if grp["type"] != "sync-failover" or len(grp["members"]) < 2:
            return "In Sync"
        hs = {cfg_hash(self.member(m)) for m in grp["members"]}
        return "In Sync" if len(hs) == 1 else "Changes Pending"

    def show_sync(self, ff):
        st = self.st
        groups = sorted(st["groups"])
        ha = any(len(st["groups"][g]["members"]) > 1 for g in groups)
        stat = [(g, self.group_status(g)) for g in groups if ha]
        overall = "Standalone" if not ha else ("In Sync" if all(s == "In Sync" for _, s in stat) else "Changes Pending")
        text = {"In Sync": "All devices in the device group are in sync",
                "Changes Pending": "There is a possible change conflict between %s and the other devices." % st["name"]}
        details = []
        if ha:
            for m in sorted(st["peers"]):
                details.append("%s: connected (for 86400 seconds)" % m)
            for g, s in stat:
                details.append("%s (%s): %s" % (g, s, text[s]))
        if ff:
            self.out.append("cm sync-status {")
            self.out.append("    color %s" % ("green" if overall in ("In Sync", "Standalone") else "yellow"))
            for i, d in enumerate(details):
                self.out.append(('    details.%d.details "%s"' if st.get("quote_details") else "    details.%d.details %s") % (i, d))
            self.out += ["    mode %s" % ("high-availability" if ha else "standalone"), "    status %s" % overall, "}"]
        else:
            self.out += ["-" * 60, "CentMgmt::Sync Status", "-" * 60, "Status    %s" % overall,
                         "Mode      %s" % ("high-availability" if ha else "standalone"), ""]
            if details:
                self.out += ["-" * 30, "Details", "-" * 30] + details

    # ---- list
    def v_list(self, a):
        rec = "recursive" in a
        ol = "one-line" in a
        a = [x for x in a if x not in ("recursive", "one-line")]
        if a[:2] == ["cm", "device"]:
            for d in sorted([self.st["name"]] + list(self.st["peers"])):
                ip = self.st.get("mgmt", {}).get(d, "none")
                self.out.append("cm device %s { hostname %s management-ip %s self-device %s unicast-address { { effective-ip management-ip effective-port cap ip management-ip } } }" % (d, d, ip, "true" if d == self.st["name"] else "false"))
            return
        if a[:2] == ["cm", "device-group"]:
            names = a[2:3] if len(a) > 2 else sorted(self.st["groups"])
            for g in names:
                if g not in self.st["groups"]:
                    self.err("01020036:3: The requested device group (/Common/%s) was not found." % g)
                grp = self.st["groups"][g]
                ls = ["cm device-group %s {" % g, "    auto-sync %s" % grp["auto"], "    devices {"]
                ls += ["        %s { }" % m for m in grp["members"]]
                ls += ["    }", "    type %s" % grp["type"], "}"]
                self.out += [one_line(ls)] if ol else ls
            return
        if a[:2] == ["auth", "partition"]:
            for p in (a[2:3] or self.partitions()):
                if p not in self.partitions():
                    self.err("01020036:3: The requested partition (%s) was not found." % p)
                self.out += ["auth partition %s {" % p, "    default-route-domain 0", "}"]
            return
        if a[:2] == ["sys", "file"]:
            kind = {"ssl-cert": "cert", "ssl-key": "key"}[a[2]]
            names, props = names_props(a[3:], FILE_PROPS)
            if names:
                n = fq(names[0], self.folder[1:] if self.folder != "/" else "Common")
                o = lookup(self.cfg, kind, n)
                if o is None:
                    self.err("01020036:3: The requested %s (%s) was not found." % ("Certificate File Object" if kind == "cert" else "Key File Object", n))
                items = [(n, o)]
            else:
                items = list(self.objects(kind, rec))
            for n, o in items:
                ls = ["sys file ssl-%s %s {" % (kind, show(n, self.folder))]
                if kind == "cert":
                    vals = {"expiration-date": str(o["exp"]), "fingerprint": o["fp"], "subject": '"%s"' % o["subject"],
                            "cache-path": "/config/filestore/" + o["file"].split("config/filestore/", 1)[1]}
                else:
                    vals = {"key-type": o["type"], "key-size": "2048" if o["type"] == "rsa-private" else "256",
                            "cache-path": "/config/filestore/" + o["file"].split("config/filestore/", 1)[1]}
                for k in sorted(props or vals):
                    if k in vals:
                        ls.append("    %s %s" % (k, vals[k]))
                ls.append("}")
                self.out += [one_line(ls)] if ol else ls
            return
        if a[:2] == ["ltm", "profile"]:
            t = a[2]
            if t not in ("client-ssl", "server-ssl"):
                return
            names, props = names_props(a[3:], PROFILE_PROPS)
            if names:
                n = fq(names[0], self.folder[1:] if self.folder != "/" else "Common")
                if n not in self.cfg["profiles"][t]:
                    self.err("01020036:3: The requested %s Profile (%s) was not found." % ("ClientSSL" if t == "client-ssl" else "ServerSSL", n))
                items = [(n, self.cfg["profiles"][t][n])]
            else:
                items = list(self.objects(t, rec))
            for n, p in items:
                ls = render_profile(t, n, p, self.folder, props or None)
                self.out += [one_line(ls)] if ol else ls
            return
        if a[:2] == ["ltm", "virtual"]:
            rest = a[2:]
            names = [x for x in rest if x not in ("destination", "profiles", "ip-protocol", "description")]
            props = [x for x in rest if x in ("destination", "profiles", "ip-protocol", "description")]
            if names:
                n = fq(names[0])
                if n not in self.cfg["virtuals"]:
                    self.err("01020036:3: The requested Virtual Server (%s) was not found." % n)
                items = [(n, self.cfg["virtuals"][n])]
            else:
                items = list(self.objects("virtual", rec))
            for n, v in items:
                ls = render_virtual(n, v, self.folder, props or None)
                self.out += [one_line(ls)] if ol else ls
            return
        if a[:2] == ["ltm", "rule"]:
            for n, r in self.objects("rule", rec):
                self.out += ["ltm rule %s {" % show(n, self.folder)] + r.splitlines() + ["}"]
            return
        if a[:2] == ["sys", "application"]:
            return
        self.err('Syntax Error: "list %s" is not supported by the simulator' % " ".join(a))

    # ---- install / delete crypto
    def v_install(self, a):
        if a[:2] != ["sys", "crypto"] or a[4] != "from-local-file":
            self.err('Syntax Error: "install %s"' % " ".join(a))
        kind, name, src = a[2], fq(a[3]), a[5]
        if not os.path.isfile(src):
            self.err("01070712:3: File not found: %s" % src)
        if kind == "cert":
            info = cert_info(src)
            if info is None:
                self.err("01070712:3: Unable to parse certificate %s" % src)
        else:
            info = key_info(src)
            if info is None:
                self.err("01070313:3: Unable to read the key in %s (unsupported format or passphrase-protected)" % src)
        part, base = split(name)
        if part not in self.partitions():
            self.err("01020036:3: The requested folder (/%s) was not found." % part)
        sub = "certificate_d" if kind == "cert" else "certificate_key_d"
        d = os.path.join(DEV, "config", "filestore", "files_d", part + "_d", sub)
        os.makedirs(d, exist_ok=True)
        table = self.cfg["certs"] if kind == "cert" else self.cfg["keys"]
        old = table.get(name)
        n = clock()
        dst = os.path.join(d, ":%s:%s_%d_1" % (part, base, 100000 + n))
        shutil.copyfile(src, dst)
        if old and os.path.exists(old["file"]) and old["file"] != dst:
            os.remove(old["file"])
        info["file"] = dst
        table[name] = info
        self.changed = True

    def v_delete(self, a):
        if a[:2] == ["sys", "crypto"]:
            kind, name = a[2], fq(a[3])
            table = self.cfg["certs"] if kind == "cert" else self.cfg["keys"]
            if name not in table:
                self.err("01020036:3: The requested %s (%s) was not found." % (kind, name))
            users = self.ref_users(name)
            if users:
                self.err("01070621:3: The %s (%s) is in use by ssl profile (%s)." % (kind, name, users[0]))
            try:
                os.remove(table[name]["file"])
            except OSError:
                pass
            del table[name]
        elif a[:2] == ["ltm", "profile"]:
            t, name = a[2], fq(a[3])
            if name not in self.cfg["profiles"].get(t, {}):
                self.err("01020036:3: The requested profile (%s) was not found." % name)
            for vn, v in self.cfg["virtuals"].items():
                if name in v["profiles"]:
                    self.err("01070083:3: Profile %s is in use by virtual server %s." % (name, vn))
            for tt in ("client-ssl", "server-ssl"):
                for pn, p in self.cfg["profiles"][tt].items():
                    if p.get("defaults-from") == name:
                        self.err("01070093:3: Profile %s is the parent of profile %s." % (name, pn))
            del self.cfg["profiles"][t][name]
        elif a[:2] == ["ltm", "virtual"]:
            name = fq(a[2])
            if name not in self.cfg["virtuals"]:
                self.err("01020036:3: The requested Virtual Server (%s) was not found." % name)
            del self.cfg["virtuals"][name]
        elif a[:2] == ["auth", "partition"]:
            p = a[2]
            for t in self.cfg["certs"], self.cfg["keys"], self.cfg["virtuals"], self.cfg["profiles"]["client-ssl"], self.cfg["profiles"]["server-ssl"]:
                if any(split(n)[0] == p for n in t):
                    self.err("01070829:3: Folder /%s is not empty." % p)
            self.cfg["partitions"].remove(p)
        elif a[:2] == ["ltm", "rule"]:
            self.cfg["rules"].pop(fq(a[2]), None)
        else:
            self.err('Syntax Error: "delete %s"' % " ".join(a))
        self.changed = True

    # ---- create / modify
    def v_create(self, a):
        if a[:2] == ["auth", "partition"]:
            if a[2] not in self.cfg["partitions"]:
                self.cfg["partitions"].append(a[2])
            self.changed = True
            return
        if a[:2] == ["ltm", "profile"]:
            t, name = a[2], fq(a[3])
            self.make_profile(t, name, parse_args(a[4:]))
            self.changed = True
            return
        if a[:2] == ["ltm", "virtual"]:
            name = fq(a[2])
            v = {"destination": "", "ip-protocol": "tcp", "profiles": {}}
            for k, op, val in parse_args(a[3:]):
                if k == "destination":
                    v["destination"] = fq(val)
                elif k == "profiles":
                    for pn, blk in val.items():
                        v["profiles"][resolve(self.cfg, pn, "profile")] = (blk or {}).get("context", "all")
                else:
                    v[k] = val
            for pn in v["profiles"]:
                if lookup(self.cfg, "profile", pn) is None:
                    self.err("01020036:3: The requested profile (%s) was not found." % pn)
            self.cfg["virtuals"][name] = v
            self.changed = True
            return
        self.err('Syntax Error: "create %s"' % " ".join(a))

    def make_profile(self, t, name, args):
        if name in self.cfg["profiles"][t]:
            self.err("01020066:3: The requested profile (%s) already exists in partition %s." % (name, split(name)[0]))
        part = split(name)[0]
        parent = None
        for k, op, val in args:
            if k == "defaults-from":
                parent = resolve(self.cfg, val, "profile", part)
        if t == "client-ssl":
            base = dict(CLIENT_DEFAULTS)
            if parent and parent in self.cfg["profiles"]["client-ssl"]:
                base.update(copy.deepcopy(self.cfg["profiles"]["client-ssl"][parent]))
                base["inherit-certkeychain"] = "true"
            base["defaults-from"] = parent or "none"
        else:
            base = dict(SERVER_DEFAULTS)
            if parent and parent in self.cfg["profiles"]["server-ssl"]:
                base.update(copy.deepcopy(self.cfg["profiles"]["server-ssl"][parent]))
            base["defaults-from"] = parent or "none"
        base["app-service"] = "none"
        base["description"] = "none"
        p = base
        if parent and lookup(self.cfg, "profile", parent) is None:
            self.err("01070712:3: The parent profile (%s) does not exist." % parent)
        self.apply_profile_args(t, name, p, [x for x in args if x[0] != "defaults-from"], creating=True)
        self.cfg["profiles"][t][name] = p

    def apply_profile_args(self, t, name, p, args, creating=False):
        part = split(name)[0]
        for k, op, val in args:
            if k == "cert-key-chain":
                ckc = p.setdefault("cert-key-chain", {})
                if op == "replace-all-with":
                    ckc = {}
                    p["cert-key-chain"] = ckc
                for e, blk in (val or {}).items():
                    if op == "modify" and e not in ckc:
                        self.err("01020036:3: The requested cert-key-chain entry (%s) was not found in %s." % (e, name))
                    if op == "delete":
                        ckc.pop(e, None)
                        continue
                    ent = dict(ckc.get(e, {"cert": "none", "chain": "none", "key": "none"}))
                    for ek, ev in (blk or {}).items():
                        ent[ek] = resolve(self.cfg, ev, "cert" if ek in ("cert", "chain") else ("key" if ek == "key" else ""), part) if ek in ("cert", "chain", "key") else ev
                    ent.setdefault("chain", "none")
                    ckc[e] = ent
                p["inherit-certkeychain"] = "false"
            elif k in ("cert", "chain", "key"):
                p[k] = resolve(self.cfg, val, "key" if k == "key" else "cert", part)
            elif k == "defaults-from":
                p[k] = resolve(self.cfg, val, "profile", part)
            else:
                p[k] = val
        if t == "client-ssl":
            if p.get("inherit-certkeychain") != "true":
                self.check_ckc(name, p.get("cert-key-chain", {}))
        else:
            self.check_server(name, p)

    def v_modify(self, a):
        if a[:2] == ["ltm", "profile"]:
            t, name = a[2], fq(a[3])
            if name not in self.cfg["profiles"].get(t, {}):
                self.err("01020036:3: The requested %s Profile (%s) was not found." % ("ClientSSL" if t == "client-ssl" else "ServerSSL", name))
            p = copy.deepcopy(self.cfg["profiles"][t][name])
            self.apply_profile_args(t, name, p, parse_args(a[4:]))
            self.cfg["profiles"][t][name] = p
        elif a[:2] == ["ltm", "virtual"]:
            name = fq(a[2])
            if name not in self.cfg["virtuals"]:
                self.err("01020036:3: The requested Virtual Server (%s) was not found." % name)
            v = copy.deepcopy(self.cfg["virtuals"][name])
            for k, op, val in parse_args(a[3:]):
                if k == "profiles":
                    for pn, blk in (val or {}).items():
                        f = resolve(self.cfg, pn, "profile")
                        if op == "delete":
                            if f not in v["profiles"]:
                                self.err("01070712:3: Profile %s is not attached to virtual server %s." % (f, name))
                            del v["profiles"][f]
                        elif op == "add":
                            if lookup(self.cfg, "profile", f) is None:
                                self.err("01020036:3: The requested profile (%s) was not found." % f)
                            v["profiles"][f] = (blk or {}).get("context", "all")
                else:
                    v[k] = val
            ssl = [pn for pn in v["profiles"] if pn in self.cfg["profiles"]["client-ssl"] and v["profiles"][pn] in ("clientside", "all")]
            if not ssl and any(pn in self.cfg["profiles"]["client-ssl"] for pn in self.cfg["virtuals"][name]["profiles"]):
                pass  # the BIG-IP allows a virtual server without a client-ssl profile
            self.cfg["virtuals"][name] = v
        else:
            self.err('Syntax Error: "modify %s"' % " ".join(a))
        self.changed = True

    # ---- run, save, load
    def v_run(self, a):
        if a[:3] == ["cm", "config-sync", "to-group"]:
            g = a[3]
            if g not in self.st["groups"]:
                self.err("01070710:3: Device group %s does not exist." % g)
            if self.st.get("inject", {}).get("sync_noop"):
                return
            for m in self.st["groups"][g]["members"]:
                if m == self.st["name"]:
                    continue
                pdev = self.st["peers"][m]
                peer = load(pdev)
                newcfg = copy.deepcopy(self.cfg)
                for tbl in ("certs", "keys"):
                    for o in newcfg[tbl].values():
                        rel = os.path.relpath(o["file"], DEV)
                        dst = os.path.join(pdev, rel)
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        shutil.copyfile(o["file"], dst)
                        o["file"] = dst
                fs = os.path.join(pdev, "config", "filestore")
                keep = {o["file"] for tbl in ("certs", "keys") for o in newcfg[tbl].values()}
                for dp, _, fns in os.walk(fs):
                    for fn in fns:
                        if os.path.join(dp, fn) not in keep:
                            os.remove(os.path.join(dp, fn))
                peer["cfg"] = newcfg
                peer["commit"] = dict(self.st["commit"])
                store(pdev, peer)
                Tmsh(peer).write_conf(pdev)   # the peer loads and saves what it received
            return
        if a[:3] == ["sys", "failover", "standby"]:
            if self.st["failover"] != "active":
                return
            self.st["failover"] = "standby"
            for m, pdev in self.st["peers"].items():
                peer = load(pdev)
                peer["failover"] = "active"
                store(pdev, peer)
            return
        self.err('Syntax Error: "run %s"' % " ".join(a))

    def v_save(self, a):
        if a[:2] != ["sys", "config"]:
            self.err('Syntax Error: "save %s"' % " ".join(a))
        inj = self.st.get("inject", {})
        if inj.get("save_fail", 0) > 0:
            inj["save_fail"] -= 1
            self.err("01070734:3: Configuration error: saving the configuration failed (injected)")
        self.out.append("Saving running configuration...")
        self.out.append("  /config/bigip.conf")
        self.write_conf()

    def write_conf(self, dev=None):
        dev = dev or DEV
        saved, self.folder = self.folder, "/Common"
        ls = []
        for t in ("client-ssl", "server-ssl"):
            for n, p in sorted(self.cfg["profiles"][t].items()):
                ls += render_profile(t, n, p, "/Common")
        for n, v in sorted(self.cfg["virtuals"].items()):
            ls += render_virtual(n, v, "/Common")
        for n in sorted(self.cfg["certs"]):
            ls += ["sys file ssl-cert %s {" % show(n, "/Common"), "}"]
        for n in sorted(self.cfg["keys"]):
            ls += ["sys file ssl-key %s {" % show(n, "/Common"), "}"]
        self.folder = saved
        os.makedirs(os.path.join(dev, "config"), exist_ok=True)
        with open(os.path.join(dev, "config", "bigip.conf"), "w") as f:
            f.write("\n".join(ls) + "\n")

    def v_load(self, a):
        if a[:3] != ["sys", "config", "merge"] or a[3] != "file":
            self.err('Syntax Error: "load %s"' % " ".join(a))
        path, verify = a[4], "verify" in a[5:]
        if not os.path.isfile(path):
            self.err("01070710:3: Cannot open file %s" % path)
        saved = copy.deepcopy(self.st)
        try:
            self.merge(open(path).read().splitlines())
        except TmshError:
            self.st.clear()
            self.st.update(saved)
            self.cfg = self.st["cfg"]
            raise
        if verify:
            self.out.append("Validating configuration...")
            self.out.append("  %s" % path)
            self.st.clear()
            self.st.update(saved)
            self.cfg = self.st["cfg"]
            return
        self.out.append("Loading configuration...")
        self.out.append("  %s" % path)
        self.changed = True

    def merge(self, lines):
        i = 0
        while i < len(lines):
            line = lines[i].rstrip()
            if not line.strip():
                i += 1
                continue
            m = re.match(r"^ltm profile (client-ssl|server-ssl) (\S+) \{$", line)
            if not m:
                self.err('Syntax Error: "%s" unexpected at the top level of %s' % (line.strip(), "the merge file"))
            t, name = m.group(1), fq(m.group(2))
            props, i = self.parse_listing(lines, i + 1)
            self.merge_profile(t, name, props)
        return

    def parse_listing(self, lines, i):
        out = {}
        while i < len(lines):
            s = lines[i].strip()
            if s == "}":
                return out, i + 1
            if s.endswith("{ }"):
                out[s[:-3].strip()] = {}
                i += 1
            elif s.endswith("{") and not s.startswith("options"):
                sub, i = self.parse_listing(lines, i + 1)
                out[s[:-1].strip()] = sub
            else:
                k, _, v = s.partition(" ")
                if v.startswith('"') and v.endswith('"') and len(v) > 1:
                    v = v[1:-1]
                out[k] = v
                i += 1
        self.err("Syntax Error: unterminated block in the merge file")

    def merge_profile(self, t, name, props):
        part = split(name)[0]
        if part not in self.partitions():
            self.err("01020036:3: The requested folder (/%s) was not found." % part)
        existing = self.cfg["profiles"][t].get(name)
        p = copy.deepcopy(existing) if existing else dict(CLIENT_DEFAULTS if t == "client-ssl" else SERVER_DEFAULTS)
        for k, v in props.items():
            if k == "cert-key-chain":
                ckc = {}
                for e, ent in v.items():
                    ckc[e] = {ek: (resolve(self.cfg, ev, "key" if ek == "key" else "cert", part) if ek in ("cert", "chain", "key") else ev)
                              for ek, ev in ent.items()}
                    ckc[e].setdefault("chain", "none")
                p[k] = ckc
            elif k in ("cert", "chain", "key"):
                p[k] = resolve(self.cfg, v, "key" if k == "key" else "cert", part)
            elif k == "defaults-from":
                p[k] = resolve(self.cfg, v, "profile", part)
                if p[k] != "none" and lookup(self.cfg, "profile", p[k]) is None:
                    self.err("01070712:3: The parent profile (%s) does not exist." % p[k])
            else:
                p[k] = v
        if t == "client-ssl":
            if p.get("inherit-certkeychain") != "true":
                self.check_ckc(name, p.get("cert-key-chain", {}))
        else:
            self.check_server(name, p)
        self.cfg["profiles"][t][name] = p


# ---------------------------------------------------------------- the data plane
def s_client(argv):
    """openssl s_client -connect HOST:PORT [-servername N] [-cipher C] ...: print the
    certificate (and chain, with -showcerts) the virtual server at HOST:PORT presents."""
    try:
        target = argv[argv.index("-connect") + 1]
    except (ValueError, IndexError):
        return 1
    cipher = argv[argv.index("-cipher") + 1] if "-cipher" in argv else ""
    sys.stdin.read()
    host, port = target.rsplit(":", 1)
    units = [DEV] + list(load(DEV)["peers"].values())
    for u in units:
        st = load(u)
        if st["failover"] != "active":
            continue
        for vn, v in st["cfg"]["virtuals"].items():
            if v["destination"].rsplit("/", 1)[-1] != "%s:%s" % (host, port):
                continue
            for pn, ctx in v["profiles"].items():
                p = st["cfg"]["profiles"]["client-ssl"].get(pn)
                if p is None or ctx not in ("clientside", "all"):
                    continue
                ents = list(p.get("cert-key-chain", {}).values())
                kt = lambda e: st["cfg"]["keys"].get(e.get("key"), {}).get("type", "")
                want = "ec-private" if "aECDSA" in cipher else ("rsa-private" if "aRSA" in cipher else "")
                pick = [e for e in ents if kt(e) == want] if want else ([e for e in ents if kt(e) == "rsa-private"] or ents)
                if not pick:
                    sys.stderr.write("no shared cipher\n")
                    return 1
                e = pick[0]
                c = st["cfg"]["certs"].get(e["cert"])
                if not c:
                    return 1
                pem = "".join(b + "\n" for b in pem_blocks(c["file"]))
                if "-showcerts" in argv and e.get("chain", "none") != "none" and e["chain"] in st["cfg"]["certs"]:
                    pem += "".join(b + "\n" for b in pem_blocks(st["cfg"]["certs"][e["chain"]]["file"]))
                sys.stdout.write("CONNECTED(00000003)\n---\nCertificate chain\n" + pem + "---\n")
                return 0
    sys.stderr.write("connect: Connection refused\nconnect:errno=111\n")
    return 1


# ---------------------------------------------------------------- main
def init(root, mode, version):
    """Create the emulated unit(s) under ROOT: 'single' (bigip-a, standalone) or 'pair'
    (bigip-a active, bigip-b standby, one sync-failover group with manual sync, In Sync)."""
    global DEV, ROOT
    ROOT = root
    os.makedirs(os.path.join(root, "hosts"), exist_ok=True)
    gen = os.path.join(root, "default")
    os.makedirs(gen, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=localhost.localdomain",
                    "-keyout", gen + "/default.key", "-out", gen + "/default.crt"], capture_output=True, check=True)
    units = [("dev-a", "bigip-a.lab", "192.0.2.11", "active")]
    if mode == "pair":
        units.append(("dev-b", "bigip-b.lab", "192.0.2.12", "standby"))
    names = [u[1] for u in units]
    for d, name, host, fo in units:
        dev = os.path.join(root, d)
        for sub in ("config/filestore", "run", "vartmp", "shared", "home"):
            os.makedirs(os.path.join(dev, sub), exist_ok=True)
        groups = {"device_trust_group": {"type": "sync-only", "auto": "enabled", "members": names}}
        if mode == "pair":
            groups["dg-failover"] = {"type": "sync-failover", "auto": "disabled", "members": names}
        st = {"name": name, "version": version, "failover": fo, "phase": "running", "lastload": "full-config-load-succeed",
              "quote_details": False, "groups": groups, "inject": {}, "mgmt": {u[1]: u[2] for u in units},
              "peers": {n2: os.path.join(root, d2) for d2, n2, _, _ in units if n2 != name},
              "commit": {"orig": names[0], "n": 0},
              "cfg": {"partitions": ["Common"], "certs": {}, "keys": {}, "virtuals": {}, "rules": {},
                      "other": {"/Common/tcp": "tcp", "/Common/http": "http"},
                      "profiles": {"client-ssl": {}, "server-ssl": {}}}}
        DEV = dev
        tm = Tmsh(st)
        tm.v_install(["sys", "crypto", "key", "default.key", "from-local-file", gen + "/default.key"])
        tm.v_install(["sys", "crypto", "cert", "default.crt", "from-local-file", gen + "/default.crt"])
        cp = dict(CLIENT_DEFAULTS)
        cp.update({"defaults-from": "none", "cert-key-chain": {"default": {"cert": "/Common/default.crt", "chain": "none", "key": "/Common/default.key"}}})
        st["cfg"]["profiles"]["client-ssl"]["/Common/clientssl"] = cp
        sp = dict(SERVER_DEFAULTS)
        sp["defaults-from"] = "none"
        st["cfg"]["profiles"]["server-ssl"]["/Common/serverssl"] = sp
        store(dev, st)
        with open(os.path.join(root, "hosts", host), "w") as f:
            f.write(dev + "\n")
    return 0


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["--init"]:
        return init(argv[1], argv[2], argv[3] if len(argv) > 3 else "17.1.3.4")
    if argv[:1] == ["--admin"]:
        dev, op = argv[1], argv[2]
        global ROOT
        ROOT = os.path.dirname(dev.rstrip("/"))
        fd = lock()
        st = load(dev)
        if op == "set":
            st[argv[3]] = json.loads(argv[4])
            store(dev, st)
        elif op == "get":
            print(json.dumps(st.get(argv[3])))
        os.close(fd)
        return 0
    if argv[:1] == ["--openssl"]:
        fd = lock()
        try:
            return s_client(argv[1:])
        finally:
            os.close(fd)
    if not DEV:
        sys.stderr.write("fake-tmsh: SIM_DEV is not set\n")
        return 2
    fd = lock()
    try:
        st = load(DEV)
        h0 = cfg_hash(st)
        tm = Tmsh(st)
        rc = 0
        if [x for x in argv if x != "-q"]:
            cmds = [argv]
        else:
            cmds = [tokenize(l) for l in sys.stdin.read().splitlines() if l.strip()]
        for c in cmds:
            try:
                tm.run(c)
            except TmshError as e:
                if tm.out:
                    print("\n".join(tm.out))
                    tm.out = []
                print(str(e), file=sys.stdout if not [x for x in argv if x != "-q"] else sys.stderr)
                if c[:1] == ["submit"]:
                    print("transaction failed")
                tm.txn = None
                rc = 1
        if tm.out:
            print("\n".join(tm.out))
        st = tm.st
        if cfg_hash(st) != h0:
            st["commit"] = {"orig": st["name"], "n": clock()}
        store(DEV, st)
        return rc
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
