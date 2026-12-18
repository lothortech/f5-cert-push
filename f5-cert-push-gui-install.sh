#!/usr/bin/env bash
# f5-cert-push-gui-install.sh - install, upgrade or remove the f5-cert-push web interface as a systemd service.
#
#   sudo ./f5-cert-push-gui-install.sh [options]
#
# What it does (nothing is run before the program's SHA-256 has been checked):
#   1. finds the program for this machine (x86-64 or arm64): in a folder given with --from, next to this script
#      (dist/ or ./), or downloaded from the release (--url) together with its SHA256SUMS file;
#   2. checks the program against SHA256SUMS and stops if it does not match;
#   3. creates the service account (default f5gui, no login) and the data folder (mode 0700);
#   4. installs the program as /usr/local/bin/f5-cert-push-gui and writes a hardened systemd unit;
#   5. starts it (on 127.0.0.1:9446 only), and on an upgrade puts the old program back if the new one does not start;
#   6. offers to create the manager account at this console ("init").
# No Go, Node, Python, database or web server is needed on this machine; it uses ssh, openssl and systemd,
# which the tool needs anyway. Re-running it upgrades and keeps the data folder and every account.
#
# Options:
#   --from DIR        folder holding f5-cert-push-gui-linux-ARCH and SHA256SUMS (no internet needed)
#   --url URL         where to download from (default: the latest GitHub release of lothortech/f5-cert-push)
#   --tool FILE       f5-cert-push.sh  (default: next to this script, /opt/f5-cert-push, /usr/local/bin)
#   --config FILE     the tool's configuration (default /etc/f5-cert-push/f5-cert-push.conf, else /etc/f5-cert-push.conf)
#   --user NAME       service account (default f5gui)
#   --data DIR        data folder (default /var/lib/f5-cert-push-gui)
#   --rw PATH         one more folder the service may write (repeatable); the backup folder, the folders of the
#                     certificate files and the configuration's folder are found from the configuration
#   --grant-backups DIR  give the service account access to DIR, the tool's backup folder (backup_dir_local), with a
#                     POSIX ACL, so it can read what cron, certbot and root write there (needs setfacl). The folder is
#                     never taken from the configuration, which the service can edit: you name it.
#   --no-init         do not offer to create the manager account
#   --no-start        install but do not start
#   --uninstall       stop and remove the service and the program (the data folder and the account stay)
#   --purge           with --uninstall: also remove the data folder (all GUI accounts) and the service account
#   --stage DIR       only copy the files under DIR (for packaging and tests); no account, service or root needed
#   -h, --help
set -euo pipefail
umask 022

PROG="f5-cert-push-gui-install.sh"
BIN_NAME="f5-cert-push-gui"
UNIT_NAME="f5-cert-push-gui.service"
DEFAULT_URL="https://github.com/lothortech/f5-cert-push/releases/latest/download"

die() { echo "$PROG: $*" >&2; exit 1; }
info() { echo "==> $*" >&2; }
warn() { echo "    warning: $*" >&2; }

from="" url="$DEFAULT_URL" tool="" config="" svc_user="f5gui" data="/var/lib/f5-cert-push-gui"
rw_extra=() grant_backups="" do_init=1 do_start=1 uninstall=0 purge=0 stage=""

while (($#)); do
  case "$1" in
    --from) from="${2:?--from needs a folder}"; shift 2 ;;
    --url) url="${2:?--url needs an address}"; shift 2 ;;
    --tool) tool="${2:?--tool needs a file}"; shift 2 ;;
    --config) config="${2:?--config needs a file}"; shift 2 ;;
    --user) svc_user="${2:?--user needs a name}"; shift 2 ;;
    --data) data="${2:?--data needs a folder}"; shift 2 ;;
    --rw) rw_extra+=("${2:?--rw needs a folder}"); shift 2 ;;
    --grant-backups) grant_backups="${2:?--grant-backups needs the backup folder}"; shift 2 ;;
    --no-init) do_init=0; shift ;;
    --no-start) do_start=0; shift ;;
    --uninstall) uninstall=1; shift ;;
    --purge) purge=1; shift ;;
    --stage) stage="${2:?--stage needs a folder}"; shift 2 ;;
    -h|--help) sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[[ "$svc_user" =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || die "the service account name must be lower-case letters, digits, _ or -"
safe_path() { [[ "$1" =~ ^/[A-Za-z0-9._/+@=,:~-]+$ && ${#1} -le 300 && "$1" != *..* && "$1" != *//* ]]; }
# a folder root may be asked to change or let the service write: plain characters, and nowhere in the system's own trees
forbidden_tree() {
  local p="$1" t
  for t in /etc /usr /bin /sbin /lib /lib32 /lib64 /libx32 /boot /root /proc /sys /dev /run /home /opt /srv/ssh /var/spool /var/lib/dpkg /var/lib/rpm /var/log; do
    [[ "$p" == "$t" || "$p" == "$t"/* ]] && return 0
  done
  [[ "$p" == / ]]
}
safe_path "$data" || die "--data must be an absolute path of plain characters"
[[ "$data" != / ]] || die "--data cannot be /"
for p in ${rw_extra[@]+"${rw_extra[@]}"}; do safe_path "$p" || die "--rw $p: use an absolute path of plain characters"; done
[[ -z "$stage" ]] || { stage="${stage%/}"; [[ "$stage" == /* ]] || die "--stage must be an absolute path"; }

# R is the root of everything that is written: empty on a real install.
R="$stage"
bin="$R/usr/local/bin/$BIN_NAME"
unit="$R/etc/systemd/system/$UNIT_NAME"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "$stage" && $EUID -ne 0 ]]; then die "run this as root (sudo)"; fi
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is needed and was not found"; }

# ---- remove ----------------------------------------------------------------
if ((uninstall)); then
  if [[ -z "$stage" ]] && command -v systemctl >/dev/null; then
    systemctl disable --now "$UNIT_NAME" 2>/dev/null || true
  fi
  rm -f "$unit" "$bin" "$bin.prev" "$R/etc/logrotate.d/f5-cert-push-gui"
  if [[ -z "$stage" ]] && command -v systemctl >/dev/null; then systemctl daemon-reload || true; fi
  info "removed the service and the program"
  if ((purge)); then
    [[ -z "$stage" ]] || die "--purge is not allowed with --stage"
    rm -rf --one-file-system -- "$data"
    if id -u "$svc_user" >/dev/null 2>&1; then userdel "$svc_user" 2>/dev/null || true; fi
    info "removed $data and the account $svc_user"
  else
    info "kept $data (the GUI accounts) and the account $svc_user; add --purge to remove them"
  fi
  exit 0
fi

# ---- what this machine is --------------------------------------------------
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported machine type $(uname -m): the program is built for x86-64 and arm64" ;;
esac
[[ "$(uname -s)" == Linux ]] || die "this installer is for Linux"
need sha256sum; need install; need ssh; need openssl
[[ -n "$stage" ]] || need systemctl

# ---- the tool and its configuration ---------------------------------------
if [[ -z "$tool" ]]; then
  for c in "$here/f5-cert-push.sh" /opt/f5-cert-push/f5-cert-push.sh /usr/local/bin/f5-cert-push.sh; do
    [[ -f "$c" ]] && { tool="$c"; break; }
  done
fi
[[ -n "$tool" && -f "$tool" ]] || die "f5-cert-push.sh was not found: give it with --tool FILE"
tool="$(cd "$(dirname "$tool")" && pwd)/$(basename "$tool")"
if [[ -z "$config" ]]; then
  for c in /etc/f5-cert-push/f5-cert-push.conf /etc/f5-cert-push.conf; do [[ -f "$c" ]] && { config="$c"; break; }; done
  [[ -n "$config" ]] || config=/etc/f5-cert-push/f5-cert-push.conf
fi
safe_path "$tool" || die "the tool's path has characters that cannot go in a service file: $tool"
safe_path "$config" || die "the configuration's path has characters that cannot go in a service file: $config"
sort_script="$(dirname "$tool")/f5-cert-sort.sh"

# ---- get the program and check it -----------------------------------------
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
asset="$BIN_NAME-linux-$arch"
if [[ -n "$from" ]]; then
  [[ -f "$from/$asset" && -f "$from/SHA256SUMS" ]] || die "$from must hold $asset and SHA256SUMS"
  cp -- "$from/$asset" "$from/SHA256SUMS" "$tmp/"
elif [[ -f "$here/dist/$asset" && -f "$here/dist/SHA256SUMS" ]]; then
  cp -- "$here/dist/$asset" "$here/dist/SHA256SUMS" "$tmp/"
elif [[ -f "$here/$asset" && -f "$here/SHA256SUMS.gui" ]]; then
  cp -- "$here/$asset" "$tmp/"; cp -- "$here/SHA256SUMS.gui" "$tmp/SHA256SUMS"
else
  info "downloading $asset from $url"
  if command -v curl >/dev/null; then
    curl -fsSL --retry 3 --retry-connrefused --proto '=https' --tlsv1.2 -o "$tmp/$asset" "$url/$asset" || die "could not download $url/$asset"
    curl -fsSL --retry 3 --retry-connrefused --proto '=https' --tlsv1.2 -o "$tmp/SHA256SUMS" "$url/SHA256SUMS-gui" || die "could not download $url/SHA256SUMS-gui"
  elif command -v wget >/dev/null; then
    wget -q -t 3 --secure-protocol=TLSv1_2 -O "$tmp/$asset" "$url/$asset" || die "could not download $url/$asset"
    wget -q -t 3 --secure-protocol=TLSv1_2 -O "$tmp/SHA256SUMS" "$url/SHA256SUMS-gui" || die "could not download $url/SHA256SUMS-gui"
  else die "neither curl nor wget is installed: copy the files here and use --from DIR"; fi
fi
# only the line for this program is checked, and it must exist
line="$(grep -E "^[0-9a-f]{64} [ *]$asset\$" "$tmp/SHA256SUMS" || true)"
[[ -n "$line" && "$(printf '%s\n' "$line" | wc -l)" -eq 1 ]] || die "SHA256SUMS has no (or more than one) line for $asset"
(cd "$tmp" && printf '%s\n' "$line" | sha256sum -c --status -) || die "the checksum of $asset does not match SHA256SUMS: nothing was installed"
info "checksum of $asset verified"
chmod 0755 "$tmp/$asset"
if [[ -z "$stage" ]]; then
  newver="$("$tmp/$asset" version 2>&1 | head -1)" || die "the downloaded program does not run on this machine"
  info "program: $newver"
fi

# ---- the service account and the data folder -------------------------------
if [[ -z "$stage" ]]; then
  if ! id -u "$svc_user" >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin; [[ -x $nologin ]] || nologin=/sbin/nologin; [[ -x $nologin ]] || nologin=/bin/false
    useradd --system --user-group --home-dir "$data" --no-create-home --shell "$nologin" --comment "f5-cert-push web interface" "$svc_user"
    info "created the account $svc_user"
  fi
  install -d -m 0700 -o "$svc_user" -g "$svc_user" "$data"
else
  install -d -m 0700 "$R$data"
fi

# ---- the paths the service may write ---------------------------------------
declare -A rw=()
rw["$data"]=1
tooldir_note=""
if [[ -f "$config" ]]; then
  cdir="$(dirname "$config")"; cfg_folder="$cdir"
  if [[ "$cdir" == /etc ]]; then
    tooldir_note="the configuration is directly in /etc, so the web editor cannot save it (the service may not write /etc). Move it to /etc/f5-cert-push/ and run this again."
  else
    rw["$cdir"]=1
  fi
  listing="$(F5_CERT_PUSH_TRIGGER=install "$tool" --config "$config" --list --json 2>/dev/null || true)"
  while IFS= read -r p; do
    [[ -n "$p" ]] || continue
    if safe_path "$p"; then rw["$p"]=1; else warn "left out a folder with unusual characters: $p"; fi
  done < <(printf '%s' "$listing" | grep -o '"backup_dir_local":"[^"]*"' | sed 's/^[^:]*:"//; s/"$//'
           printf '%s' "$listing" | grep -oE '"(cert|key|chain|fullchain)":"/[^"]*"' | sed -E 's/^[^:]*:"//; s/"$//' | while IFS= read -r f; do dirname "$f"; done)
  # the folder that holds the key to the BIG-IPs and the known_hosts file are only read, not written
else
  warn "the configuration $config does not exist yet; the folders it names are not added to the service's write list"
fi
for p in ${rw_extra[@]+"${rw_extra[@]}"}; do rw["$p"]=1; done
# Only what the person running this script named (--data, --rw) and the configuration's own folder are taken as they
# are. Folders the configuration names (it is a file the service may edit) must not be inside a system tree.
for p in "${!rw[@]}"; do
  [[ "$p" == "$data" || "$p" == "${cfg_folder:-/nonexistent}" ]] && continue
  keep=0; for e in ${rw_extra[@]+"${rw_extra[@]}"}; do [[ "$e" == "$p" ]] && keep=1; done
  ((keep)) && continue
  # the path must be what it says it is (no link anywhere in it) and outside the system trees
  real="$(realpath -m -- "$p" 2>/dev/null || true)"
  if [[ "$real" != "$p" ]]; then
    warn "not giving the service write access to $p (the configuration names it, and it goes through a link to ${real:-somewhere unknown}); add it with --rw if you really want that"
    unset 'rw[$p]'
  elif forbidden_tree "$p" || [[ "$p" == /var ]]; then
    warn "not giving the service write access to $p (the configuration names it, and it is inside a system folder); add it with --rw $p if you really want that"
    unset 'rw[$p]'
  fi
done
rwlist=""
for p in $(printf '%s\n' "${!rw[@]}" | sort); do rwlist+=" -$p"; done   # "-" = ignore a folder that does not exist yet
rwlist="${rwlist# }"

# ---- the unit ---------------------------------------------------------------
exec_line="$bin"; [[ -z "$stage" ]] || exec_line="/usr/local/bin/$BIN_NAME"
exec_line+=" serve --data $data --script $tool --config $config"
[[ ! -f "$sort_script" ]] || exec_line+=" --sort-script $sort_script"
install -d -m 0755 "$(dirname "$unit")" "$(dirname "$bin")"
cat >"$unit.new" <<UNIT
[Unit]
Description=f5-cert-push web interface
Documentation=https://github.com/lothortech/f5-cert-push
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$svc_user
Group=$svc_user
ExecStart=$exec_line
Environment=HOME=$data
Restart=on-failure
RestartSec=5
# stop = the tool's normal termination signal; it finishes or rolls back safely, so give it time
TimeoutStopSec=90
UMask=0077

# what the service may see and change
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$rwlist
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$unit.new"

# ---- log rotation for the audit log ----------------------------------------
logrotate_conf="$R/etc/logrotate.d/f5-cert-push-gui"
if [[ -n "$stage" || -d /etc/logrotate.d ]]; then
  install -d -m 0755 "$(dirname "$logrotate_conf")"
  cat >"$logrotate_conf" <<ROT
$data/audit.log {
    weekly
    rotate 26
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su $svc_user $svc_user
    create 0600 $svc_user $svc_user
}
ROT
  chmod 0644 "$logrotate_conf"
fi

# ---- install ----------------------------------------------------------------
had_prev=0
if [[ -f "$bin" ]]; then had_prev=1; cp -p -- "$bin" "$bin.prev"; fi
install -m 0755 "$tmp/$asset" "$bin.new"
mv -f -- "$bin.new" "$bin"
mv -f -- "$unit.new" "$unit"
info "installed $bin and $unit"
[[ -z "$tooldir_note" ]] || warn "$tooldir_note"

if [[ -n "$stage" ]]; then
  info "staged under $stage; nothing was started"
  exit 0
fi

# ---- the service account can do what the tool needs ------------------------
check_read() {  # check_read FILE WHAT
  [[ -e "$1" ]] || return 0
  if command -v runuser >/dev/null; then
    runuser -u "$svc_user" -- test -r "$1" 2>/dev/null || warn "$svc_user cannot read $2 ($1). The tool runs as that account, so give it access (for example a group or: setfacl -m u:$svc_user:r $1)."
  fi
}
check_read "$tool" "the tool"
check_read "$config" "the configuration"
if [[ -f "$config" ]]; then
  while IFS= read -r k; do check_read "$k" "an SSH key named in the configuration"; done < <(grep -E '^[[:space:]]*ssh_key[[:space:]]*=' "$config" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]+$//' | sort -u)
fi
if [[ -n "$grant_backups" ]]; then
  command -v setfacl >/dev/null || die "--grant-backups needs setfacl (package acl)"
  bdir="$grant_backups"
  safe_path "$bdir" || die "--grant-backups: use an absolute path of plain characters"
  forbidden_tree "$bdir" && die "--grant-backups: $bdir is inside a system folder; name the tool's backup folder (backup_dir_local)"
  real="$(realpath -e -- "$bdir" 2>/dev/null)" || die "--grant-backups: $bdir does not exist"
  [[ "$real" == "$bdir" && ! -L "$bdir" && -d "$bdir" ]] || die "--grant-backups: $bdir must be a real folder, not a link (it resolves to $real)"
  [[ "$(stat -c %u "$bdir")" == 0 ]] || die "--grant-backups: $bdir is not owned by root"
  forbidden_tree "$real" && die "--grant-backups: $real is inside a system folder"
  # root changes only the folder itself (and what the tool made in it as root), never a walk through everything in it:
  # the service can write there, so a tree walk could be steered with links. -P: never follow a link.
  setfacl -P -m "u:$svc_user:rwX" "$bdir"
  setfacl -P -d -m "u:$svc_user:rwX" "$bdir"
  runs="$bdir/_runs"
  if [[ -d "$runs" && ! -L "$runs" && "$(stat -c %u "$runs")" == 0 ]]; then
    # work through the folder itself (cd -P, then only relative names), and check again where we ended up
    (
      cd -P -- "$runs" || exit 1
      [[ "$(pwd -P)" == "$runs" && "$(stat -c %u .)" == 0 ]] || { echo "the folder $runs changed while it was being set up" >&2; exit 1; }
      setfacl -P -m "u:$svc_user:rX" .
      setfacl -P -d -m "u:$svc_user:rX" .
      # existing records: plain files root made, with one name
      find . -maxdepth 1 -type f -user root -links 1 -name '*.json' -exec setfacl -P -m "u:$svc_user:r" {} +
    ) || die "could not set up access to $runs"
  fi
  info "gave $svc_user access to $bdir (the folder itself, the run records in it, and what root, cron and certbot create there later; older backup folders keep their own access)"
  echo "    note: the tool writes run records mode 0600, which an ACL cannot open up. Put   run_record_mode = 0640   in [defaults] of $config so records written by root, cron and certbot can be read." >&2
fi
echo "    note: runs started by cron or certbot (root) and by the GUI (the service account) use different lock folders unless the configuration sets 'lock_dir' to one folder both may write." >&2

# ---- start --------------------------------------------------------------------
systemctl daemon-reload
systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || true
if ((do_start)); then
  systemctl restart "$UNIT_NAME" || true
  ok=0
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if systemctl is-active --quiet "$UNIT_NAME"; then ok=1; sleep 2; systemctl is-active --quiet "$UNIT_NAME" && break; ok=0; fi
  done
  if ((!ok)); then
    journalctl -u "$UNIT_NAME" -n 15 --no-pager >&2 2>/dev/null || true
    if ((had_prev)); then
      warn "the new program did not stay up: putting the previous one back"
      mv -f -- "$bin.prev" "$bin"
      systemctl restart "$UNIT_NAME" || true
    fi
    die "the service did not start (see the log above; journalctl -u $UNIT_NAME)"
  fi
  info "the service is running (127.0.0.1:9446, this machine only)"
fi

# ---- the first account -------------------------------------------------------
if ((do_init)) && [[ ! -s "$data/users.json" ]]; then
  if [[ -t 0 ]]; then
    info "creating the manager account"
    "$bin" init --data "$data" || warn "no account was created; run: sudo $BIN_NAME init"
  else
    info "no accounts yet: run   sudo $BIN_NAME init"
  fi
fi
cat >&2 <<DONE

Done. Open http://127.0.0.1:9446/ on this machine (or through an SSH tunnel: ssh -L 9446:127.0.0.1:9446 HOST).
To reach it from other machines, with HTTPS and an allow-list:
  sudo $BIN_NAME remote enable --listen IP --allow NETWORK --tls self-signed   (then: systemctl restart $UNIT_NAME)
Back up $data to keep the accounts. Upgrade: run this script again. Remove: $PROG --uninstall.
DONE
