#!/usr/bin/env bash
# f5-cert-push-gui-install.sh - install, upgrade or remove the f5-cert-push web interface as a systemd service.
#
#   sudo ./f5-cert-push-gui-install.sh [options]
#
# What it does (nothing is run before the program's SHA-256 has been checked):
#   0. checks that this machine has what is needed (root, systemd, the SSH client, ...) and stops with the full list,
#      and the command that installs what is missing, before anything is changed;
#   1. finds the program for this machine (x86-64 or arm64): in a folder given with --from, next to this script
#      (dist/ or ./), or downloaded from the release (--url) together with its SHA256SUMS file;
#   2. checks the program against SHA256SUMS and stops if it does not match;
#   3. creates the service account (default f5gui, no login) and the data folder (mode 0700);
#   4. installs the program as /usr/local/bin/f5-cert-push-gui and writes a hardened systemd unit;
#   5. starts it (on 127.0.0.1:9446 only, unless --listen says otherwise), and on an upgrade puts the old program back if the new one does not start;
#   6. offers to create the manager account at this console ("init").
# No Go, Node, Python, database or web server is needed on this machine; it uses ssh, openssl and systemd,
# which the tool needs anyway. Re-running it upgrades: the data folder and every account stay, and the options
# given the first time are read back from the installed unit, so a plain "sudo ./f5-cert-push-gui-install.sh" is enough.
#
# On a new machine nothing has to exist beforehand: without a configuration it makes a starter one, in a folder that
# belongs to the service account, so the BIG-IPs, certificates and deployments can all be set up in the browser.
#
# Options:
#   --check           only check this machine (step 0): changes nothing, downloads nothing
#   --listen IP       let other machines in, over HTTPS, at this address of this machine (needs --allow)
#   --allow NET       who may connect: an address or a network such as 198.51.100.0/24; several with commas, or repeat it
#   --port N          the port (default 9446; with --listen)
#                     These three are saved in the interface's settings, so an upgrade keeps them without repeating them.
#   --from DIR        folder holding f5-cert-push-gui-linux-ARCH and SHA256SUMS (no internet needed)
#   --url URL         where to download from (default: the latest GitHub release of lothortech/f5-cert-push)
#   --tool FILE       f5-cert-push.sh  (default: next to this script, /opt/f5-cert-push, /usr/local/bin)
#   --config FILE     the tool's configuration (default /etc/f5-cert-push/f5-cert-push.conf, else /etc/f5-cert-push.conf);
#                     made if it does not exist
#   --own-config      hand an existing configuration (and its folder) that belongs to root to the service account, so
#                     the web interface can read and save it. cron and certbot jobs that use it must then run as that
#                     account, not as root: see gui/README.md, "With cron and certbot"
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

from="" url="$DEFAULT_URL" tool="" config="" svc_user="" data="" own_config=0
listen="" allow="" port="" check_only=0
rw_extra=() grant_backups="" do_init=1 do_start=1 uninstall=0 purge=0 stage=""

while (($#)); do
  case "$1" in
    --check) check_only=1; shift ;;
    --listen) listen="${2:?--listen needs an IP address of this machine}"; shift 2 ;;
    --allow) allow+="${allow:+,}${2:?--allow needs an address or a network}"; shift 2 ;;
    --port) port="${2:?--port needs a number}"; shift 2 ;;
    --from) from="${2:?--from needs a folder}"; shift 2 ;;
    --url) url="${2:?--url needs an address}"; shift 2 ;;
    --tool) tool="${2:?--tool needs a file}"; shift 2 ;;
    --config) config="${2:?--config needs a file}"; shift 2 ;;
    --own-config) own_config=1; shift ;;
    --user) svc_user="${2:?--user needs a name}"; shift 2 ;;
    --data) data="${2:?--data needs a folder}"; shift 2 ;;
    --rw) rw_extra+=("${2:?--rw needs a folder}"); shift 2 ;;
    --grant-backups) grant_backups="${2:?--grant-backups needs the backup folder}"; shift 2 ;;
    --no-init) do_init=0; shift ;;
    --no-start) do_start=0; shift ;;
    --uninstall) uninstall=1; shift ;;
    --purge) purge=1; shift ;;
    --stage) stage="${2:?--stage needs a folder}"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

if [[ -n "$listen$allow$port" ]]; then
  [[ -n "$listen" ]] || die "--allow and --port go with --listen IP (an address of this machine)"
  [[ -n "$allow" ]] || die "--listen needs --allow: who may connect, an address or a network such as 198.51.100.0/24"
  [[ -z "$stage" ]] || die "--listen is not allowed with --stage"
  ((!uninstall)) || die "--listen is not allowed with --uninstall"
  [[ "$listen" =~ ^[0-9a-fA-F.:]+$ ]] || die "--listen $listen: give an IP address, not a name or a port (the port goes in --port)"
  [[ "$listen" != 0.0.0.0 && ! "$listen" =~ ^[0:]+$ ]] || die "--listen: name one address of this machine, not $listen"
  [[ "$allow" =~ ^[0-9a-fA-F.:/,\ ]+$ ]] || die "--allow $allow: give addresses or networks, such as 198.51.100.7 or 198.51.100.0/24"
  [[ -z "$port" ]] || { [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)); } || die "--port must be between 1 and 65535"
fi

[[ -z "$stage" ]] || { stage="${stage%/}"; [[ "$stage" == /* ]] || die "--stage must be an absolute path"; }
# R is the root of everything that is written: empty on a real install.
R="$stage"
bin="$R/usr/local/bin/$BIN_NAME"
unit="$R/etc/systemd/system/$UNIT_NAME"

# An installed unit (written by root) remembers the options of the first run; one given now wins.
old_rw=""
if [[ -f "$unit" ]]; then
  old_exec="$(sed -n 's/^ExecStart=//p' "$unit" | head -n 1) "
  old_arg() { [[ "$old_exec" =~ \ $1\ ([^\ ]+)\  ]] && printf '%s' "${BASH_REMATCH[1]}"; return 0; }
  [[ -n "$svc_user" ]] || svc_user="$(sed -n 's/^User=//p' "$unit" | head -n 1)"
  [[ -n "$data" ]] || data="$(old_arg --data)"
  [[ -n "$config" ]] || config="$(old_arg --config)"
  if [[ -z "$tool" ]]; then tool="$(old_arg --script)"; [[ -f "$tool" ]] || tool=""; fi
  while IFS= read -r p; do [[ -z "$p" ]] || rw_extra+=("$p"); done < <(sed -n 's/^# --rw //p' "$unit")
  old_rw="$(sed -n 's/^ReadWritePaths=//p' "$unit" | head -n 1)"
fi
[[ -n "$svc_user" ]] || svc_user="f5gui"
[[ -n "$data" ]] || data="/var/lib/f5-cert-push-gui"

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
[[ "$svc_user" != root ]] || die "the web interface must not run as root: give --user another account"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "$stage" && $EUID -ne 0 ]] && ((!check_only)); then die "run this as root: sudo $0"; fi
PATH="$PATH:/usr/sbin:/sbin"   # useradd and runuser live there, and "su" does not always add it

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

# ---- does this machine have what is needed? --------------------------------
problems=() missing=()
problem() { problems+=("$1"); }
have() { command -v "$1" >/dev/null 2>&1; }
want() {  # want PACKAGE COMMAND...   PACKAGE is a name pkg_name knows
  local pkg="$1" c lost=""; shift
  for c in "$@"; do have "$c" || lost+=" $c"; done
  [[ -z "$lost" ]] || { problem "not found:$lost"; missing+=("$pkg"); }
}
pm=""; for c in apt-get dnf yum zypper; do if have "$c"; then pm="$c"; break; fi; done
pkg_name() {
  case "$1:$pm" in
    ssh:apt-get) echo openssh-client ;; ssh:*) echo openssh-clients ;;
    accounts:apt-get) echo passwd ;; accounts:zypper) echo shadow ;; accounts:*) echo shadow-utils ;;
    *) echo "$1" ;;
  esac
}
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) arch=""; problem "the machine type is $(uname -m): the program is built for x86-64 and arm64" ;;
esac
[[ "$(uname -s)" == Linux ]] || problem "this is $(uname -s): the installer is for Linux"
((BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 2))) || problem "bash is $BASH_VERSION: 4.2 or newer is needed"
if [[ -z "$stage" ]]; then
  [[ $EUID -eq 0 ]] || problem "not running as root: use sudo"
  # this folder exists only where systemd is the running init system, which having systemctl does not prove
  if ! have systemctl; then problem "systemd was not found: the interface runs as a systemd service"
  elif [[ ! -d /run/systemd/system ]]; then problem "systemd is installed but did not start this machine (a container, or WSL without systemd=true in /etc/wsl.conf)"; fi
  want accounts useradd
  want util-linux runuser
  have getent || problem "not found: getent"
fi
want ssh ssh ssh-keygen ssh-keyscan
want openssl openssl
want gawk awk
want sed sed
want grep grep
want findutils find
want diffutils cmp
want coreutils sha256sum install timeout mktemp stat date tr cut sort head tail id wc cat paste realpath dirname basename
if have date && ! date -d '2020-01-01' +%s >/dev/null 2>&1; then problem "date is not GNU date (BusyBox systems are not supported)"; fi
asset="$BIN_NAME-linux-$arch"
if [[ -z "$from" && ! ( -f "$here/dist/$asset" && -f "$here/dist/SHA256SUMS" ) && ! ( -f "$here/$asset" && -f "$here/SHA256SUMS.gui" ) ]]; then
  have curl || have wget || { problem "not found: curl or wget, to download the program (or copy it here and use --from DIR)"; missing+=(curl); }
fi
if [[ -n "$listen" ]] && have ip; then
  bits=32; [[ "$listen" != *:* ]] || bits=128
  [[ -n "$(ip -o addr show to "$listen/$bits" 2>/dev/null)" ]] || problem "--listen $listen is not an address of this machine; it has: $(ip -o addr show scope global 2>/dev/null | awk '{sub("/.*", "", $4); printf "%s%s", s, $4; s=", "}')"
fi
# the port must be free, or be this service's already; an upgrade that keeps its address needs no look
low="$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)"
[[ -z "$port" ]] || ((10#$port >= low)) || problem "--port $port: the service runs without privileges and cannot use a port below $low"
if [[ -z "$stage" ]] && have ss && [[ ( -n "$listen" && $EUID -eq 0 ) || ! -f "$unit" ]]; then
  l="${listen:-127.0.0.1}"; [[ "$l" != *:* ]] || l="[$l]"
  user="$(ss -Hltnp "sport = :${port:-9446}" 2>/dev/null | awk -v l="$l" '{a = $4; sub(/:[0-9]+$/, "", a); sub(/%.*/, "", a)} (a == l || a == "0.0.0.0" || a == "*" || a == "[::]") && !/"f5-cert-push-gu/ && !n++')"
  [[ -z "$user" ]] || problem "port ${port:-9446} is in use by another program ($(sed -n 's/.*users:((\"\([^\"]*\)\".*/\1/p' <<<"$user" | grep . || echo unknown)); choose another with --listen IP --allow NET --port N"
fi
if ((${#problems[@]})); then
  echo "$PROG: this machine is not ready, and nothing was changed:" >&2
  printf '  - %s\n' "${problems[@]}" >&2
  if ((${#missing[@]})); then
    names="$(for c in "${missing[@]}"; do pkg_name "$c"; done | sort -u | tr '\n' ' ')"
    case "$pm" in
      "") echo "Install these packages with this system's package manager: $names" >&2 ;;
      apt-get) echo "To install what is missing:  sudo apt-get update && sudo apt-get install -y ${names% }" >&2 ;;
      *) echo "To install what is missing:  sudo $pm install -y ${names% }" >&2 ;;
    esac
  fi
  exit 1
fi
v="$(openssl version 2>/dev/null | awk '{print $2}')"
if [[ "$v" =~ ^([0-9]+)\.([0-9]+) ]] && ((BASH_REMATCH[1] < 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] < 1))); then
  warn "OpenSSL is $v: certificate chains cannot be verified before 1.1.0"
fi
if ((check_only)); then info "this machine has everything that is needed; nothing was changed"; exit 0; fi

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
remote_args=()
if [[ -n "$listen" ]]; then
  remote_args=(--listen "$listen" --allow "$allow"); [[ -z "$port" ]] || remote_args+=(--port "$port")
  # the program's own rules for these, tried in a scratch folder before anything is changed
  mkdir "$tmp/try"
  err="$("$tmp/$asset" remote enable --data "$tmp/try" "${remote_args[@]}" 2>&1 >/dev/null)" || die "--listen/--allow: ${err#"$BIN_NAME": }. Nothing was changed"
fi

# ---- the service account and the data folder -------------------------------
if [[ -z "$stage" ]]; then
  if ! id -u "$svc_user" >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin; [[ -x $nologin ]] || nologin=/sbin/nologin; [[ -x $nologin ]] || nologin=/bin/false
    useradd --system --user-group --home-dir "$data" --no-create-home --shell "$nologin" --comment "f5-cert-push web interface" "$svc_user"
    info "created the account $svc_user"
  fi
  svc_group="$(id -gn "$svc_user")"
  install -d -m 0700 -o "$svc_user" -g "$svc_group" "$data"
  svc_home="$(getent passwd "$svc_user" | cut -d: -f6)"
  [[ "$svc_home" == "$data" ]] || warn "the home folder of $svc_user is $svc_home, not $data: ssh looks for pinned host keys in the home folder, so set it with: usermod --home $data $svc_user"
  as_svc() { (cd / && runuser -u "$svc_user" -- "$@"); }
  as_svc test -r "$tool" && as_svc test -x "$tool" || die "$svc_user cannot run $tool (a home folder is usually closed to other accounts). Put the files where it can, for example: cp -r $(dirname "$tool") /opt/f5-cert-push && chmod 755 /opt/f5-cert-push /opt/f5-cert-push/*.sh   then run the installer there"
  [[ ! -f "$sort_script" ]] || as_svc test -r "$sort_script" || warn "$svc_user cannot read $sort_script: certificate uploads will not work (chmod 755 $sort_script)"
else
  install -d -m 0700 "$R$data"
fi

# ---- the configuration ------------------------------------------------------
cdir="$(dirname "$config")"
# Is the configuration's folder for the configuration only? Then it may be handed over; /etc/ssh, say, may not.
folder_is_ours() {
  local f b; b="$(basename "$config")"
  [[ -d "$cdir" && ! -L "$cdir" && "$(realpath -e -- "$cdir")" == "$cdir" ]] || return 1
  while IFS= read -r f; do
    case "$f" in "$b"|"$b.bak."[0-9]|"$(basename "$b" .conf).conf.example"|certs) ;; *) return 1 ;; esac
  done < <(ls -A -- "$cdir")
}
own_folder_msg="keep the configuration in a folder of its own, for example --config /etc/f5-cert-push/f5-cert-push.conf"
if [[ -z "$stage" && ! -e "$config" && ! -L "$config" ]]; then
  if [[ -e "$cdir" || -L "$cdir" ]]; then
    folder_is_ours || die "$config does not exist and $cdir holds other things: $own_folder_msg"
  else
    install -d -m 0750 "$cdir"
  fi
  # where the tool keeps its backups: a folder of the service account's, never one that something else uses
  bdir="$data/backups"
  for b in /var/backups/f5-cert-push /var/backups/f5-cert-push-gui; do
    if [[ ! -e "$b" && ! -L "$b" ]]; then install -d -m 0700 -o "$svc_user" -g "$svc_group" "$b"; bdir="$b"; break; fi
    if [[ -d "$b" && ! -L "$b" && "$(stat -c %U "$b")" == "$svc_user" ]]; then bdir="$b"; break; fi
  done
  chown -h "$svc_user:$svc_group" "$cdir"
  # shellcheck disable=SC2016   # $1 is for the inner sh
  as_svc sh -c 'umask 077; set -C; cat >"$1"' sh "$config" <<CONF || die "could not make $config"
# f5-cert-push configuration, kept by the web interface (account $svc_user).
# Add BIG-IPs, certificates and deployments in the browser. Reference: docs/CONFIGURATION.md
# Jobs from cron or certbot that use this file must run as $svc_user, not as root: see gui/README.md.
[defaults]
backup_dir_local = $bdir
lock_dir = $data/locks
CONF
  info "made a starter configuration, $config (backups go to $bdir)"
elif ((own_config)) && [[ -z "$stage" ]]; then
  [[ "$cdir" != /etc ]] || die "--own-config: $config is directly in /etc. Move it to /etc/f5-cert-push/ and give that path with --config"
  if [[ "$(stat -c %U "$cdir")" != "$svc_user" || "$(stat -c %U "$config")" != "$svc_user" ]]; then
    [[ -d "$cdir" && ! -L "$cdir" && "$(realpath -e -- "$cdir")" == "$cdir" ]] || die "--own-config: $cdir must be a folder, not reached through a link"
    p="$cdir"   # the way to it must be root's, or the folder itself could be swapped
    while p="$(dirname "$p")"; do
      [[ "$(stat -c %u "$p")" == 0 && -z "$(find "$p" -maxdepth 0 -perm /022)" ]] || die "--own-config: $p can be changed by another account than root: $own_folder_msg"
      [[ "$p" != / ]] || break
    done
    case "$(stat -c %U "$cdir")" in root|"$svc_user") ;; *) die "--own-config: $cdir belongs to neither root nor $svc_user" ;; esac
    # Hold the folder for root alone while its content is looked at and handed over, so nothing in it can be swapped.
    was="$(stat -c '%u:%g' "$cdir")"; was_mode="$(stat -c %a "$cdir")"
    chown -h root:root "$cdir"; chmod 0700 "$cdir"
    give_back() { chmod "$was_mode" "$cdir"; chown -h "$was" "$cdir"; die "--own-config: $1. Nothing was changed"; }
    folder_is_ours || give_back "$cdir holds other things than the configuration: $own_folder_msg"
    for f in "$config" "$config.bak.1" "$config.bak.2"; do
      [[ "$f" == "$config" || -e "$f" || -L "$f" ]] || continue
      [[ -f "$f" && ! -L "$f" && "$(stat -c %h "$f")" == 1 ]] || give_back "$f must be a plain file, not a link"
    done
    if [[ -e "$cdir/certs" || -L "$cdir/certs" ]]; then
      [[ -d "$cdir/certs" && ! -L "$cdir/certs" ]] || give_back "$cdir/certs must be a folder, not a link"
      # already the service's: left as it is. Otherwise every folder in it must be root's alone, or what is in there
      # could change under root's hands.
      if [[ "$(stat -c %U "$cdir/certs")" != "$svc_user" ]]; then
        odd="$(find -P "$cdir/certs" -type d \( ! -user root -o -perm /022 \) -print -quit)"
        [[ -z "$odd" ]] || give_back "$odd belongs to, or can be written by, another account than root. If its content is right: chown -R root:root $cdir/certs && chmod -R go-w $cdir/certs   then run this again"
        # From the inside out, each file by its name in its own folder, and never a link or a file with a second name.
        find -P "$cdir/certs" -xdev -depth -user root \( -type d -o -type f -links 1 \) -execdir chown -h "$svc_user:$svc_group" {} \;
      fi
    fi
    for f in "$config" "$config.bak.1" "$config.bak.2"; do
      [[ ! -f "$f" ]] || { chmod 0600 "$f"; chown -h "$svc_user:$svc_group" "$f"; }
    done
    chmod 0750 "$cdir"; chown -h "$svc_user:$svc_group" "$cdir"
    info "the configuration now belongs to $svc_user"
    echo "    note: root refuses to use it from now on. Jobs in cron or certbot that use $config must run as $svc_user: see \"With cron and certbot\" in gui/README.md." >&2
  fi
fi

# ---- the paths the service may write ---------------------------------------
declare -A rw=()
rw["$data"]=1
tooldir_note=""
cfg_folder="$cdir"
if [[ "$cdir" == /etc ]]; then
  tooldir_note="the configuration is directly in /etc, so the web editor cannot save it (the service may not write /etc). Move it to /etc/f5-cert-push/ and run this again."
else
  rw["$cdir"]=1
fi
cfg_backups=""
if [[ -f "$config" ]]; then
  # asked as the account the file belongs to: the tool, rightly, refuses a file another account can change
  list_cmd=(env F5_CERT_PUSH_TRIGGER=install "$tool" --config "$config" --list --json)
  if [[ -z "$stage" && "$(stat -c %U "$config")" == "$svc_user" ]]; then
    listing="$(as_svc "${list_cmd[@]}" 2>/dev/null || true)"
  else
    listing="$("${list_cmd[@]}" 2>/dev/null || true)"
  fi
  [[ "$listing" == *'"backup_dir_local"'* ]] || warn "the tool could not read $config, so the folders it names are not in the service's write list. See: $tool --config $config --validate"
  cfg_backups="$(printf '%s' "$listing" | grep -o '"backup_dir_local":"[^"]*"' | head -n 1 | sed 's/^[^:]*:"//; s/"$//' || true)"
  while IFS= read -r p; do
    [[ -n "$p" ]] || continue
    if safe_path "$p"; then rw["$p"]=1; else warn "left out a folder with unusual characters: $p"; fi
  done < <(printf '%s' "$listing" | grep -o '"backup_dir_local":"[^"]*"' | sed 's/^[^:]*:"//; s/"$//'
           printf '%s' "$listing" | grep -oE '"(cert|key|chain|fullchain)":"/[^"]*"' | sed -E 's/^[^:]*:"//; s/"$//' | while IFS= read -r f; do dirname "$f"; done)
  # the folder that holds the key to the BIG-IPs and the known_hosts file are only read, not written
fi
for p in ${rw_extra[@]+"${rw_extra[@]}"}; do rw["$p"]=1; done
# Only what the person running this script named (--data, --rw) and the configuration's own folder are taken as they
# are. Folders the configuration names (it is a file the service may edit) must not be inside a system tree.
for p in "${!rw[@]}"; do
  [[ "$p" == "$data" || "$p" == "${cfg_folder:-/nonexistent}" ]] && continue
  keep=0; for e in ${rw_extra[@]+"${rw_extra[@]}"}; do [[ "$e" == "$p" ]] && keep=1; done
  ((keep)) && continue
  [[ "$p" != "$data"/* && ( "$cdir" == /etc || "$p" != "$cdir"/* ) ]] || { unset 'rw[$p]'; continue; }   # already inside a folder that is on the list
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
for p in $old_rw; do
  p="${p#-}"; covered=0
  for q in "${!rw[@]}"; do [[ "$p" == "$q" || "$p" == "$q"/* ]] && covered=1; done
  ((covered)) || warn "$p was in the service's write list and is not any more (the configuration does not name it now); keep it with --rw $p"
done

# ---- the unit ---------------------------------------------------------------
exec_line="$bin"; [[ -z "$stage" ]] || exec_line="/usr/local/bin/$BIN_NAME"
exec_line+=" serve --data $data --script $tool --config $config"
[[ ! -f "$sort_script" ]] || exec_line+=" --sort-script $sort_script"
install -d -m 0755 "$(dirname "$unit")" "$(dirname "$bin")"
rw_marks=""
for p in $(printf '%s\n' ${rw_extra[@]+"${rw_extra[@]}"} | sort -u); do rw_marks+="# --rw $p"$'\n'; done
cat >"$unit.new" <<UNIT
# Written by $PROG, which reads its options back from here at the next run.
${rw_marks}[Unit]
Description=f5-cert-push web interface
Documentation=https://github.com/lothortech/f5-cert-push
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$svc_user
Group=${svc_group:-$svc_user}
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
    su $svc_user ${svc_group:-$svc_user}
    create 0600 $svc_user ${svc_group:-$svc_user}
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
check_read "$config" "the configuration"
if [[ -f "$config" ]]; then
  if [[ "$cdir" != /etc ]] && ! as_svc test -w "$cdir"; then
    warn "$cdir belongs to $(stat -c %U "$cdir"), so the web interface cannot save the configuration. To let it: run this again with --own-config (jobs in cron or certbot must then run as $svc_user: see gui/README.md)"
  fi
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
if [[ -n "$cfg_backups" ]] && ! as_svc test -w "$cfg_backups"; then
  if [[ -e "$cfg_backups" ]]; then
    warn "$svc_user cannot write to the backup folder $cfg_backups, and the tool deploys nothing it cannot back up. Give it access: run this again with --grant-backups $cfg_backups"
  else
    warn "the backup folder $cfg_backups does not exist, and the tool deploys nothing it cannot back up. Make it: install -d -m 0700 -o $svc_user -g $svc_group $cfg_backups   (then: systemctl restart $UNIT_NAME)"
  fi
fi

# ---- start --------------------------------------------------------------------
systemctl daemon-reload
# Who may connect, from --listen and --allow. The settings before it are kept until the service has started with the
# new ones. Copied as the service account: the folder is its own, so root must not follow names in it.
old_settings=none
if [[ -n "$listen" ]]; then
  if as_svc test -f "$data/settings.json"; then as_svc cp -- "$data/settings.json" "$data/settings.json.prev"; old_settings=saved; else old_settings=absent; fi
  "$bin" remote enable --data "$data" "${remote_args[@]}" >/dev/null || die "the address could not be saved; the program is installed. Try: sudo $BIN_NAME remote enable --listen IP --allow NETWORK"
fi
settings_back() {
  case "$old_settings" in
    saved) as_svc mv -f -- "$data/settings.json.prev" "$data/settings.json" ;;
    absent) as_svc rm -f -- "$data/settings.json" ;;
    *) return 0 ;;
  esac
  warn "--listen and --allow were not kept"
}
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
    settings_back
    if ((had_prev)); then
      warn "the new program did not stay up: putting the previous one back"
      mv -f -- "$bin.prev" "$bin"
      systemctl restart "$UNIT_NAME" || true
    fi
    die "the service did not start (see the log above; journalctl -u $UNIT_NAME)"
  fi
  info "the service is running"
fi
[[ "$old_settings" != saved ]] || as_svc rm -f -- "$data/settings.json.prev"

# ---- the first account -------------------------------------------------------
if ((do_init)) && [[ ! -s "$data/users.json" ]]; then
  if [[ -t 0 ]]; then
    info "creating the manager account"
    "$bin" init --data "$data" || warn "no account was created; run: sudo $BIN_NAME init"
  else
    info "no accounts yet: run   sudo $BIN_NAME init"
  fi
fi
# where it answers now: the settings may be from now, from an earlier run or from the Settings page
status="$("$bin" remote status --data "$data" 2>/dev/null || true)"
at="$(sed -n 's/^listen  *//p' <<<"$status")"; from_where="$(sed -n 's/^allow  *//p' <<<"$status")"
[[ "$at" =~ ^[][0-9a-zA-Z.:]+$ ]] || at="127.0.0.1:9446"
{
  echo; echo "Done."
  if grep -q '^remote  *true' <<<"$status"; then
    echo "Open https://$at/ from an allowed address (${from_where//[^0-9a-fA-F.:\/, ]/})."
    fp="$(journalctl -u "$UNIT_NAME" -n 50 -o cat --no-pager 2>/dev/null | sed -n 's/^certificate SHA-256 fingerprint: //p' | tail -n 1 || true)"
    if grep -q '^https  *self-signed' <<<"$status"; then
      echo "The browser warns about the certificate on the first visit, because this server made it itself. Compare it first:"
      echo "  SHA-256 fingerprint: ${fp:-run  sudo journalctl -u $UNIT_NAME | grep fingerprint}"
    fi
    # firewalls are only pointed out, never changed
    if have ufw && [[ "$(ufw status 2>/dev/null)" == "Status: active"* ]]; then
      echo "This machine's firewall (ufw) is on. If the page does not load:  sudo ufw allow from NETWORK to any port ${at##*:} proto tcp"
    elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
      echo "This machine's firewall (firewalld) is on. If the page does not load:  sudo firewall-cmd --permanent --add-port=${at##*:}/tcp && sudo firewall-cmd --reload"
    fi
  else
    scheme=http; grep -q '^https  *off' <<<"$status" || scheme=https
    echo "Open $scheme://$at/ on this machine (or through an SSH tunnel: ssh -L ${at##*:}:$at HOST)."
    echo "To reach it from other machines, over HTTPS and only from the addresses you name:"
    echo "  sudo $here/$PROG --listen IP --allow NETWORK"
  fi
  echo 'Next, in the browser: "SSH keys" (add the BIG-IP, make the key, put it there, test the login), then "Configuration".'
  echo "Back up $data to keep the accounts. Upgrade: run this script again. Remove: $PROG --uninstall."
} >&2
