#!/usr/bin/env bash
# install-test.sh - tests f5-cert-push-gui-install.sh in --stage mode (no root, no service, nothing outside a
# temporary folder). Usage: gui/tests/install-test.sh [DIST_DIR]   (DIST_DIR from gui/build.sh; built if missing)
# shellcheck disable=SC2015   # "test && ok || bad": ok cannot fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
inst="$repo/f5-cert-push-gui-install.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
dist="${1:-}"
if [[ -z "$dist" ]]; then
  dist="$work/dist"; bash "$repo/gui/build.sh" --version test --out "$dist" --arch "amd64 arm64" >/dev/null 2>&1 || { echo "build failed"; exit 1; }
fi
pass=0 fail=0
ok() { pass=$((pass+1)); }
bad() { fail=$((fail+1)); echo "FAIL: $*"; }
expect() {  # expect DESC EXPECTED_RC CMD...
  local d="$1" want="$2"; shift 2
  out="$("$@" 2>&1)"; rc=$?
  [[ $rc -eq $want ]] && ok || bad "$d: exit $rc, wanted $want: $out"
}

# a stand-in for the tool that answers --list --json
tool="$work/tool/f5-cert-push.sh"; mkdir -p "$work/tool"
cat >"$tool" <<'T'
#!/usr/bin/env bash
cat <<J
{"schema":1,"backup_dir_local":"/var/backups/f5-test","certs":[{"name":"c","cert":"/srv/certs/c/cert.pem","key":"/srv/certs/c/privkey.pem","chain":"","fullchain":"","le_dir":""},{"name":"w","cert":"/srv/we ird/x.pem","key":"","chain":"","fullchain":"","le_dir":""}]}
J
T
chmod +x "$tool"
printf '[defaults]\n' >"$work/etc.conf"; mkdir -p "$work/cfg"; cp "$work/etc.conf" "$work/cfg/f5.conf"
printf '#!/bin/sh\n' >"$work/tool/f5-cert-sort.sh"

run() { local st="$1"; shift; bash "$inst" --stage "$st" --from "$dist" --tool "$tool" --user f5gui --data /var/lib/f5-test "$@"; }

st="$work/s1"
expect "stage install" 0 run "$st" --config "$work/cfg/f5.conf"
u="$st/etc/systemd/system/f5-cert-push-gui.service"
[[ -x "$st/usr/local/bin/f5-cert-push-gui" ]] && ok || bad "binary missing or not executable"
[[ -f "$u" ]] && ok || bad "unit missing"
grep -q '^ExecStart=/usr/local/bin/f5-cert-push-gui serve --data /var/lib/f5-test --script '"$tool"' --config '"$work/cfg/f5.conf"' --sort-script ' "$u" && ok || bad "ExecStart: $(grep ExecStart "$u")"
for k in NoNewPrivileges=yes ProtectSystem=strict PrivateTmp=yes CapabilityBoundingSet= 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' MemoryDenyWriteExecute=yes User=f5gui; do
  grep -qxF "$k" "$u" && ok || bad "unit lacks $k"
done
rwl="$(grep '^ReadWritePaths=' "$u")"
for p in /var/lib/f5-test "$work/cfg" /var/backups/f5-test /srv/certs/c; do
  [[ "$rwl" == *" -$p"* || "$rwl" == "ReadWritePaths=-$p"* ]] && ok || bad "write list lacks $p: $rwl"
done
[[ "$rwl" == *"we ird"* || "$rwl" == *" -/etc"* ]] && bad "unsafe path in write list: $rwl" || ok
cmp -s "$dist/f5-cert-push-gui-linux-amd64" "$st/usr/local/bin/f5-cert-push-gui" || cmp -s "$dist/f5-cert-push-gui-linux-arm64" "$st/usr/local/bin/f5-cert-push-gui" && ok || bad "installed bytes differ from the built program"
[[ "$(stat -c %a "$st/var/lib/f5-test")" == 700 ]] && ok || bad "data folder mode"
grep -q "^/var/lib/f5-test/audit.log {" "$st/etc/logrotate.d/f5-cert-push-gui" && grep -q "su f5gui f5gui" "$st/etc/logrotate.d/f5-cert-push-gui" && ok || bad "logrotate file"

# a re-run keeps the previous program as .prev and does not touch the data folder
echo keep >"$st/var/lib/f5-test/users.json"
expect "stage upgrade" 0 run "$st" --config "$work/cfg/f5.conf"
[[ -f "$st/usr/local/bin/f5-cert-push-gui.prev" && "$(cat "$st/var/lib/f5-test/users.json")" == keep ]] && ok || bad "upgrade lost .prev or the data"

# a re-run with no options reads them back from the unit; a folder given with --rw stays
bare() { bash "$inst" --stage "$st" --from "$dist" "$@"; }
expect "stage with --rw" 0 run "$st" --config "$work/cfg/f5.conf" --rw /srv/extra
one="$(cat "$u")"; expect "stage re-run without options" 0 bare
[[ "$(cat "$u")" == "$one" && "$one" == *"-/srv/extra"* ]] && ok || bad "a re-run without options changed the unit: $(diff <(echo "$one") "$u")"
expect "root as the service account" 1 run "$work/s0" --user root
# a missing configuration's folder is on the write list, so it can be made and saved
expect "stage, no configuration" 0 run "$work/s10" --config /etc/f5-none/f5.conf
grep -q '^ReadWritePaths=.*-/etc/f5-none' "$work/s10/etc/systemd/system/f5-cert-push-gui.service" && ok || bad "the folder of a new configuration is not writable"

# the config directly in /etc: warns and does not make /etc writable
mkdir -p "$work/fakeetc"
st2="$work/s2"; out="$(run "$st2" --config /etc/f5-cert-push.conf 2>&1)"
[[ "$(grep '^ReadWritePaths=' "$st2/etc/systemd/system/f5-cert-push-gui.service")" != *" -/etc"* ]] && ok || bad "/etc became writable"

# a wrong checksum installs nothing
mkdir -p "$work/tamper"; cp "$dist"/* "$work/tamper/"; for f in "$work"/tamper/f5-cert-push-gui-linux-*; do printf 'x' >>"$f"; done
st3="$work/s3"
expect "tampered program" 1 run "$st3" --config "$work/cfg/f5.conf" --from "$work/tamper"
[[ ! -e "$st3/usr/local/bin/f5-cert-push-gui" ]] && ok || bad "a program with a wrong checksum was installed"
echo "$out" | head -0
# no line for this program in SHA256SUMS
mkdir -p "$work/noline"; cp "$dist"/f5-cert-push-gui-linux-* "$work/noline/"; : >"$work/noline/SHA256SUMS"
expect "no checksum line" 1 run "$work/s4" --config "$work/cfg/f5.conf" --from "$work/noline"
# a line that only matches by prefix is not accepted
mkdir -p "$work/prefix"; cp "$dist"/* "$work/prefix/"; sed -i 's/f5-cert-push-gui-linux-/XX-f5-cert-push-gui-linux-/' "$work/prefix/SHA256SUMS"
expect "a checksum for another name" 1 run "$work/s5" --config "$work/cfg/f5.conf" --from "$work/prefix"
# bad arguments
expect "unsafe data path" 1 run "$work/s6" --data '/var/lib/x y'
expect "unknown option" 1 run "$work/s7" --bogus
expect "bad account name" 1 run "$work/s8" --user 'Bad Name'
expect "no tool" 1 bash "$inst" --stage "$work/s9" --from "$dist" --tool "$work/none.sh"
# --listen, --allow and --port are checked before anything else
says() { expect "$1" "$2" "${@:4}"; grep -qF -- "$3" <<<"$out" && ok || bad "$1: no '$3' in: $out"; }
says "--listen alone" 1 "needs --allow" bash "$inst" --check --listen 192.0.2.1
says "--allow alone" 1 "go with --listen" bash "$inst" --check --allow 192.0.2.1
says "--listen with a name" 1 "not a name" bash "$inst" --check --listen server.example --allow 192.0.2.1
says "--listen everywhere" 1 "name one address" bash "$inst" --check --listen 0.0.0.0 --allow 192.0.2.1
says "--listen everywhere, IPv6" 1 "name one address" bash "$inst" --check --listen :: --allow 192.0.2.1
says "--allow with a name" 1 "give addresses" bash "$inst" --check --listen 127.0.0.1 --allow any
says "a port out of range" 1 "between 1 and 65535" bash "$inst" --check --listen 127.0.0.1 --allow 192.0.2.1 --port 70000
says "a low port" 1 "without privileges" bash "$inst" --check --listen 127.0.0.1 --allow 192.0.2.1 --port 443
says "another machine's address" 1 "not an address of this machine" bash "$inst" --check --listen 192.0.2.1 --allow 192.0.2.1
expect "--listen in a stage" 1 run "$work/s11" --listen 127.0.0.1 --allow 192.0.2.1

# --check: a machine without some programs hears of all of them at once, and how to install them
mkdir "$work/bin"; for f in /usr/bin/* /bin/*; do ln -sf "$f" "$work/bin/" 2>/dev/null; done
rm -f "$work"/bin/{ssh,ssh-keygen,ssh-keyscan,cmp,openssl,curl,wget,apt-get,dnf,yum,zypper}
lean() { PATH="$work/bin" /bin/bash "$inst" --check "$@"; }
printf '#!/bin/sh\n' >"$work/bin/apt-get"; chmod +x "$work/bin/apt-get"
says "missing programs" 1 "not found: ssh ssh-keygen ssh-keyscan" lean
for t in "not found: cmp" "not found: openssl" "nothing was changed" "apt-get install -y curl diffutils openssh-client openssl"; do grep -qF -- "$t" <<<"$out" && ok || bad "missing programs: no '$t' in: $out"; done
mv "$work/bin/apt-get" "$work/bin/dnf"
says "missing programs, dnf" 1 "sudo dnf install -y curl diffutils openssh-clients openssl" lean
if [[ $EUID -ne 0 ]]; then
  says "--check without root says so" 1 "not running as root" bash "$inst" --check --from "$dist"
  says "an install without root" 1 "run this as root" bash "$inst" --from "$dist"
fi

# uninstall in the stage
expect "uninstall" 0 bash "$inst" --stage "$st" --uninstall
[[ ! -e "$st/usr/local/bin/f5-cert-push-gui" && ! -e "$u" && ! -e "$st/etc/logrotate.d/f5-cert-push-gui" && -d "$st/var/lib/f5-test" ]] && ok || bad "uninstall left the program or removed the data"
expect "purge needs a real install" 1 bash "$inst" --stage "$st" --uninstall --purge

echo "install-test: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
