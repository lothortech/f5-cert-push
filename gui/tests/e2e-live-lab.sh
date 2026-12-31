#!/usr/bin/env bash
# Live test of the Lab pages against a real BIG-IP HA pair: build the training lab through the web interface,
# deploy one renewed certificate with the tool the way a trainee does, reset the lab, then remove it. It
# changes only objects named lab-*, and refuses to start if the pair has any, or is not In Sync. The key it
# is given must already be authorised for root on both units; no key is added anywhere.
#
#   F5_TEST_CONFIRM=yes F5_TEST_HOST=ACTIVE F5_TEST_PEER_HOST=STANDBY F5_TEST_KEY=/path/key \
#     [F5_TEST_LAB_VS=A,B,C] gui/tests/e2e-live-lab.sh GUI_BINARY TOOL_SCRIPT
#
# F5_TEST_LAB_VS: three unused addresses for the lab's virtual servers (default: the build's own choice,
# .201-.203 of the BIG-IP's first /24 self IP). Run it as the user that holds the key (root, usually).
set -u
[[ "${F5_TEST_CONFIRM:-}" == yes ]] || { echo "Refusing to run: this builds lab-* objects on a real BIG-IP pair. Set F5_TEST_CONFIRM=yes." >&2; exit 2; }
GUI="$(realpath "$1")"; TOOL="$(realpath "$2")"
HOST="${F5_TEST_HOST:?}"; PEER="${F5_TEST_PEER_HOST:?}"; KEY="${F5_TEST_KEY:?}"; VSIPS="${F5_TEST_LAB_VS:-}"
LABDIR="$(dirname "$TOOL")/lab"
[[ -f "$LABDIR/build-lab.sh" && -f "$LABDIR/remove-lab.sh" ]] || { echo "no lab scripts in $LABDIR" >&2; exit 2; }
PORT="${F5GUI_E2E_PORT:-19449}"
T="$(mktemp -d)"; DATA="$T/data"; JAR="$T/jar"; KH="$T/known_hosts"; PASS=0; FAIL=0
U="http://127.0.0.1:${PORT}"
ok()  { PASS=$((PASS + 1)); echo "PASS  $1" >&2; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL  $1" >&2; [[ -n "${2:-}" ]] && echo "      $2" >&2; }
has() { if grep -q -- "$2" <<<"$1"; then ok "$3"; else bad "$3" "missing: $2"; fi; }
SSH=(ssh -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$KH" -o LogLevel=ERROR)
on() { local h="$1"; shift; "${SSH[@]}" "root@$h" "$@"; }
labcount() {   # labcount HOST: lab-* virtual servers, profiles, certificates and keys
  # shellcheck disable=SC2016  # the loop runs on the BIG-IP and expands there
  on "$1" 'n=0; for k in "ltm virtual" "ltm profile client-ssl" "sys file ssl-cert" "sys file ssl-key"; do
    c="$(tmsh -q list $k one-line 2>/dev/null | awk "{for (i = 1; i <= NF; i++) if (\$i == \"{\") { print \$(i-1); break }}" | grep -c "^lab-")"; n=$((n + c)); done; echo $n'
}
insync() { on "$HOST" 'tmsh -q show cm sync-status field-fmt' | grep -qx ' *status In Sync'; }
backups() { on "$1" 'ls -1d /shared/cert-backups/lab-* 2>/dev/null | grep -c .'; }
keys() { on "$1" 'grep -c . /var/ssh/root/authorized_keys'; }
certof() {   # certof HOST PROFILE: the certificates the profile uses, sorted
  on "$1" "tmsh -q list ltm profile client-ssl $2 cert-key-chain" | awk '$1 == "cert" {print $2}' | sed 's#^/Common/##' | LC_ALL=C sort | paste -sd, -
}
STARTED=0
cleanup() {
  [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null
  wait 2>/dev/null
  if (( STARTED )) && [[ "$(labcount "$HOST")" != 0 || "$(labcount "$PEER")" != 0 ]]; then
    echo "cleanup: lab items remain: removing them with remove-lab.sh" >&2
    bash "$LABDIR/remove-lab.sh" --yes --batch --host "$HOST" --peer "$PEER" --key "$KEY" --known-hosts "$KH" --key-comment '' --sync >&2 || true
  fi
  if (( STARTED )); then insync && echo "cleanup: the pair is In Sync" || echo "WARNING: the pair is not In Sync" >&2; fi
  rm -rf "$T"
}
trap cleanup EXIT

# ---- the pair must be clean before anything is changed ----
on "$HOST" true </dev/null && on "$PEER" true </dev/null || { echo "cannot log in to both units with $KEY" >&2; exit 1; }
[[ "$(on "$HOST" "tmsh -q show sys failover" | awk '{print tolower($2); exit}')" == active ]] || { echo "$HOST is not the active unit" >&2; exit 1; }
insync || { echo "the pair is not In Sync: not starting" >&2; exit 1; }
[[ "$(labcount "$HOST")" == 0 && "$(labcount "$PEER")" == 0 && "$(backups "$HOST")" == 0 && "$(backups "$PEER")" == 0 ]] \
  || { echo "the pair already has lab-* items: remove them first (lab/remove-lab.sh); not starting" >&2; exit 1; }
KA="$(keys "$HOST")"; KB="$(keys "$PEER")"
STARTED=1
ok "the pair is In Sync, with no lab items (host keys pinned in a private known_hosts file)"

# ---- the configuration and the GUI ----
cat > "$T/tool.conf" <<CONF
[defaults]
backup_dir_local = $T/backups
lock_dir = $T/locks
known_hosts_file = $KH
connect_timeout = 10
[f5:a]
host = $HOST
user = root
ssh_key = $KEY
CONF
chmod 600 "$T/tool.conf"
mkdir -p "$DATA" && chmod 700 "$DATA"
printf '{"lab":true}\n' > "$DATA/settings.json"
printf 'boss\nlive test long passphrase 6\n' | "$GUI" init --data "$DATA" 2>/dev/null && ok "manager created" || { bad "init"; exit 1; }
"$GUI" serve --listen "127.0.0.1:${PORT}" --data "$DATA" --script "$TOOL" --config "$T/tool.conf" --lab-dir "$LABDIR" 2>"$T/server.log" &
PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/login" && break; sleep 0.1; done
curl -s -o /dev/null -c "$JAR" -d 'user=boss&password=live+test+long+passphrase+6' "$U/login"
CSRF="$(curl -s -b "$JAR" "$U/" | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
[[ -n "$CSRF" ]] && ok "signed in" || { bad "sign-in"; exit 1; }
# shellcheck disable=SC2034  # i only counts the tries
wait_job() { local i p; for i in $(seq 1 600); do p="$(curl -s -b "$JAR" "$U$1")"; grep -q 'http-equiv="refresh"' <<<"$p" || { echo "$p"; return; }; sleep 1; done; echo "$p"; }
loc_of() { tr -d '\r' | sed -n 's/^Location: //Ip'; }
post() { curl -s -b "$JAR" -D - -o "$T/body" "$@"; }
code_of() { tr -d '\r' | awk 'NR == 1 {print $2}'; }
unhtml() { sed 's/&#43;/+/g; s/&#39;/'"'"'/g; s/&quot;/"/g; s/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g'; }

has "$(curl -s -b "$JAR" "$U/")" 'href="/lab"' "the Lab link shows once the lab pages are on"
echo "== the pair is recognised" >&2
t="$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=a" "$U/ssh/test")"
has "$t" 'The key login works' "the login test of the first unit"
has "$t" "($PEER), is not in the configuration" "it names the other unit of the pair, by its management address"
has "$(curl -s -b "$JAR" "$U/ssh")" 'is one unit of an HA pair' "and so does the SSH keys page"
printf '[f5:b]\nhost = %s\nuser = root\nssh_key = %s\n' "$PEER" "$KEY" >> "$T/tool.conf"
t="$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=b" "$U/ssh/test")"
has "$t" 'The key login works' "the login test of the second unit"
grep -q 'is one unit of an HA pair' <<<"$t$(curl -s -b "$JAR" "$U/ssh")" && bad "the reminder is still there" || ok "the reminder is gone with both units listed"

page="$(curl -s -b "$JAR" "$U/lab")"
has "$page" 'action="/lab/build"' "the lab page offers a build"

echo "== build" >&2
[[ "$(post -d "csrf=$CSRF&bigip=a&standby=b&confirm=b" "$U/lab/build" | code_of)" == 400 ]] && ok "a build with the wrong confirmation is refused" || bad "wrong confirmation"
loc="$(post --data-urlencode "csrf=$CSRF" -d "bigip=a&standby=b&confirm=a" --data-urlencode "vs_ips=$VSIPS" "$U/lab/build" | loc_of)"
[[ "$loc" == /jobs/* ]] && ok "the build starts" || { bad "build start" "$(cat "$T/body")"; exit 1; }
job="$(wait_job "$loc" | unhtml)"
has "$job" 'Finished\.' "the build finishes cleanly"
has "$job" 'the lab is ready' "build-lab.sh reports the lab ready"
has "$job" 'nothing is added to authorized_keys' "no key is authorised"
has "$job" 'lab-vs3 .*(ECDSA) .*lab.test' "the wildcard virtual server serves its ECDSA certificate"
grep -q 'NO ANSWER' <<<"$job" && bad "a lab virtual server did not answer" "$(grep 'NO ANSWER' <<<"$job")" || ok "every lab virtual server answers"
[[ "$(labcount "$HOST")" == 19 ]] && ok "19 lab items on the active unit" || bad "lab items on $HOST: $(labcount "$HOST")"
insync && ok "the pair is In Sync after the build" || bad "not In Sync after the build"
[[ "$(labcount "$PEER")" == 19 ]] && ok "the standby has the lab too" || bad "lab items on $PEER: $(labcount "$PEER")"
[[ "$(keys "$HOST")" == "$KA" && "$(keys "$PEER")" == "$KB" ]] && ok "authorized_keys is unchanged on both units" || bad "authorized_keys changed"
[[ "$(stat -c %a "$DATA/lab")" == 700 ]] && ok "the lab folder is private" || bad "lab folder mode $(stat -c %a "$DATA/lab")"

page="$(curl -s -b "$JAR" "$U/lab")"
has "$page" 'The lab is built' "the lab page shows the lab"
has "$page" 'action="/lab/reset"' "a reset is offered"
grep -q 'action="/lab/build"' <<<"$page" && bad "a second build is offered" || ok "no second build is offered"
got="$(curl -s -b "$JAR" "$U/lab/file?f=app1/app1.lab.test.crt")"
[[ "$got" == "$(cat "$DATA/lab/received/app1/app1.lab.test.crt")" && "$got" == *"BEGIN CERTIFICATE"* ]] && ok "a received certificate downloads" || bad "download"
curl -s -b "$JAR" -o "$T/r.zip" "$U/lab/received.zip"
python3 -c 'import sys, zipfile; n = zipfile.ZipFile(sys.argv[1]).namelist(); sys.exit(0 if "received/app2/app2.lab.test.pfx" in n and len(n) >= 20 else 1)' "$T/r.zip" \
  && ok "all received files download as one zip" || bad "zip"

echo "== a draft of every BIG-IP" >&2
post -d "csrf=$CSRF&bigip=" "$U/config/draft" | loc_of >"$T/loc"
d="$(wait_job "$(cat "$T/loc")" | grep -o '/config/raw?draft=[^"]*' | head -1)"
draft="$(curl -s -b "$JAR" "$U$d" | unhtml)"
[[ "$(grep -c '^\[deploy:lab-' <<<"$draft")" == 4 ]] && ok "the draft has the lab's four deployments" || bad "draft" "$(grep '^\[' <<<"$draft" | paste -sd' ')"
[[ "$(awk '/^\[/ {on = /^\[deploy:lab-/} on && /^f5 *= a, b$/' <<<"$draft" | grep -c .)" == 4 ]] && ok "each names both units" || bad "units in the draft" "$(grep '^f5 ' <<<"$draft" | paste -sd';')"

echo "== a trainee's deployment" >&2
R="$DATA/lab/received"
cat >> "$T/tool.conf" <<CONF
[cert:app1]
cert = $R/app1/app1.lab.test.crt
key = $R/app1/app1.lab.test.key
chain = $R/app1/intermediate.crt
object_prefix = lab-app1
[deploy:app1]
f5 = a
cert = app1
profile = lab-app1-clientssl
CONF
has "$(curl -s -b "$JAR" "$U/deploy")" 'Only one unit of an HA pair' "the Deploy page says that the deployment names one unit only"
"$TOOL" --config "$T/tool.conf" --deploy app1 >"$T/deploy.out" 2>&1 && ok "the tool deploys the renewed app1 certificate" || bad "deploy" "$(tail -5 "$T/deploy.out")"
c="$(certof "$HOST" lab-app1-clientssl)"
[[ "$c" == lab-app1-* && "$c" != lab-app1.crt ]] && ok "lab-app1-clientssl uses the renewed certificate ($c)" || bad "after the deploy the profile uses $c"
[[ "$(backups "$HOST")" -ge 1 ]] && ok "the deployment left a backup set" || bad "no backup set"
insync && ok "the pair is In Sync after the deployment" || bad "not In Sync after the deployment"

echo "== reset" >&2
[[ "$(post -d "csrf=$CSRF&confirm=b" "$U/lab/reset" | code_of)" == 400 ]] && ok "a reset with the wrong confirmation is refused" || bad "wrong confirmation"
loc="$(post -d "csrf=$CSRF&confirm=a" "$U/lab/reset" | loc_of)"
[[ "$loc" == /jobs/* ]] && ok "the reset starts" || { bad "reset start" "$(cat "$T/body")"; exit 1; }
job="$(wait_job "$loc" | unhtml)"
has "$job" 'Finished\.' "the reset finishes cleanly"
has "$job" 'back to its starting certificates' "remove-lab.sh --reset checks its work"
# shellcheck disable=SC2001  # strips every tag from a multi-line page
grep -q 'back to its starting certificates' <<<"$job" || sed 's/<[^>]*>//g' <<<"$job" | grep -v '^ *$' | tail -40 >&2
for h in "$HOST" "$PEER"; do
  [[ "$(certof "$h" lab-app1-clientssl)" == lab-app1.crt ]] && ok "$h: lab-app1-clientssl is back to lab-app1.crt" || bad "$h: lab-app1-clientssl uses $(certof "$h" lab-app1-clientssl)"
  [[ "$(certof "$h" lab-wild-clientssl)" == lab-wild-ec.crt,lab-wild.crt ]] && ok "$h: lab-wild-clientssl keeps both of its certificates" || bad "$h: lab-wild-clientssl uses $(certof "$h" lab-wild-clientssl)"
  [[ "$(labcount "$h")" == 19 ]] && ok "$h: exactly the 19 lab items the build made" || bad "$h: $(labcount "$h") lab items"
  [[ "$(backups "$h")" == 0 ]] && ok "$h: no lab backup sets" || bad "$h: lab backup sets remain"
done
insync && ok "the pair is In Sync after the reset" || bad "not In Sync after the reset"
[[ -f "$R/app1/app1.lab.test.crt" ]] && ok "the received files stay" || bad "received files gone"
"$TOOL" --config "$T/tool.conf" --deploy app1 >"$T/deploy2.out" 2>&1 && ok "the same certificate deploys again after the reset" || bad "redeploy" "$(tail -5 "$T/deploy2.out")"

echo "== remove" >&2
loc="$(post -d "csrf=$CSRF&confirm=a" "$U/lab/remove" | loc_of)"
[[ "$loc" == /jobs/* ]] && ok "the removal starts" || { bad "remove start" "$(cat "$T/body")"; exit 1; }
job="$(wait_job "$loc" | unhtml)"
has "$job" 'Finished\.' "the removal finishes cleanly"
has "$job" 'all lab items are gone' "remove-lab.sh checks its work"
[[ "$(labcount "$HOST")" == 0 && "$(labcount "$PEER")" == 0 ]] && ok "no lab items on either unit" || bad "lab items remain: $(labcount "$HOST")/$(labcount "$PEER")"
[[ "$(backups "$HOST")" == 0 && "$(backups "$PEER")" == 0 ]] && ok "no lab backup sets on either unit" || bad "backup sets remain"
insync && ok "the pair is In Sync after the removal" || bad "not In Sync after the removal"
[[ "$(keys "$HOST")" == "$KA" && "$(keys "$PEER")" == "$KB" ]] && ok "authorized_keys is unchanged on both units" || bad "authorized_keys changed"
[[ ! -e "$DATA/lab" && ! -e "$DATA/lab-state.json" ]] && ok "the lab folder and its state are gone" || bad "lab folder or state left"
has "$(curl -s -b "$JAR" "$U/lab")" 'action="/lab/build"' "a build is offered again"

echo "RESULT: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
