#!/usr/bin/env bash
# Live test of the GUI's CHANGE pages against a real BIG-IP: upload certificate files, dry run + confirm +
# deploy, a second deployment, then a rollback, all through the web pages (curl is the browser).
# It changes the BIG-IP, but only objects named zzz-gui-*, and removes them again.
#
#   F5_TEST_CONFIRM=yes F5_TEST_HOST=IP F5_TEST_KEY=/path/key [F5_TEST_PEER_HOST=IP] \
#     tests/e2e-live.sh GUI_BINARY TOOL_SCRIPT SORT_SCRIPT
#
# Run it as the user that holds the SSH key (root, usually). Give the PEER when HOST is one unit of an HA
# pair: the cleanup then synchronises the pair so it ends In Sync.
set -u
[[ "${F5_TEST_CONFIRM:-}" == yes ]] || { echo "Refusing to run: this changes a real BIG-IP (zzz-gui-* objects only). Set F5_TEST_CONFIRM=yes." >&2; exit 2; }
GUI="$(realpath "$1")"; TOOL="$(realpath "$2")"
# shellcheck disable=SC2034  # SORT is the documented third argument; the tool finds f5-cert-sort.sh beside itself
SORT="$(realpath "$3")"
HOST="${F5_TEST_HOST:?}"; KEY="${F5_TEST_KEY:?}"; PEER="${F5_TEST_PEER_HOST:-}"
PORT="${F5GUI_E2E_PORT:-19447}"
T="$(mktemp -d)"; DATA="$T/data"; JAR="$T/jar"; KH="$T/known_hosts"; PASS=0; FAIL=0
DEST="$T/certs/zg"; U="http://127.0.0.1:${PORT}"
ok()  { PASS=$((PASS + 1)); echo "PASS  $1" >&2; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL  $1" >&2; [[ -n "${2:-}" ]] && echo "      $2" >&2; }
has() { if grep -q -- "$2" <<<"$1"; then ok "$3"; else bad "$3" "missing: $2"; fi; }
SSH=(ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$KH" -o LogLevel=ERROR)
f5() { "${SSH[@]}" "root@${HOST}" "$@"; }
f5p() { "${SSH[@]}" "root@${PEER}" "$@"; }

# shellcheck disable=SC2016  # the single-quoted commands run on the BIG-IP and expand there
cleanup() {
  [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null
  wait 2>/dev/null
  f5 'tmsh delete ltm profile client-ssl zzz-gui-p >/dev/null 2>&1
      for c in $(tmsh -q list sys file ssl-cert one-line recursive | awk "{print \$4}" | grep -E "(^|/)zzz-gui"); do tmsh delete sys crypto cert "$c" >/dev/null 2>&1; done
      for k in $(tmsh -q list sys file ssl-key one-line recursive | awk "{print \$4}" | grep -E "(^|/)zzz-gui"); do tmsh delete sys crypto key "$k" >/dev/null 2>&1; done
      rm -rf /shared/cert-backups/zzz-gui /var/run/f5-cert-push.lock; tmsh save sys config >/dev/null 2>&1; exit 0'
  if [[ -n "$PEER" ]]; then
    g="$(f5 "tmsh -q list cm device-group one-line" | awk '/type sync-failover/ {print $3; exit}')"
    [[ -n "$g" ]] && f5 "tmsh run cm config-sync to-group $g" >/dev/null 2>&1
    for _ in $(seq 1 40); do f5 "tmsh -q show cm sync-status field-fmt" | grep -q 'In Sync' && break; sleep 3; done
    f5 "tmsh -q show cm sync-status field-fmt" | grep -q 'In Sync' && echo "cleanup: the pair is In Sync" || echo "WARNING: the pair did not return to In Sync" >&2
    f5p 'rm -rf /shared/cert-backups/zzz-gui; exit 0' || true
  fi
  if [[ -n "$(f5 'tmsh -q list sys file ssl-cert one-line recursive | grep zzz-gui')" ]]; then echo "WARNING: zzz-gui objects remain on the BIG-IP" >&2; fi
  rm -rf "$T"
}
trap cleanup EXIT

# ---- a throwaway PKI: root -> intermediate -> two leaves ----
mkdir -p "$T/pki" && cd "$T/pki" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -subj "/CN=zzz Test Root" -days 5 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout inter.key -out inter.csr -subj "/CN=zzz Test Intermediate" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 5 -extfile ca.ext 2>/dev/null
for n in a b; do
  openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj "/CN=zzz.test" 2>/dev/null
  printf 'subjectAltName=DNS:zzz.test\n' > $n.ext
  openssl x509 -req -in $n.csr -CA inter.pem -CAkey inter.key -CAcreateserial -out $n.pem -days 5 -extfile $n.ext 2>/dev/null
done
fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'; }
FPA="$(fp a.pem)"; FPB="$(fp b.pem)"
cd "$T" || exit 1

# ---- the BIG-IP side: one throwaway profile ----
f5 "tmsh create ltm profile client-ssl zzz-gui-p defaults-from clientssl cert-key-chain replace-all-with { e1 { cert default.crt key default.key } }" >/dev/null && ok "fixture: the zzz-gui-p profile exists" || { bad "fixture"; exit 1; }
bound_fp() {
  local c; c="$(f5 "tmsh -q list ltm profile client-ssl zzz-gui-p cert-key-chain" | awk '/^            cert / {print $2; exit}')"
  [[ -n "$c" ]] && f5 "tmsh -q list sys file ssl-cert $c fingerprint" | awk '$1 == "fingerprint" { print $2 }' | sed 's#.*/##' | tr -d ':' | tr 'a-f' 'A-F'
}

mkdir -p "$DEST" && chmod 755 "$T" "$T/certs" "$DEST"
cat > "$T/tool.conf" <<CONF
[defaults]
backup_dir_local = $T/backups
backup_dir_remote = /shared/cert-backups/zzz-gui
lock_dir = $T/locks
sync = no
strict_host_key_checking = accept-new
known_hosts_file = $KH
connect_timeout = 10
[f5:lab]
host = $HOST
user = root
ssh_key = $KEY
[cert:zg]
cert = $DEST/cert.pem
key = $DEST/privkey.pem
chain = $DEST/chain.pem
object_prefix = zzz-gui
[deploy:zg]
f5 = lab
cert = zg
profile = zzz-gui-p
CONF
chmod 600 "$T/tool.conf"

# ---- the GUI ----
printf 'boss\nlive test long passphrase 5\n' | "$GUI" init --data "$DATA" 2>/dev/null && ok "manager created" || { bad "init"; exit 1; }
"$GUI" serve --listen "127.0.0.1:${PORT}" --data "$DATA" --script "$TOOL" --config "$T/tool.conf" 2>"$T/server.log" &
PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/login" && break; sleep 0.1; done
curl -s -o /dev/null -c "$JAR" -d 'user=boss&password=live+test+long+passphrase+5' "$U/login"
csrf() { curl -s -b "$JAR" "$U/" | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//'; }
CSRF="$(csrf)"; [[ -n "$CSRF" ]] && ok "signed in" || { bad "sign-in"; exit 1; }
# shellcheck disable=SC2034  # i only counts the tries
wait_job() { local loc="$1" i p; for i in $(seq 1 300); do p="$(curl -s -b "$JAR" "$U$loc")"; grep -q 'http-equiv="refresh"' <<<"$p" || { echo "$p"; return; }; sleep 1; done; echo "$p"; }
loc_of() { tr -d '\r' | sed -n 's/^Location: //Ip'; }
plan_of() { grep -o 'name="plan" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//'; }
sets_of() { grep -o '<code>[0-9]\{8\}-[0-9]\{6\}</code>' | head -1 | sed 's/<[^>]*>//g'; }

upload() {   # upload LEAF KEY  -> the review page
  curl -s -b "$JAR" -F "csrf=$CSRF" -F name=zg -F "files=@$T/pki/root.pem" -F "files=@$2" -F "files=@$1" -F "files=@$T/pki/inter.pem" "$U/certs"
}
write_files() {   # write_files LEAF KEY
  local rev plan
  rev="$(upload "$1" "$2")"
  has "$rev" 'Write the files' "the sort helper accepts the files"
  # shellcheck disable=SC2001  # strips every tag from a multi-line page
  grep -q "Write the files" <<<"$rev" || sed "s/<[^>]*>//g" <<<"$rev" | grep -v "^\s*$" | tail -25 >&2
  [[ ! -s "$DEST/cert.pem" || "$3" == again ]] || bad "files were written before the confirm"
  plan="$(plan_of <<<"$rev")"
  has "$(curl -s -b "$JAR" -d "csrf=$CSRF&plan=$plan" "$U/confirm")" 'were written' "the files are written after the confirm"
}

# deploy through the three steps
deploy() {   # deploy -> prints the backup set of the run
  local loc job plan
  loc="$(curl -s -b "$JAR" -D - -o /dev/null -d "csrf=$CSRF&dep=zg" "$U/deploy" | loc_of)"
  job="$(wait_job "$loc")"
  has "$job" 'DRYRUN\|DRY RUN\|would' "the dry run reports what would change"
  has "$job" 'Confirm and run' "the dry run offers the confirm"
  plan="$(plan_of <<<"$job")"
  loc="$(curl -s -b "$JAR" -D - -o /dev/null -d "csrf=$CSRF&plan=$plan" "$U/confirm" | loc_of)"
  job="$(wait_job "$loc")"
  has "$job" 'UPDATED' "the deployment reports UPDATED"
  grep -o '<code>[0-9]\{8\}-[0-9]\{6\}</code>' <<<"$job" | head -1 | sed 's/<[^>]*>//g'
}

echo "== first certificate"
write_files "$T/pki/a.pem" "$T/pki/a.key"
[[ "$(stat -c %a "$DEST/privkey.pem")" == 600 ]] && ok "the uploaded key is private (0600)" || bad "key mode"
[[ "$(bound_fp)" != "$FPA" ]] && ok "before the deploy the profile does not have the new certificate" || bad "already deployed?"
SET1="$(deploy)"
[[ -n "$SET1" ]] && ok "the run names its backup set ($SET1)" || bad "no backup set"
[[ "$(bound_fp)" == "$FPA" ]] && ok "the BIG-IP profile now uses certificate A" || bad "profile fingerprint (A)" "got $(bound_fp), want $FPA"
sleep 1
echo "== second certificate (replacing the uploaded files)"
write_files "$T/pki/b.pem" "$T/pki/b.key" again
[[ -n "$(ls "$DATA/previous" 2>/dev/null)" ]] && ok "the replaced files were kept" || bad "no copy of the replaced files"
SET2="$(deploy)"
[[ -n "$SET2" && "$SET2" != "$SET1" ]] && ok "a new backup set ($SET2)" || bad "backup set" "$SET1 / $SET2"
[[ "$(bound_fp)" == "$FPB" ]] && ok "the BIG-IP profile now uses certificate B" || bad "profile fingerprint (B)" "got $(bound_fp), want $FPB"

echo "== backups and rollback"
loc="$(curl -s -b "$JAR" -D - -o /dev/null -d "csrf=$CSRF&dep=zg" "$U/backups" | loc_of)"
job="$(wait_job "$loc")"
has "$job" "$SET2" "the backup list shows the set from the second deploy"
has "$job" 'Roll back to this set' "the list offers a rollback"
cp="$(curl -s -b "$JAR" -d "csrf=$CSRF&dep=zg&bigip=lab&set=$SET2" "$U/rollback")"
has "$cp" 'Confirm and roll back' "the rollback asks for a confirm"
[[ "$(bound_fp)" == "$FPB" ]] && ok "nothing changed before the confirm" || bad "changed before the confirm"
plan="$(plan_of <<<"$cp")"
loc="$(curl -s -b "$JAR" -D - -o /dev/null -d "csrf=$CSRF&plan=$plan" "$U/confirm" | loc_of)"
job="$(wait_job "$loc")"
has "$job" 'RESTORED\|ROLLED' "the rollback reports the restore"
[[ "$(bound_fp)" == "$FPA" ]] && ok "the BIG-IP profile is back on certificate A" || bad "profile fingerprint after rollback" "got $(bound_fp), want $FPA"

echo; echo "RESULT: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" == 0 ]]
