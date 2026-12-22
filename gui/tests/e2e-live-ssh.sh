#!/usr/bin/env bash
# Live test of the SSH key wizard against a real BIG-IP. It adds ONE throwaway key (named zzz-gui-ssh-test here)
# to the BIG-IP's root authorized_keys, using an admin key you already have, and removes it again by the key's
# own body. It pins the
# host key in a private known_hosts file, not yours.
#
#   F5_TEST_CONFIRM=yes F5_TEST_HOST=IP F5_TEST_KEY=ADMIN_KEY_FILE tests/e2e-live-ssh.sh GUI_BINARY TOOL_SCRIPT
set -u
[[ "${F5_TEST_CONFIRM:-}" == yes ]] || { echo "Refusing to run: this adds a throwaway key to a real BIG-IP. Set F5_TEST_CONFIRM=yes." >&2; exit 2; }
GUI="$(realpath "$1")"; TOOL="$(realpath "$2")"
HOST="${F5_TEST_HOST:?}"; ADMIN="${F5_TEST_KEY:?}"
PORT="${F5GUI_E2E_PORT:-19448}"
T="$(mktemp -d)"; DATA="$T/data"; JAR="$T/jar"; KH="$T/known_hosts"; PASS=0; FAIL=0; U="http://127.0.0.1:${PORT}"
ok()  { PASS=$((PASS + 1)); echo "PASS  $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL  $1"; [[ -n "${2:-}" ]] && echo "      $2"; }
has() { if grep -q -- "$2" <<<"$1"; then ok "$3"; else bad "$3" "missing: $2"; fi; }
admin_ssh() { ssh -i "$ADMIN" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$T/admin_kh" -o LogLevel=ERROR "root@$HOST" "$@"; }
cleanup() {
  [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null; wait 2>/dev/null
  # the line is found by the key itself (its base64 body), never by its comment: the comment is not ours to rely on
  if [[ -n "${BLOB:-}" ]]; then
    admin_ssh "f=/root/.ssh/authorized_keys; grep -vF -- '$BLOB' \$f > /root/.ssh/.zzz-gui-ak.tmp; cat /root/.ssh/.zzz-gui-ak.tmp > \$f; rm -f /root/.ssh/.zzz-gui-ak.tmp" 2>/dev/null
    if [[ "$(admin_ssh "grep -cF -- '$BLOB' /root/.ssh/authorized_keys" 2>/dev/null)" == 0 ]]; then echo "cleanup: the throwaway key is gone"; else echo "WARNING: the throwaway key is still in authorized_keys (key body $BLOB)" >&2; fi
  fi
  rm -rf "$T"
}
trap cleanup EXIT

cat > "$T/tool.conf" <<CONF
[defaults]
known_hosts_file = $KH
[f5:lab]
host = $HOST
CONF
chmod 600 "$T/tool.conf"
printf 'boss\nlive ssh test long passphrase 5\n' | "$GUI" init --data "$DATA" 2>/dev/null && ok "manager created" || { bad "init"; exit 1; }
"$GUI" serve --listen "127.0.0.1:${PORT}" --data "$DATA" --script "$TOOL" --config "$T/tool.conf" 2>"$T/server.log" &
PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/login" && break; sleep 0.1; done
curl -s -o /dev/null -c "$JAR" -d 'user=boss&password=live+ssh+test+long+passphrase+5' "$U/login"
CSRF="$(curl -s -b "$JAR" "$U/" | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
[[ -n "$CSRF" ]] && ok "signed in" || { bad "sign-in"; exit 1; }

curl -s -o /dev/null -b "$JAR" -d "csrf=$CSRF&name=zzz-gui-ssh-test&type=ed25519" "$U/ssh/key"
[[ -f "$DATA/keys/zzz-gui-ssh-test" && "$(stat -c %a "$DATA/keys/zzz-gui-ssh-test")" == 600 ]] && ok "the key is made, mode 600" || bad "key made"
BLOB="$(awk '{print $2}' "$DATA/keys/zzz-gui-ssh-test.pub" 2>/dev/null)"
[[ -n "$BLOB" ]] || { bad "no public key to track"; exit 1; }

# the host key: the page shows what the BIG-IP presents; the console's own answer is what we compare to
HK="$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=lab" "$U/ssh/hostkey")"
# shellcheck disable=SC2001  # decodes the HTML entity before matching
PRES="$(sed 's/&#43;/+/g' <<<"$HK" | grep -o 'SHA256:[A-Za-z0-9+/]*' | head -1)"
[[ -n "$PRES" ]] && ok "the page shows the presented fingerprint ($PRES)" || bad "no fingerprint on the page"
# shellcheck disable=SC2016  # the loop runs on the BIG-IP and expands there
CONSOLE="$(admin_ssh 'for f in /config/ssh/ssh_host_*_key.pub /etc/ssh/ssh_host_*_key.pub; do [ -f $f ] && ssh-keygen -lf $f; done')"
has "$CONSOLE" "$PRES" "the BIG-IP's own console shows the same fingerprint"
[[ "$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -d "csrf=$CSRF&f5=lab" --data-urlencode "fingerprint=SHA256:wrong" "$U/ssh/pin")" == 422 ]] && ok "a wrong fingerprint is refused" || bad "wrong fingerprint accepted"
[[ ! -e "$KH" ]] && ok "nothing pinned on the wrong one" || bad "pinned wrongly"
has "$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=lab" --data-urlencode "fingerprint=$CONSOLE" "$U/ssh/pin")" "Pinned now" "the console's answer pins it"

# use the key (a configuration change through the review), then do it with the admin key at the 'console'
RB="$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=lab&key=zzz-gui-ssh-test" "$U/ssh/use")"
PLAN="$(grep -o 'name="plan" value="[^"]*"' <<<"$RB" | head -1 | sed 's/.*value="//;s/"//')"
has "$(curl -s -b "$JAR" -d "csrf=$CSRF&plan=$PLAN" "$U/confirm")" "Configuration saved" "the key is chosen for the BIG-IP through the configuration review"
has "$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=lab" "$U/ssh/test")" "does not accept this key" "before authorizing, the key is not accepted"
OUT="$("$GUI" authorize-key --data "$DATA" --f5 lab --config "$T/tool.conf" --admin-key "$ADMIN" </dev/null 2>&1)"
[[ $EUID -ne 0 ]] || has "$OUT" "fingerprint must be confirmed" "root is asked for the fingerprint again although the key is pinned"
OUT="$("$GUI" authorize-key --data "$DATA" --f5 lab --config "$T/tool.conf" --admin-key "$ADMIN" --fingerprint "$CONSOLE" 2>&1)"
has "$OUT" "added to authorized_keys" "authorize-key adds the key"
has "$OUT" "login with the key works" "authorize-key tests the login"
OUT2="$("$GUI" authorize-key --data "$DATA" --f5 lab --config "$T/tool.conf" --admin-key "$ADMIN" --fingerprint "$CONSOLE" 2>&1)"
has "$OUT2" "was already there" "a second run adds nothing"
[[ "$(admin_ssh "grep -cF -- '$BLOB' /root/.ssh/authorized_keys")" == 1 ]] && ok "exactly one line on the BIG-IP" || bad "line count"
[[ "$(admin_ssh 'stat -c %a /root/.ssh /root/.ssh/authorized_keys' | tr '\n' ' ')" == "700 600 " ]] && ok "the .ssh permissions are 700 and 600" || bad "permissions"
TEST="$(curl -s -b "$JAR" -d "csrf=$CSRF&f5=lab" "$U/ssh/test")"
has "$TEST" "The key login works" "the page's login test passes"
has "$TEST" "BIG-IP [0-9]" "it reads the BIG-IP version"

# the tool itself can use it, exactly as it will in production
D="$(curl -s -b "$JAR" -d "csrf=$CSRF&bigip=lab" "$U/discover" -D - -o /dev/null | tr -d '\r' | sed -n 's/^Location: //Ip')"
for _ in $(seq 1 120); do P="$(curl -s -b "$JAR" "$U$D")"; grep -q 'http-equiv="refresh"' <<<"$P" || break; sleep 1; done
has "$P" "Client-ssl profiles" "the tool's own discovery works with the new key and the pinned host key"

echo; echo "RESULT: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" == 0 ]]
