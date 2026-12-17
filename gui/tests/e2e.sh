#!/usr/bin/env bash
# End-to-end test of f5-cert-push-gui against the real f5-cert-push.sh, with curl as the browser.
#
#   tests/e2e.sh GUI_BINARY TOOL_SCRIPT TOOL_CONFIG [BIGIP_NAME]
#
# Starts the server on a private port with a private data folder, creates the manager from the console,
# signs in, and exercises the dashboard, a read-only check and (with BIGIP_NAME) a discovery. Nothing is
# changed on any BIG-IP: check and discover are read-only.
set -u
GUI="$1"; TOOL="$2"; CONF="$3"; BIGIP="${4:-}"
PORT="${F5GUI_E2E_PORT:-19446}"
T="$(mktemp -d)"; DATA="$T/data"; JAR="$T/jar"; PASS=0; FAIL=0
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null; wait 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
ok()   { PASS=$((PASS + 1)); echo "PASS  $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL  $1"; [[ -n "${2:-}" ]] && echo "      $2"; }
has()  { if grep -q -- "$2" <<<"$1"; then ok "$3"; else bad "$3" "missing: $2"; fi; }
lacks(){ if grep -q -- "$2" <<<"$1"; then bad "$3" "unexpected: $2"; else ok "$3"; fi; }
U="http://127.0.0.1:${PORT}"

# the console: init refuses weak passwords, then makes the manager
printf 'boss\nshort\n' | "$GUI" init --data "$DATA" 2>/dev/null && bad "init accepted a short password" || ok "init refuses a weak password"
printf 'boss\ncorrect long passphrase 77\n' | "$GUI" init --data "$DATA" 2>/dev/null && ok "init creates the manager" || bad "init failed"
printf 'second\ncorrect long passphrase 77\n' | "$GUI" init --data "$DATA" 2>/dev/null && bad "a second init was allowed" || ok "init refuses to run twice"
printf 'a viewer long passphrase 1\n' | "$GUI" user add watcher --role viewer --data "$DATA" 2>/dev/null && ok "user add (viewer)" || bad "user add"
[[ "$(stat -c %a "$DATA/users.json")" == 600 ]] && ok "the accounts file is private (0600)" || bad "accounts file mode"
grep -q 'argon2id' "$DATA/users.json" && ! grep -q 'passphrase' "$DATA/users.json" && ok "passwords are stored as argon2id hashes" || bad "password storage"
"$GUI" serve --listen 0.0.0.0:9 --data "$DATA" --script "$TOOL" --config "$CONF" 2>&1 | grep -q 'only loopback' && ok "serve refuses a non-loopback address" || bad "serve accepted 0.0.0.0"

"$GUI" serve --listen "127.0.0.1:${PORT}" --data "$DATA" --script "$TOOL" --config "$CONF" 2>"$T/server.log" &
PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/login" && break; sleep 0.1; done

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[[ "$(code "$U/")" == 303 ]] && ok "the dashboard needs a sign-in" || bad "unauthenticated dashboard"
[[ "$(code -H 'Host: evil.example' "$U/login")" == 421 ]] && ok "a foreign Host header is refused" || bad "host check"
[[ "$(code -c "$JAR" -d 'user=boss&password=wrong+wrong+wrong+wrong' "$U/login")" == 401 ]] && ok "a wrong password is refused" || bad "wrong password"
[[ "$(code -c "$JAR" -d 'user=boss&password=correct+long+passphrase+77' "$U/login")" == 303 ]] && ok "sign-in works" || bad "sign-in"

DASH="$(curl -s -b "$JAR" "$U/")"
has "$DASH" 'Deployments' "the dashboard lists the deployments"
CSRF="$(grep -o 'name="csrf" value="[^"]*"' <<<"$DASH" | head -1 | sed 's/.*value="//;s/"//')"
[[ -n "$CSRF" ]] && ok "the page carries a CSRF token" || bad "no CSRF token"
[[ "$(code -b "$JAR" -d 'csrf=nope' "$U/check")" == 403 ]] && ok "a POST without the token is refused" || bad "CSRF"

# poll a job page until it stops refreshing
wait_job() { local loc="$1" i p; for i in $(seq 1 240); do p="$(curl -s -b "$JAR" "$U$loc")"; grep -q 'http-equiv="refresh"' <<<"$p" || { echo "$p"; return; }; sleep 1; done; echo "$p"; }

LOC="$(curl -s -b "$JAR" -D - -o /dev/null -d "csrf=$CSRF" "$U/check" | tr -d '\r' | sed -n 's/^Location: //Ip')"
[[ "$LOC" == /jobs/* ]] && ok "a check starts a job" || bad "check did not start a job ($LOC)"
JOB="$(wait_job "$LOC")"
has "$JOB" 'Status:' "the check finished and reports a status"
lacks "$JOB" 'no usable answer' "the tool's JSON was understood"
echo "      check page: $(grep -o 'st-[A-Za-z_]*">[A-Za-z_]*' <<<"$JOB" | head -4 | tr '\n' ' ')"

if [[ -n "$BIGIP" ]]; then
  LOC="$(curl -s -b "$JAR" -D - -o /dev/null -d "csrf=$CSRF&bigip=$BIGIP" "$U/discover" | tr -d '\r' | sed -n 's/^Location: //Ip')"
  [[ "$LOC" == /jobs/* ]] && ok "a discovery starts a job" || bad "discover did not start a job ($LOC)"
  JOB="$(wait_job "$LOC")"
  has "$JOB" "$BIGIP" "the discovery page names the BIG-IP"
  has "$JOB" 'Client-ssl profiles' "the discovery lists client-ssl profiles"
  lacks "$JOB" 'could not be read' "the BIG-IP was read"
fi
[[ "$(code -b "$JAR" -d "csrf=$CSRF&bigip=--all" "$U/discover")" == 400 ]] && ok "an option-like BIG-IP name is refused" || bad "bad name"

# a viewer signs in but cannot start anything
VJ="$T/vjar"
curl -s -o /dev/null -c "$VJ" -d 'user=watcher&password=a+viewer+long+passphrase+1' "$U/login"
VC="$(curl -s -b "$VJ" "$U/" | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
[[ "$(code -b "$VJ" -d "csrf=$VC" "$U/check")" == 403 ]] && ok "a viewer cannot start a check" || bad "viewer check"

[[ "$(code -b "$JAR" -d "csrf=$CSRF" "$U/logout")" == 303 ]] && ok "sign-out works" || bad "logout"
[[ "$(code -b "$JAR" "$U/")" == 303 ]] && ok "the session is gone after sign-out" || bad "session after logout"
grep -q '"event":"login.ok"' "$DATA/audit.log" && grep -q '"event":"login.failed"' "$DATA/audit.log" && ok "sign-ins are in the audit log" || bad "audit log"
lacks "$(cat "$DATA/audit.log")" 'passphrase' "no password in the audit log"

echo; echo "RESULT: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" == 0 ]]
