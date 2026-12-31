#!/usr/bin/env bash
# The lab guide (docs/LAB-WEB.md), step by step through the web interface, against an EMULATED BIG-IP pair (tests/sim)
# behind real SSH servers. It needs no root and no BIG-IP, and leaves nothing behind.
#
#   gui/tests/e2e-lab-guide.sh GUI_BINARY SIMSSH      (SIMSSH from: go build -o simssh ./tests/simssh)
#
# shellcheck disable=SC2001,SC2015,SC2016,SC2086   # "test && ok || bad": ok cannot fail; the paths are fixed names
set -uo pipefail
GUI="$(realpath "$1")"; SIM="$(realpath "$2")"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W="$(mktemp -d)"; export HOME="$W/home"; mkdir -m 700 "$HOME"
PORT="${F5GUI_E2E_PORT:-19451}"; SP="${F5GUI_SIM_PORT:-22151}"; U="http://127.0.0.1:$PORT"; DATA="$W/data"; CONF="$W/etc/f5.conf"; JAR="$W/jar"
PASS=0 FAIL=0 PIDS=()
ok() { PASS=$((PASS+1)); echo "PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL  $1"; [[ -z "${2:-}" ]] || printf '%s\n' "$2" | sed 's/<[^>]*>//g' | grep -v '^[[:space:]]*$' | tail -14 | cut -c1-300 | sed 's/^/      /'; }
is() { [[ "$1" == "$2" ]] && ok "$3" || bad "$3" "got '$1', want '$2'"; }
has() { grep -q -- "$2" <<<"$1" && ok "$3" || bad "$3" "$1"; }
hasnt() { grep -q -- "$2" <<<"$1" && bad "$3" "$1" || ok "$3"; }
trap 'kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; rm -rf "$W"' EXIT

python3 "$repo/tests/sim/fake-tmsh.py" --init "$W/units" pair 17.1.3.4 >/dev/null || exit 1
big() { SIM_ROOT="$W/units" SIM_DEVBIN="$repo/tests/sim/dev-bin" "$repo/tests/sim/client-bin/ssh" "root@192.0.2.1$1" "$2"; }   # on unit 1 or 2
for n in 1 2; do
  dev="$(cat "$W/units/hosts/192.0.2.1$n")"
  SIM_ROOT="$W/units" SIM_DEVBIN="$repo/tests/sim/dev-bin" "$SIM" -listen "127.0.0.$n:$SP" -home "$dev/home" -password pw -- "$repo/tests/sim/client-bin/ssh" "root@192.0.2.1$n" >"$W/fp$n" 2>"$W/err$n" </dev/null &
  PIDS+=($!)
  for _ in $(seq 50); do [[ -s "$W/fp$n" ]] && break; sleep 0.1; done
done
mkdir -m 700 "$W/etc" "$DATA"; printf '[defaults]\nbackup_dir_local = %s/backups\nlock_dir = %s/locks\nknown_hosts_file = %s/known_hosts\n' "$W" "$W" "$W" >"$CONF"; chmod 600 "$CONF"
printf 'boss\nlab guide long passphrase 9\n' | "$GUI" init --data "$DATA" >/dev/null 2>&1
"$GUI" serve --listen "127.0.0.1:$PORT" --data "$DATA" --script "$repo/f5-cert-push.sh" --config "$CONF" 2>"$W/server.log" & PIDS+=($!)
for _ in $(seq 50); do curl -s -o /dev/null "$U/login" && break; sleep 0.1; done
curl -s -o /dev/null -c "$JAR" -d 'user=boss&password=lab+guide+long+passphrase+9' "$U/login"
page() { curl -s -b "$JAR" "$U$1"; }
CSRF="$(page /ssh | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
post() { local p="$1"; shift; curl -s -b "$JAR" --data-urlencode "csrf=$CSRF" "$@" "$U$p"; }
plan_of() { grep -o 'name="plan" value="[^"]*"' <<<"$1" | head -1 | sed 's/.*value="//;s/"//'; }
sum_of() { grep -o 'name="sum" value="[0-9a-f]*"' <<<"$1" | head -1 | sed 's/.*value="//;s/"//'; }
unhtml() { sed 's/&#43;/+/g; s/&#39;/'"'"'/g; s/&#34;/"/g; s/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g'; }
save() { has "$(post /confirm -d "plan=$(plan_of "$2")")" 'Configuration saved' "$1"; }
job() {   # job PATH FIELDS... -> the finished job's page
  local p="$1" l; shift
  for _ in $(seq 100); do   # the interface's own check, a minute after its start, may be running: wait for it as a user would
    l="$(curl -s -b "$JAR" -D - -o "$W/body" --data-urlencode "csrf=$CSRF" "$@" "$U$p" | tr -d '\r' | sed -n 's/^Location: //Ip')"
    [[ -z "$l" ]] && grep -q 'Another run is in progress' "$W/body" || break; sleep 1
  done
  [[ -n "$l" ]] || { cat "$W/body"; return; }
  for _ in $(seq 400); do p="$(page "$l")"; grep -q 'http-equiv="refresh"' <<<"$p" || break; sleep 0.3; done
  printf '%s' "$p"
}
deploy() { local j; j="$(job /deploy -d "dep=$1")"; [[ -n "$(plan_of "$j")" ]] || { printf '%s' "$j"; return; }; job /confirm -d "plan=$(plan_of "$j")"; }
add() { has "$(post /config/propose -d "sum=$(sum_of "$(page /config)")" -d new_kind=f5 -d "new_name=$1" -d new_key=host -d "new_val=$2" -d new_key=port -d "new_val=$SP")" 'name="plan"' "$1 is proposed"; }
upload() {   # upload CERT FILES... -> the review page
  local n="$1" f a=(); shift; for f in "$@"; do a+=(-F "files=@$f"); done
  curl -s -b "$JAR" -F "csrf=$CSRF" -F "name=$n" "${a[@]}" "$U/certs"
}
write() { has "$(post /confirm -d "plan=$(plan_of "$2")")" 'were written' "$1"; }
certof() { big "$1" "tmsh -q list ltm profile client-ssl $2 cert-key-chain" | awk '$1 == "cert" {print $2}' | sort | paste -sd, -; }

echo "== before the lab: both units"
post /ssh/key -d name=main -d type=ecdsa -o /dev/null
unit() {   # unit NAME ADDRESS N
  save "$1 is added" "$(post /config/propose -d "sum=$(sum_of "$(page /config)")" -d new_kind=f5 -d "new_name=$1" -d new_key=host -d "new_val=$2" -d new_key=port -d "new_val=$SP")"
  save "$1 uses the key" "$(post /ssh/use -d "f5=$1" -d key=main)"
  mkdir -p "$(cat "$W/units/hosts/192.0.2.1$3")/home/.ssh"; cat "$DATA/keys/main.pub" >>"$(cat "$W/units/hosts/192.0.2.1$3")/home/.ssh/authorized_keys"
  has "$(post /ssh/pin -d "f5=$1" --data-urlencode "fingerprint=$(cat "$W/fp$3")")" 'Pinned now' "$1's host key is pinned"
}
has "$(page /ssh)" 'href="#add">Add a BIG-IP' "the SSH keys page has the button"
unit bigip-a 127.0.0.1 1
t="$(post /ssh/test -d f5=bigip-a)"; has "$t" 'The key login works' "login to bigip-a"
has "$t" 'bigip-b.lab</strong> (192.0.2.12), is not in the configuration' "the login test names the missing unit"
has "$(page /ssh)" 'is one unit of an HA pair' "and so does the SSH keys page"
has "$(page '/ssh?add=192.0.2.12')" 'value="192.0.2.12"' "the link fills in the address"
unit bigip-b 127.0.0.2 2
t="$(post /ssh/test -d f5=bigip-b)"; has "$t" 'The key login works' "login to bigip-b"; hasnt "$t$(page /ssh)" 'HA pair, and the other' "the reminder is gone, although the pair uses other addresses"

echo "== 1-2 turn the lab on, build"
page /settings >"$W/s"; has "$(cat "$W/s")" 'name="lab"' "the switch is in Settings"
has "$(curl -s -b "$JAR" -L --data-urlencode "csrf=$CSRF" -d listen_host=127.0.0.1 -d "port=$PORT" -d tls=off -d idle=30 -d max=12 -d lab=yes "$U/settings")" 'lab' "lab on"
has "$(page /lab)" 'action="/lab/build"' "the Lab page offers a build"
has "$(page /lab/guide)" '8-roll-back-and-forward-again' "the guide opens"
j="$(job /lab/build -d bigip=bigip-a -d standby=bigip-b -d confirm=bigip-a -d vs_ips=198.51.100.201,198.51.100.202,198.51.100.203)"; has "$j" 'Finished\.' "the lab is built"
R="$DATA/lab/received"; find "$R" -type f | sed "s#$R/##" | sort
[[ "${STOP:-}" == build ]] && { echo "$j" | sed 's/<[^>]*>//g'; exit; }

echo "== 3 discover"
j="$(job /discover -d bigip=bigip-a)"; for x in lab-app1-clientssl lab-spare lab-legacy 'In Sync'; do has "$j" "$x" "Discover shows $x"; done
echo "== 4 draft"
j="$(job /config/draft -d bigip=)"; d="$(grep -o '/config/raw?draft=[^"]*' <<<"$j" | head -1)"; pg="$(page "$d")"
text="$(unhtml <<<"$pg" | sed -n '/<textarea/,/<\/textarea>/p' | sed 's/.*<textarea[^>]*>//; s/<\/textarea>.*//')"

for c in lab-app1-clientssl lab-app2-clientssl lab-wild-clientssl lab-wild-clientssl-2; do has "$text" "^cert .*= $W/etc/certs/$c/cert.pem" "the draft has $c, with its files beside the configuration"; done
is "$(grep -c '^f5 .*= bigip-a, bigip-b' <<<"$text")" 4 "each of the four deployments names both units"
text="$(sed '/^\[deploy:lab-/,/^enabled/ s/^enabled = no/enabled = yes/' <<<"$text")"
save "the draft is saved" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d mode=raw --data-urlencode "text=$text")"
save "min_days_valid = 7" "$(post /config/propose -d "sum=$(sum_of "$(page /config)")" -d add_sect=defaults -d add_key=min_days_valid -d add_val=7)"

echo "== 5 certificates"
rev="$(upload lab-app1-clientssl "$R"/app1/*)"; write "app1 is uploaded" "$rev"
write "the RSA wildcard" "$(upload lab-wild-clientssl-2 "$R"/wildcard/*)"
write "the ECDSA wildcard" "$(upload lab-wild-clientssl "$R"/wildcard-ec/*)"
rev="$(upload lab-app2-clientssl "$R"/app2/app2.lab.test.pfx)"; has "$rev" 'needs its password' "a .pfx is refused, with the reason"
openssl pkcs12 -in "$R/app2/app2.lab.test.pfx" -passin pass:lab -nodes -out "$W/app2.pem" 2>/dev/null
write "app2, converted to one .pem" "$(upload lab-app2-clientssl "$W/app2.pem")"

echo "== 6 check"
j="$(job /check)"; is "$(grep -o 'st-OUTDATED' <<<"$j" | wc -l)" 8 "every lab deployment is out of date, on both units"

echo "== 7 deploy app1"
j="$(deploy "lab-app1-clientssl-bigip-a")"; has "$j" 'UPDATED' "app1 is updated"; has "$j" 'IN_SYNC' "and the standby is in sync"; is "$(certof 1 lab-app1-clientssl)" "$(certof 2 lab-app1-clientssl)" "both units use the same certificate"

echo "== 8 bad certificates"
for b in expired wrong-key encrypted-key; do rev="$(upload lab-app1-clientssl "$R/bad/$b"/*)"; has "$rev" 'nothing was written' "$b is refused at the upload"; sed 's/<[^>]*>//g' <<<"$rev" | grep '\[-\]'; done
write "expires-soon is a usable certificate" "$(upload lab-app1-clientssl "$R/bad/expires-soon"/*)"
j="$(job /deploy -d "dep=lab-app1-clientssl-bigip-a")"; has "$j" 'min_days_valid is 7' "but the dry run refuses it"; is "$(plan_of "$j")" "" "and cannot be confirmed"
write "the good files again" "$(upload lab-app1-clientssl "$R"/app1/*)"

echo "== 9 roll back"
j="$(deploy "lab-app2-clientssl-bigip-a")"; has "$j" 'UPDATED' "app2 is updated"
j="$(job /backups -d "dep=lab-app2-clientssl-bigip-a")"; set1="$(grep -o 'name="set" value="[0-9-]*"' <<<"$j" | sed 's/.*value="//;s/"//' | sort | tail -1)"
j="$(job /confirm -d "plan=$(plan_of "$(post /rollback -d "dep=lab-app2-clientssl-bigip-a" -d bigip=bigip-a -d "set=$set1")")")"; has "$j" 'RESTORED' "app2 is rolled back"; is "$(certof 1 lab-app2-clientssl)$(certof 2 lab-app2-clientssl)" "lab-app2.crtlab-app2.crt" "to its old certificate, on both units"

echo "== 10 out of sync"
big 1 'tmsh modify ltm profile client-ssl lab-app1-clientssl description "unsynced change"'
j="$(job /deploy -d "dep=lab-app2-clientssl-bigip-a")"; has "$j" 'Changes Pending' "the dry run warns about a pair that is not In Sync"
was="$(certof 1 lab-app2-clientssl)"; j="$(job /confirm -d "plan=$(plan_of "$j")")"; has "$j" 'st-FAILED' "the run is refused"; is "$(certof 1 lab-app2-clientssl)" "$was" "and changes nothing"
big 1 'tmsh run cm config-sync to-group dg-failover'
j="$(deploy "lab-app2-clientssl-bigip-a")"; has "$j" 'UPDATED' "after a sync it deploys"

echo "== 11 failover"
big 1 'tmsh run sys failover standby'
for x in "" -2; do j="$(deploy "lab-wild-clientssl$x-bigip-a")"; has "$j" 'UPDATED' "lab-wild-clientssl$x deploys with bigip-b active"; done
big 2 'tmsh run sys failover standby'
j="$(job /check)"; has "$j" 'st-UPTODATE' "the check after the failback ran"; hasnt "$j" 'st-OUTDATED\|st-FAILED\|st-ERROR' "after the failback everything is up to date"
big 1 'tmsh list ltm profile client-ssl lab-wild-clientssl cert-key-chain'

echo "== 12 half a pair"
pg="$(page /config)"; f="$(grep -o 'name="set\.[0-9]*\.f5" value="bigip-a, bigip-b"' <<<"$pg" | head -1 | sed 's/name="//;s/".*//')"
save "one unit is taken out of a deployment" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d "$f=bigip-a")"
has "$(page /deploy)" 'Only one unit of an HA pair' "the Deploy page says so"
save "and put back" "$(post /config/propose -d "sum=$(sum_of "$(page /config)")" --data-urlencode "$f=bigip-a, bigip-b")"
hasnt "$(page /deploy)" 'Only one unit of an HA pair' "the hint is gone"

echo "== 13 reset, remove"
j="$(job /lab/reset -d confirm=bigip-a)"; has "$j" 'Finished\.' "the lab is reset"; is "$(certof 1 lab-app1-clientssl)" lab-app1.crt "to its starting certificates"
j="$(job /check)"; has "$j" 'st-OUTDATED' "so the check finds everything out of date again"
j="$(job /lab/remove -d confirm=bigip-a)"; has "$j" 'Finished\.' "the lab is removed"; has "$(page /lab)" 'action="/lab/build"' "a build is offered again"
a=(); for x in $(grep -o '^\[\(cert\|deploy\):lab-[^]]*' <<<"$text" | tr -d '['); do a+=(-d "rm.$x=on"); done
save "the lab's sections are removed" "$(post /config/propose -d "sum=$(sum_of "$(page /config)")" "${a[@]}")"
is "$(grep -c '^\[.*lab-' "$CONF")" 0 "nothing of the lab is left in the configuration"

echo; echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
