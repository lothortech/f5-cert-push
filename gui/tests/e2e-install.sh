#!/usr/bin/env bash
# e2e-install.sh - a new machine, for real: runs the installer as root, sets everything up through the web interface
# as the systemd service, and deploys to an EMULATED BIG-IP pair (tests/sim) behind a real SSH server.
#
#   sudo F5_TEST_CONFIRM=yes gui/tests/e2e-install.sh DIST_DIR SIMSSH      (DIST_DIR from gui/build.sh; SIMSSH from
#                                                                          go build -o simssh ./tests/simssh)
#
# It needs root and systemd, and refuses to run where the interface is already installed. Everything it makes
# (account f5guie2e, /etc/f5guie2e, /opt/f5guie2e, /var/lib/f5guie2e, /srv/f5guie2e, one line in cron.d) is removed again.
# shellcheck disable=SC2001,SC2015,SC2016,SC2086   # "test && ok || bad": ok cannot fail; the paths are fixed names
set -uo pipefail
[[ "${F5_TEST_CONFIRM:-}" == yes && $EUID -eq 0 ]] || { echo "Refusing: installs a service for the test. Run as root with F5_TEST_CONFIRM=yes." >&2; exit 2; }
dist="$(realpath "$1")"; simssh="$(realpath "$2")"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
A=f5guie2e; OPT=/opt/$A; ETC=/etc/$A; DATA=/var/lib/$A; W=/srv/$A; CONF=$ETC/f5.conf; CRON=/etc/cron.d/$A
SVC=f5-cert-push-gui; U=http://127.0.0.1:9446
for p in $OPT $ETC $DATA $W $CRON /usr/local/bin/$SVC /etc/systemd/system/$SVC.service; do [[ ! -e "$p" ]] || { echo "refusing: $p exists" >&2; exit 2; }; done
! id -u $A >/dev/null 2>&1 || { echo "refusing: the account $A exists" >&2; exit 2; }
before="$(ls -d /var/backups/f5-cert-push* 2>/dev/null || true)"
PASS=0 FAIL=0
ok() { PASS=$((PASS+1)); echo "PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL  $1"; [[ -z "${2:-}" ]] || printf '%s\n' "$2" | sed 's/<[^>]*>//g' | grep -v '^[[:space:]]*$' | tail -30 | sed 's/^/      /'; }
is() { [[ "$1" == "$2" ]] && ok "$3" || bad "$3" "got '$1', want '$2'"; }
has() { grep -q -- "$2" <<<"$1" && ok "$3" || bad "$3" "$1"; }
cleanup() {
  pkill -u nobody -f "$W/simssh" 2>/dev/null
  [[ ! -x $OPT/f5-cert-push-gui-install.sh ]] || $OPT/f5-cert-push-gui-install.sh --uninstall --purge --user $A --data $DATA >/dev/null 2>&1
  id -u $A >/dev/null 2>&1 && userdel $A 2>/dev/null
  local b; for b in /var/backups/f5-cert-push /var/backups/f5-cert-push-gui; do grep -qxF "$b" <<<"$before" || rm -rf -- "$b"; done
  rm -rf /opt/f5guie2e /etc/f5guie2e /var/lib/f5guie2e /srv/f5guie2e /etc/cron.d/f5guie2e
}
trap cleanup EXIT

# ---- the machine: the release in /opt, and a BIG-IP pair on the network ----
mkdir -p $OPT/examples $W && cp "$repo"/f5-cert-push.sh "$repo"/f5-cert-sort.sh "$repo"/f5-cert-push-gui-install.sh $OPT/ && cp -r "$repo/examples/gui" $OPT/examples/ && chmod -R a+rX $OPT && chmod 755 $OPT/*.sh $OPT/examples/gui/*.sh
cp -r "$repo/tests/sim" $W/emu && cp "$simssh" $W/simssh && chmod -R a+rX $W && chmod 755 $W/simssh $W/emu/*bin/*
python3 $W/emu/fake-tmsh.py --init $W/units pair 17.1.3.4 >/dev/null || exit 1
chown -R nobody $W/units
PWROOT="$(openssl rand -hex 12)"
declare -A FPR=()
for n in 1 2; do
  dev="$(cat $W/units/hosts/192.0.2.1$n)"
  (cd / && exec setsid runuser -u nobody -- env SIM_ROOT=$W/units SIM_DEVBIN=$W/emu/dev-bin $W/simssh -listen 127.0.0.1:221$n -home "$dev/home" -password "$PWROOT" -- $W/emu/client-bin/ssh root@192.0.2.1$n >$W/fp$n 2>$W/err$n </dev/null) &
  for _ in $(seq 50); do [[ -s $W/fp$n ]] && break; sleep 0.1; done
  FPR[$n]="$(cat $W/fp$n)"
done
big() { (cd / && runuser -u nobody -- env HOME="$(cat $W/units/hosts/192.0.2.1$1)/home" SIM_ROOT=$W/units SIM_DEVBIN=$W/emu/dev-bin $W/emu/client-bin/ssh "root@192.0.2.1$1" "$2"); }   # on unit 1 or 2
big 1 "tmsh create ltm profile client-ssl zzz-gui-p defaults-from clientssl cert-key-chain replace-all-with { e1 { cert default.crt key default.key } }" >/dev/null
big 1 'tmsh run cm config-sync to-group $(tmsh -q list cm device-group one-line | awk "/type sync-failover/ {print \$3; exit}")' >/dev/null 2>&1
bound() { local c; c="$(big "$1" "tmsh -q list ltm profile client-ssl zzz-gui-p cert-key-chain" | awk '/^            cert / {print $2; exit}')"; big "$1" "tmsh -q list sys file ssl-cert $c fingerprint" | awk '$1=="fingerprint"{print $2}' | sed 's#.*/##' | tr -d : | tr a-f A-F; }

# ---- certificates ----
mkdir $W/pki; cd $W/pki || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -subj "/CN=zzz Root" -days 30 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout inter.key -out inter.csr -subj "/CN=zzz Inter" 2>/dev/null
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 30 -extfile <(echo basicConstraints=critical,CA:TRUE) 2>/dev/null
days=30
for n in a b; do
  days=$((days-5)); [[ $n == a ]] || days=29
  openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj /CN=zzz.test 2>/dev/null
  openssl x509 -req -in $n.csr -CA inter.pem -CAkey inter.key -CAcreateserial -out $n.pem -days $days -extfile <(echo subjectAltName=DNS:zzz.test) 2>/dev/null
done
fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :; }
FPA="$(fp a.pem)"; FPB="$(fp b.pem)"; cd / || exit 1

# ---- a browser ----
JAR=$W/jar; PW="$(openssl rand -hex 16)"
post() { local p="$1"; shift; curl -s -b $JAR --data-urlencode "csrf=$CSRF" "$@" "$U$p"; }
plan_of() { grep -o 'name="plan" value="[^"]*"' <<<"$1" | head -1 | sed 's/.*value="//;s/"//'; }
sum_of() { grep -o 'name="sum" value="[0-9a-f]*"' <<<"$1" | head -1 | sed 's/.*value="//;s/"//'; }
unhtml() { sed 's/&#43;/+/g; s/&#39;/'"'"'/g; s/&#34;/"/g; s/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g'; }
save() {   # save WHAT REVIEW_PAGE
  local p; p="$(plan_of "$2")"
  [[ -n "$p" ]] || { bad "$1" "$2"; return; }
  has "$(post /confirm -d "plan=$p")" 'Configuration saved' "$1"
}
job() {   # job PATH FIELDS... -> the finished job's page
  local p="$1" l; shift
  l="$(curl -s -b $JAR -D - -o /dev/null --data-urlencode "csrf=$CSRF" "$@" "$U$p" | tr -d '\r' | sed -n 's/^Location: //Ip')"
  for _ in $(seq 240); do p="$(curl -s -b $JAR "$U$l")"; grep -q 'http-equiv="refresh"' <<<"$p" || break; sleep 0.5; done
  printf '%s' "$p"
}
signin() { curl -s -o /dev/null -c $JAR -w '%{http_code}' -d user=boss --data-urlencode "password=$PW" $U/login; }

echo "== install on a machine with no configuration"
inst() { $OPT/f5-cert-push-gui-install.sh --from "$dist" "$@" 2>&1; }
out="$(inst --check)"; is $? 0 "--check finds the machine ready"
[[ ! -e $DATA && ! -e /usr/local/bin/$SVC ]] && ok "and changes nothing" || bad "--check changed something"
out="$(inst --config $CONF --user $A --data $DATA --no-init)"; rc=$?
is $rc 0 "the installer succeeds"
has "$out" "made a starter configuration" "it makes a starter configuration"
grep -q 'warning:' <<<"$out" && bad "a fresh install has no warnings" "$out" || ok "a fresh install has no warnings"
is "$(stat -c '%U %a' $CONF)" "$A 600" "the configuration is the service account's and private"
bk="$(sed -n 's/^backup_dir_local = //p' $CONF)"
is "$(stat -c '%U %a' "$bk")" "$A 700" "so is the backup folder ($bk)"
printf 'boss\n%s\n' "$PW" | $SVC init --data $DATA >/dev/null 2>&1 && ok "the manager account is made as root" || bad "init"
is "$(signin)" 303 "sign-in"
CSRF="$(curl -s -b $JAR $U/ssh | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
grep -q 'msg bad' <<<"$(curl -s -b $JAR $U/)" && bad "the dashboard is clean with nothing configured" "$(curl -s -b $JAR $U/)" || ok "the dashboard is clean with nothing configured"

echo "== SSH, in the browser"
pg="$(curl -s -b $JAR $U/ssh)"
save "the first BIG-IP is added from the SSH keys page" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d new_kind=f5 -d new_name=u1 -d new_key=host -d new_val=127.0.0.1)"
pg="$(curl -s -b $JAR $U/config)"
save "its port is added on the Configuration page" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d add_sect=f5:u1 -d add_key=port -d add_val=2211)"
pg="$(curl -s -b $JAR $U/config)"
save "the second unit is added in one step" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d new_kind=f5 -d new_name=u2 -d new_key=host -d new_val=127.0.0.1 -d new_key=port -d new_val=2212)"
typ="$(curl -s -b $JAR $U/ssh | grep -o '<select name="type"><option value="[a-z0-9]*"' | sed 's/.*value="//;s/"//')"
is "$typ" ecdsa "the first key type offered is one every BIG-IP takes"
post /ssh/key -d name=main -d "type=$typ" -o /dev/null
for u in u1 u2; do save "key chosen for $u" "$(post /ssh/use -d f5=$u -d key=main)"; done
kp="$(curl -s -b $JAR "$U/ssh/key?name=main&f5=u1" | unhtml)"
cli="$(grep -o 'sudo f5-cert-push-gui authorize-key[^<]*' <<<"$kp" | head -1 | sed 's/^sudo //')"
out="$(printf '%s\n' "$PWROOT" | (eval "$cli --password-stdin --fingerprint '${FPR[1]}'") 2>&1)"
has "$out" 'login with the key works' "the page's console command, pasted as it is, sets up unit 1"
is "$(stat -c '%U %a' $DATA/.ssh/known_hosts 2>&1)" "$A 600" "the host key is in the service account's known_hosts"
out="$(printf '%s\n' "$PWROOT" | (eval "$cli --password-stdin") 2>&1)"
has "$out" 'fingerprint must be confirmed' "run by root again, a pin the service could have written is not enough to send a password"
out="$(printf '%s\n' "$PWROOT" | (eval "$cli --password-stdin --fingerprint SHA256:other") 2>&1)"
has "$out" 'not the fingerprint' "and a wrong fingerprint is refused although the key is pinned"
hk="$(post /ssh/hostkey -d f5=u1)"; has "$hk" 'pinned' "the web interface sees unit 1's host key as pinned"
con="$(grep -o 'mkdir -p /root/.ssh[^<]*' <<<"$kp" | head -1)"
big 2 "${con//\/root\//\$HOME/}" >/dev/null 2>&1
has "$(post /ssh/pin -d f5=u2 --data-urlencode "fingerprint=SHA256:wrong")" 'host key' "a wrong fingerprint gets an answer"
is "$(grep -c '2212' $DATA/.ssh/known_hosts)" 0 "and pins nothing"
has "$(post /ssh/pin -d f5=u2 --data-urlencode "fingerprint=256 ${FPR[2]} root@bigip (ECDSA)")" 'Pinned now' "unit 2 is pinned in the browser"
for u in u1 u2; do has "$(post /ssh/test -d f5=$u)" 'The key login works' "login test $u"; done

echo "== configuration, in the browser"
j="$(job /config/draft -d bigip=u1)"
has "$j" 'There was nothing to draft' "a profile on the default certificate gives no draft, and the page says so"
name=web; dep=web
pg="$(curl -s -b $JAR $U/config)"
has "$pg" "<code>$ETC/certs/NAME/cert.pem" "the form says where certificate files go"
c=$ETC/certs/web
save "a certificate is added" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d new_kind=cert -d new_name=web -d new_key=cert -d new_val=$c/cert.pem -d new_key=key -d new_val=$c/privkey.pem -d new_key=chain -d new_val=$c/chain.pem)"
pg="$(curl -s -b $JAR $U/config)"
save "a deployment is added" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d new_kind=deploy -d new_name=web -d new_key=f5 --data-urlencode 'new_val=u1, u2' -d new_key=cert -d new_val=web -d new_key=profile -d new_val=zzz-gui-p)"

echo "== upload, deploy, check, roll back"
rev="$(curl -s -b $JAR -F "csrf=$CSRF" -F "name=$name" -F "files=@$W/pki/root.pem" -F "files=@$W/pki/a.key" -F "files=@$W/pki/a.pem" -F "files=@$W/pki/inter.pem" $U/certs)"
has "$(post /confirm -d "plan=$(plan_of "$rev")")" 'were written' "a certificate is uploaded"
j="$(job /deploy -d "dep=$dep")"; has "$j" 'Confirm and run' "the dry run is clean"
j="$(job /confirm -d "plan=$(plan_of "$j")")"; has "$j" 'UPDATED' "the deployment reports UPDATED"
is "$(bound 1)" "$FPA" "unit 1 uses the certificate"
is "$(bound 2)" "$FPA" "so does unit 2, by config-sync"
j="$(job /check)"; has "$j" 'st-UPTODATE' "the check agrees"
grep -q 'st-OUTDATED\|st-FAILED\|st-NOT_SYNCED' <<<"$j" && bad "nothing else is reported" "$j" || ok "nothing else is reported"

big 1 'c=$(tmsh -q list ltm profile client-ssl zzz-gui-p cert-key-chain | awk "/^            (cert|key|chain) /"); set -- $c; tmsh create ltm profile client-ssl zzz-gui-q defaults-from clientssl cert-key-chain replace-all-with { e1 { $* } }; tmsh run cm config-sync to-group dg-failover' >/dev/null 2>&1
j="$(job /config/draft -d bigip=u1)"
d="$(grep -o '/config/raw?draft=[^"]*' <<<"$j" | head -1)"
pg="$(curl -s -b $JAR "$U$d")"
[[ -n "$d" && -n "$(sum_of "$pg")" ]] && ok "a profile with its own certificate is drafted" || bad "draft" "$(sed 's/<[^>]*>//g' <<<"$j" | tail -15)"
text="$(unhtml <<<"$pg" | sed -n '/<textarea/,/<\/textarea>/p' | sed 's/.*<textarea[^>]*>//; s/<\/textarea>.*//')"
has "$text" "^cert .*= $ETC/certs/zzz-gui-q/cert.pem" "with its files beside the configuration"
save "and saved" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d mode=raw --data-urlencode "text=$text")"

echo "== cron and certbot"
out="$($OPT/f5-cert-push.sh --config $CONF --all --check 2>&1)"; rc=$?
is $rc 2 "root refuses the service account's configuration"
has "$out" "runuser -u $A" "and says how to run it"
mkdir -p $W/live/$name; cp $W/pki/b.pem $W/live/$name/cert.pem; cp $W/pki/inter.pem $W/live/$name/chain.pem; cp $W/pki/b.key $W/live/$name/privkey.pem; chmod -R go= $W/live
export F5GUI_ACCOUNT=$A F5GUI_CONFIG=$CONF F5GUI_TOOL=$OPT/f5-cert-push.sh
out="$(RENEWED_LINEAGE=$W/live/$name $OPT/examples/gui/certbot-deploy-hook.sh 2>&1)"; rc=$?
is $rc 0 "the certbot hook succeeds"; [[ $rc == 0 ]] || echo "$out"
is "$(bound 1)" "$FPB" "the renewed certificate is on the BIG-IP"
is "$(stat -c '%U %a' "$ETC/certs/$name/privkey.pem")" "$A 600" "the key's copy is the service account's and private"
RENEWED_LINEAGE=$W/live/other $OPT/examples/gui/certbot-deploy-hook.sh >/dev/null 2>&1; is $? 0 "a lineage that is not managed is left alone"
echo "* * * * * $A F5_CERT_PUSH_TRIGGER=cron $OPT/f5-cert-push.sh --config $CONF --all --check --quiet" >$CRON; chmod 644 $CRON
for _ in $(seq 75); do grep -lq '"trigger":"cron"' "$bk"/_runs/*.json 2>/dev/null && break; sleep 1; done
r="$(grep -l '"trigger":"cron"' "$bk"/_runs/*.json 2>/dev/null | head -1)"
[[ -n "$r" ]] && ok "a real cron job runs as the service account" || bad "cron" "$(journalctl -u cron -n 5 --no-pager 2>&1)"
[[ -z "$r" ]] || has "$(cat "$r")" '"exit_code":0' "and succeeds"
rm -f $CRON
has "$(curl -s -b $JAR $U/)" 'cron' "the dashboard shows the run"

echo "== upgrade with no options"
w0="$(grep ^ReadWritePaths= /etc/systemd/system/$SVC.service)"; e0="$(grep ^ExecStart= /etc/systemd/system/$SVC.service)"
out="$(inst)"; is $? 0 "a plain re-run succeeds"
is "$(grep ^ReadWritePaths= /etc/systemd/system/$SVC.service)" "$w0" "it keeps the write list"
is "$(grep ^ExecStart= /etc/systemd/system/$SVC.service)" "$e0" "and the options"
grep -q 'warning:' <<<"$out" && bad "with no warnings" "$out" || ok "with no warnings"
is "$(signin)" 303 "the accounts are kept"
CSRF="$(curl -s -b $JAR $U/ssh | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
pg="$(curl -s -b $JAR $U/config)"
save "the configuration can still be saved" "$(post /config/propose -d "sum=$(sum_of "$pg")" -d add_sect=defaults -d add_key=keep -d add_val=4)"
j="$(job /backups -d "dep=$dep")"
set1="$(grep -o 'name="set" value="[0-9-]*"' <<<"$j" | sed 's/.*value="//;s/"//' | sort | tail -1)"
[[ -n "$set1" ]] || bad "the backup list" "$j"
cp="$(post /rollback -d "dep=$dep" -d bigip=u1 -d "set=$set1")"
j="$(job /confirm -d "plan=$(plan_of "$cp")")"
[[ "$(bound 1)" == "$FPA" ]] && ok "and a rollback works" || bad "a rollback (set $set1)" "$(sed 's/<[^>]*>//g' <<<"$cp$j" | tail -45)"

mkdir -m 700 $W/closed; cp $OPT/*.sh $W/closed/
out="$($W/closed/f5-cert-push-gui-install.sh --from "$dist" --tool $W/closed/f5-cert-push.sh 2>&1)"; is $? 1 "a tool in a folder the service cannot enter is refused"
has "$out" "/opt/f5-cert-push" "with the way to fix it"; is "$(systemctl is-active $SVC)" active "and the running service is left alone"

echo "== a configuration that belongs to root"
chown -R root:root $ETC; chmod 600 $CONF
out="$(inst)"; has "$out" "own-config" "the installer says the interface cannot save it, and how to change that"
is "$(stat -c %U $CONF)" root "and does not take it over by itself"
echo x >$ETC/other.txt
out="$(inst --own-config)"; is $? 1 "--own-config refuses a folder that holds other things"
is "$(stat -c %U $ETC $CONF | sort -u)" root "and changes nothing"
rm -f $ETC/other.txt; echo x >$W/hard; ln $W/hard $ETC/certs/hard 2>/dev/null || ln -s $W/hard $ETC/certs/hard; ln -s /etc/hostname $CONF.bak.2
out="$(inst --own-config)"; is "$? $(stat -c %U $CONF $ETC /etc/hostname | sort -u)" "1 root" "nor one with a link in place of a backup"; rm $CONF.bak.2; ln -s /etc/hostname $ETC/certs/link
mkdir $ETC/certs/theirs; chown nobody $ETC/certs/theirs
out="$(inst --own-config)"; is "$? $(stat -c %U $CONF $ETC | sort -u)" "1 root" "nor one where another account has a folder"; rmdir $ETC/certs/theirs
inst --own-config >/dev/null; is $? 0 "--own-config hands it over"
is "$(stat -c %U /etc/hostname)" root "without following a link"
is "$(stat -c %U $W/hard)" root "or a hard link"
is "$(stat -c %U $ETC $CONF $ETC/certs | sort -u)" $A "the folder, the file and the certificates"
is "$(signin)" 303 "sign-in after it"
CSRF="$(curl -s -b $JAR $U/ssh | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')"
j="$(job /check)"; grep -q 'st-[A-Z]' <<<"$j" && ok "the interface works with it again" || bad "check after --own-config" "$j"

echo "== from another machine"
ip="$(hostname -I | awk '{print $1}')"
gui() { curl -sk -o /dev/null -w '%{http_code}' "https://$ip:${1:-9446}/login"; }
now() { sha256sum $DATA/settings.json /etc/systemd/system/$SVC.service 2>&1; systemctl show -p MainPID $SVC; }
was="$(now)"
out="$(inst --listen "$ip" --allow 0.0.0.0/0)"; is $? 1 "--allow for everyone is refused"; has "$out" "Nothing was changed" "before anything is changed"
out="$(inst --listen 192.0.2.1 --allow "$ip")"; is $? 1 "--listen with another machine's address is refused"; has "$out" "it has: .*$ip" "and lists this machine's own"
python3 -m http.server 9555 --bind "$ip" --directory $W/pki >/dev/null 2>&1 & blk=$!; sleep 1
out="$(inst --listen "$ip" --allow "$ip" --port 9555)"; is $? 1 "a port that is in use is refused"; has "$out" "in use by another program (python3" "and says by what"
is "$(now)" "$was" "the running service was not touched by any of these"
out="$(inst --listen "$ip" --allow "$ip/32,198.51.100.0/24")"; is $? 0 "--listen and --allow open it"
fp="$(echo | openssl s_client -connect "$ip:9446" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)"
has "$out" "https://$ip:9446/" "the installer says where"; has "$(tr -d ': ' <<<"$out" | tr a-f A-F)" "$(tr -d : <<<"$fp")" "with the fingerprint of the certificate that is served"
is "$(stat -c '%U %a' $DATA/settings.json)" "$A 600" "the settings are the service account's and private"
[[ ! -e $DATA/settings.json.prev ]] && ok "no copy of the old settings is left" || bad "settings.json.prev is left"
mkdir $W/fake; printf '#!/bin/sh\n' >$W/fake/ss; chmod 755 $W/fake/ss; keep="$(sha256sum <$DATA/settings.json)"
out="$(PATH="$W/fake:$PATH" inst --listen "$ip" --allow "$ip" --port 9555)"; is $? 1 "a new address the service cannot start on is a failure"
is "$(sha256sum <$DATA/settings.json)" "$keep" "the old address is put back"; sleep 2; is "$(gui)" 200 "and the interface runs there again"
kill $blk
is "$(curl -sk -o /dev/null -w '%{http_code}' "https://$ip:9446/login")" 200 "HTTPS answers an allowed address"
inst >/dev/null; is $? 0 "an upgrade with remote access on succeeds"
is "$(curl -sk -o /dev/null -w '%{http_code}' "https://$ip:9446/login")" 200 "and keeps it"
inst --listen "$ip" --allow "$ip" --port 9556 >/dev/null; is "$? $(gui 9556)" "0 200" "--port moves it"
$SVC remote enable --data $DATA --listen "$ip" --allow "$ip/32" >/dev/null 2>&1; systemctl restart $SVC; sleep 2
is "$(gui 9556)" 200 "remote enable without --port keeps the port"
log="$(journalctl -u $SVC --since '-15 min' --no-pager | grep -i 'panic\|denied\|read-only file')"
[[ -z "$log" ]] && ok "the service's log is clean" || bad "log" "$log"
$OPT/f5-cert-push-gui-install.sh --uninstall --purge >/dev/null 2>&1
[[ ! -e $DATA && ! -e /usr/local/bin/$SVC && -f $CONF ]] && ! id -u $A >/dev/null 2>&1 && ok "--uninstall --purge removes the program, data and account, and leaves the configuration" || bad "uninstall"

echo; echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
