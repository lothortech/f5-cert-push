#!/usr/bin/env bash
# Offline tests for f5-cert-sort.sh: needs no BIG-IP and no network.
#
#   tests/sort.sh            T_VERBOSE=1 tests/sort.sh
#
# Covers: files of any name and form (PEM, DER, bundles, PKCS#7, CRLF), picking
# the certificate that matches the key (and the newest of several), building the
# chain by signature (root left out unless asked), refusals (no key, wrong key,
# missing intermediate, encrypted key, expired), replacing with a backup, READY,
# --dry-run, and that the result passes f5-cert-push --validate.

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

SORT="$(cd "${T_DIR}/.." && pwd)/f5-cert-sort.sh"

echo "== setup: test PKI"
P="${TMP}/pki"; P2="${TMP}/pki2"
pki_init "$P"; pki_init "$P2"
pki_leaf "$P" new  "*.courts.test" "DNS:*.courts.test,DNS:courts.test"
pki_leaf "$P" ec   "ec.test" "DNS:ec.test" ec
pki_leaf "$P" gone "gone.test" "DNS:gone.test" rsa 20200101000000Z 20200102000000Z
pki_leaf "$P2" other "other.test" "DNS:other.test"
# the same key as "new", a certificate that expires sooner (an earlier issue)
( cd "$P" && openssl x509 -req -in new.csr -CA int.pem -CAkey int.key -set_serial 4242 -days 30 \
    -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:*.courts.test\n') -out new-early.pem >/dev/null 2>&1 )
FP_NEW="$(fp_of "$P/new.pem")"; FP_INT="$(fp_of "$P/int.pem")"; FP_ROOT="$(fp_of "$P/root.pem")"

# sorted DEST -> the fingerprints in DEST/chain.pem, comma separated
chain_fps() { awk '/BEGIN CERT/ { n++ } { print > ("'"$TMP"'/cf." n) }' "$1/chain.pem"; local f out=""; for f in "$TMP"/cf.*; do out+="${out:+,}$(fp_of "$f")"; done; rm -f "$TMP"/cf.*; printf '%s' "$out"; }
same_key() { [[ "$(openssl pkey -in "$1" -pubout 2>/dev/null)" == "$(openssl x509 -in "$2" -noout -pubkey 2>/dev/null)" ]]; }
case_dir() { local d="${TMP}/case.$1"; rm -rf "$d"; mkdir -p "$d/in"; printf '%s' "$d"; }

#######################################################################
echo "== command line"
#######################################################################
run "$SORT" --help;              expect_rc 0 "--help exits 0"; expect_has "chain.pem" "--help explains the output"
run "$SORT" --version;           expect_rc 0 "--version exits 0"
run "$SORT";                     expect_rc 2 "no NAME is refused"
run "$SORT" site;                expect_rc 2 "no files is refused"
run "$SORT" 'bad name' x;        expect_rc 2 "a NAME that cannot be a section name is refused"
run "$SORT" site x --bogus;      expect_rc 2 "an unknown option is refused"

#######################################################################
echo "== the customer case: three files with odd names"
#######################################################################
D="$(case_dir odd)"
cp "$P/new.pem" "$D/in/wildcard_cert_11-24-2026.crt"
cp "$P/int.pem" "$D/in/wildcard-IM-11-24-2026.crt"
cp "$P/new.key" "$D/in/wildcard_key_11-24-2026.key"
run "$SORT" courts "$D/in/wildcard_cert_11-24-2026.crt" "$D/in/wildcard-IM-11-24-2026.crt" "$D/in/wildcard_key_11-24-2026.key" --dest "$D/out"
expect_rc 0 "odd names: sorted"
expect_eq "$(fp_of "$D/out/cert.pem")" "$FP_NEW" "cert.pem is the server certificate"
expect_eq "$(chain_fps "$D/out")" "$FP_INT" "chain.pem is the intermediate (root left out)"
expect_true "privkey.pem is the matching key" same_key "$D/out/privkey.pem" "$D/out/cert.pem"
expect_eq "$(stat -c %a "$D/out/privkey.pem")" 600 "the key is private (0600)"
expect_eq "$(stat -c %a "$D/out")" 700 "a new folder is private (0700)"
expect_has "*.courts.test" "the certificate's names are shown"

# the result is what f5-cert-push accepts
mkconf "$D/c.conf" <<EOF
[f5:a]
host = 192.0.2.1
[cert:courts]
cert = $D/out/cert.pem
chain = $D/out/chain.pem
key = $D/out/privkey.pem
chain_check = fail
[deploy:d]
f5 = a
cert = courts
profile = p
EOF
run "$(cd "${T_DIR}/.." && pwd)/f5-cert-push.sh" --config "$D/c.conf" --validate
expect_rc 0 "f5-cert-push --validate accepts the sorted files (chain_check = fail)"

D="$(case_dir dir)"
cp "$P/new.key" "$D/in/z.key"; cp "$P/int.pem" "$D/in/a.crt"; cp "$P/new.pem" "$D/in/m.txt"; touch "$D/in/.hidden"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 0 "a folder of files is read"
expect_eq "$(fp_of "$D/out/cert.pem")" "$FP_NEW" "folder: the server certificate found by content, not by name"

#######################################################################
echo "== other forms"
#######################################################################
D="$(case_dir der)"
openssl x509 -in "$P/new.pem" -outform DER -out "$D/in/server.cer"
openssl x509 -in "$P/int.pem" -outform DER -out "$D/in/intermediate.cer"
openssl pkey -in "$P/new.key" -outform DER -out "$D/in/key.der"
run "$SORT" courts "$D/in/server.cer" "$D/in/intermediate.cer" "$D/in/key.der" --dest "$D/out"
expect_rc 0 "DER certificates and a DER key are read"
expect_eq "$(chain_fps "$D/out")" "$FP_INT" "DER: chain built"

D="$(case_dir bundle)"
cat "$P/new.pem" "$P/int.pem" "$P/root.pem" > "$D/in/everything.pem"
sed 's/$/\r/' "$P/new.key" > "$D/in/key-crlf.key"
run "$SORT" courts "$D/in/everything.pem" "$D/in/key-crlf.key" --dest "$D/out"
expect_rc 0 "a bundle with the root, and a CRLF key, are read"
expect_eq "$(chain_fps "$D/out")" "$FP_INT" "bundle: the root is left out of chain.pem"
run "$SORT" courts "$D/in/everything.pem" "$D/in/key-crlf.key" --dest "$D/out2" --include-root
expect_eq "$(chain_fps "$D/out2")" "${FP_INT},${FP_ROOT}" "--include-root: the root follows the intermediate"

D="$(case_dir p7b)"
openssl crl2pkcs7 -nocrl -certfile "$P/new.full.pem" -out "$D/in/cert.p7b" 2>/dev/null
cp "$P/new.key" "$D/in/k.key"
run "$SORT" courts "$D/in/cert.p7b" "$D/in/k.key" --dest "$D/out"
expect_rc 0 "a PKCS#7 (.p7b) file is read"
expect_eq "$(fp_of "$D/out/cert.pem")" "$FP_NEW" "p7b: server certificate"

D="$(case_dir ec)"
cp "$P/ec.pem" "$D/in/1"; cp "$P/ec.chain.pem" "$D/in/2"; cp "$P/ec.key" "$D/in/3"
run "$SORT" ec "$D/in" --dest "$D/out"
expect_rc 0 "an ECDSA certificate and key"

#######################################################################
echo "== choosing"
#######################################################################
D="$(case_dir newest)"
cp "$P/new-early.pem" "$D/in/old.crt"; cp "$P/new.pem" "$D/in/renewed.crt"; cp "$P/int.pem" "$D/in/ca.crt"; cp "$P/new.key" "$D/in/k.key"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 0 "two certificates for the same key"
expect_eq "$(fp_of "$D/out/cert.pem")" "$FP_NEW" "the one that expires last is used"
expect_has "older (ignored)" "the other is named as ignored"

D="$(case_dir mixed)"
cp "$P/gone.pem" "$D/in/last-year.crt"; cp "$P/new.pem" "$D/in/this-year.crt"; cp "$P/int.pem" "$D/in/ca.crt"
cp "$P2/int.pem" "$D/in/unrelated-ca.crt"; cp "$P/new.key" "$D/in/k.key"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 0 "last year's certificate (another key) and an unrelated CA in the folder"
expect_eq "$(fp_of "$D/out/cert.pem")" "$FP_NEW" "the certificate that matches the key is used"
expect_eq "$(chain_fps "$D/out")" "$FP_INT" "the chain is built by signature: the unrelated CA is not in it"
expect_has "not used" "the files not used are reported"

#######################################################################
echo "== refusals (nothing written)"
#######################################################################
D="$(case_dir nokey)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 1 "no private key: refused"; expect_has "no private key" "no key: explained"
expect_false "no key: nothing written" test -e "$D/out"

D="$(case_dir wrongkey)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/ec.key" "$D/in/k.key"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 1 "a key that matches no certificate: refused"; expect_has "matches the private key" "wrong key: explained"

D="$(case_dir nochain)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/new.key" "$D/in/k.key"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 1 "no intermediate: refused"; expect_has "no intermediate" "no intermediate: explained"
run "$SORT" courts "$D/in" --dest "$D/out" --allow-no-chain
expect_rc 0 "--allow-no-chain: written"
expect_false "--allow-no-chain: no chain.pem" test -e "$D/out/chain.pem"

D="$(case_dir enc)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"
openssl pkey -in "$P/new.key" -aes256 -passout pass:secret -out "$D/in/k.key" 2>/dev/null
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 1 "an encrypted key: refused"; expect_has "passphrase-protected" "encrypted key: explained with the command to decrypt it"

D="$(case_dir expired)"
cp "$P/gone.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/gone.key" "$D/in/k.key"
run "$SORT" gone "$D/in" --dest "$D/out"
expect_rc 1 "an expired certificate: refused"; expect_has "expired" "expired: explained"

D="$(case_dir pfx)"
openssl pkcs12 -export -in "$P/new.pem" -inkey "$P/new.key" -certfile "$P/int.pem" -passout pass:x -out "$D/in/site.pfx" 2>/dev/null
run "$SORT" courts "$D/in/site.pfx" --dest "$D/out" </dev/null
expect_rc 1 "a .pfx without a terminal: refused"; expect_has "openssl pkcs12" ".pfx: the conversion command is shown"
cp "$D/in/site.pfx" "$D/in2.bin"
run "$SORT" courts "$D/in2.bin" --dest "$D/out" </dev/null
expect_has "PKCS#12" "a PKCS#12 file is recognised by its content, whatever its name"
expect_lacks "1 certificate(s)" "a PKCS#12 file is not read as a bare certificate (which would lose its key)"

#######################################################################
echo "== writing"
#######################################################################
D="$(case_dir replace)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/new.key" "$D/in/k.key"
mkdir -p "$D/out"; echo old > "$D/out/cert.pem"; echo old > "$D/out/privkey.pem"
run "$SORT" courts "$D/in" --dest "$D/out" --backup-dir "$D/prev"
expect_rc 1 "files already there: refused without --replace"
expect_eq "$(cat "$D/out/cert.pem")" old "refused: the old file is untouched"
run "$SORT" courts "$D/in" --dest "$D/out" --backup-dir "$D/prev" --replace
expect_rc 0 "--replace: written"
expect_eq "$(fp_of "$D/out/cert.pem")" "$FP_NEW" "--replace: the new certificate is in place"
expect_eq "$(cat "$D"/prev/courts-*/cert.pem)" old "--replace: the old file was kept in the backup folder"

D="$(case_dir ready)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/new.key" "$D/in/k.key"
run "$SORT" courts "$D/in" --dest "$D/out" --ready
expect_rc 0 "--ready: written"; expect_true "--ready: READY created" test -e "$D/out/READY"
expect_eq "$(find "$D/out" -name '.*' -type f | wc -l)" 0 "no temporary file is left in the folder"

# A shared folder: nothing is written through a planted link, and a folder others can write to must be sticky.
D="$(case_dir planted)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/new.key" "$D/in/k.key"
mkdir -m 700 "$D/out"; echo victim > "$D/victim"; ln -s "$D/victim" "$D/out/READY"
run "$SORT" courts "$D/in" --dest "$D/out" --ready --replace
expect_rc 1 "a link planted as READY is refused"; expect_has "is a link" "the reason is given"
expect_eq "$(cat "$D/victim")" victim "the link's target is untouched"
expect_false "nothing was written" test -e "$D/out/cert.pem"
rm -f "$D/out/READY"; mkdir "$D/out/cert.pem"
run "$SORT" courts "$D/in" --dest "$D/out" --replace
expect_rc 1 "a folder named cert.pem is refused"
rmdir "$D/out/cert.pem"; chmod 770 "$D/out"
run "$SORT" courts "$D/in" --dest "$D/out"
expect_rc 1 "a group-writable folder that is not sticky is refused"; expect_has "not sticky" "the reason is given"
chmod 3770 "$D/out"
run "$SORT" courts "$D/in" --dest "$D/out" --ready
expect_rc 0 "a group-writable sticky folder (the upload folder's mode) is accepted"
expect_true "READY is a plain file" test -f "$D/out/READY" -a ! -L "$D/out/READY"
expect_eq "$(find "$D/out" -name '.*' -type f | wc -l)" 0 "no temporary file is left in the shared folder"

D="$(case_dir dry)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/new.key" "$D/in/k.key"
run "$SORT" courts "$D/in" --dest "$D/out" --dry-run
expect_rc 0 "--dry-run: succeeds"; expect_has "DRY RUN" "--dry-run: says so"
expect_false "--dry-run: nothing written" test -e "$D/out"

D="$(case_dir home)"
cp "$P/new.pem" "$D/in/c.crt"; cp "$P/int.pem" "$D/in/i.crt"; cp "$P/new.key" "$D/in/k.key"
run env HOME="$D/home" "$SORT" courts "$D/in"
expect_rc 0 "default destination"
expect_true "default destination: ~/f5-cert-push/certs/incoming/NAME" test -s "$D/home/f5-cert-push/certs/incoming/courts/cert.pem"

expect_eq "$(find /dev/shm "${TMPDIR:-/tmp}" -maxdepth 1 -name 'f5-cert-sort.*' 2>/dev/null | wc -l)" 0 "no scratch directory is left behind"

t_summary
