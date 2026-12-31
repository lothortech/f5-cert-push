#!/usr/bin/env bash
#
# f5-cert-sort - turn the certificate files you were given, whatever they are
# called, into the three files f5-cert-push expects:
#
#     cert.pem      the server certificate
#     chain.pem     the intermediate certificate(s), in order
#     privkey.pem   the private key (unencrypted PEM)
#
# in one folder per certificate (by default ~/f5-cert-push/certs/incoming/NAME/).
#
# It reads every file you name (or every file in a folder you name), in PEM or DER,
# including bundles, .p7b/.p7c (PKCS#7) and, on a terminal, .pfx/.p12 (it asks for
# the password). It does not trust names or extensions: it finds the certificate
# that matches a private key, builds the chain from it by issuer and signature,
# leaves out the root (clients and the BIG-IP have it), and checks the result.
# Nothing is written until everything checks out; files already in the folder are
# kept (moved to a backup folder) when you add --replace.
#
# Usage:
#   f5-cert-sort.sh NAME FILE|DIR... [options]
#
#   NAME            the certificate's name: the folder it goes to, and normally the
#                   [cert:NAME] section of your f5-cert-push configuration
#   FILE|DIR        the files you were given; a folder means every file in it
#
# Options:
#   --dest DIR        write to DIR (default: ~/f5-cert-push/certs/incoming/NAME)
#   --replace         replace cert.pem, chain.pem and privkey.pem if DIR has them; the
#                     old ones are moved to the backup folder first
#   --backup-dir DIR  where --replace keeps the old files
#                     (default: ~/f5-cert-push/certs/previous; a NAME-<time> folder in it)
#   --ready           create an empty READY file afterwards (for an upload folder of
#                     f5-cert-install.sh, which then installs and pushes it)
#   --include-root    put the root certificate in chain.pem too (normally left out)
#   --allow-no-chain  write cert.pem and privkey.pem even if no intermediate is found
#   --dry-run         show what was found and what would be written; write nothing
#   --version, -h|--help
#
# Exit codes: 0 written (or, with --dry-run, would be written); 1 the files do not
# make a usable certificate (nothing written); 2 usage error.
#
# Then: f5-cert-push.sh --validate, and --check / --dry-run before deploying.
#
set -uo pipefail
set -f
export LC_ALL=C
umask 077

readonly VERSION="2.8.0"
readonly PROG="f5-cert-sort"

if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 2) )); then
  echo "$PROG: bash 4.2 or newer is required (found ${BASH_VERSION})" >&2
  exit 2
fi

info() { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
err()  { printf '[-] %s\n' "$*" >&2; }
die()  { err "$@"; exit 1; }
usage() { awk 'NR > 2 && /^#/ { sub(/^# ?/, ""); print; next } NR > 2 && !/^#/ { exit }' "$0"; }
usage_die() { err "$*"; echo "Try: ${PROG} --help" >&2; exit 2; }

NAME="" DEST="" BACKUP_DIR="" REPLACE=0 READY=0 INCLUDE_ROOT=0 ALLOW_NO_CHAIN=0 DRY_RUN=0
declare -a INPUTS=()

need() { if (( $1 < 2 )) || [[ "$2" == --* ]]; then usage_die "option $3 needs a value"; fi; }
parse_args() {
  local a
  local -a args=()
  for a in "$@"; do if [[ "$a" == --*=* ]]; then args+=("${a%%=*}" "${a#*=}"); else args+=("$a"); fi; done
  set -- ${args[@]+"${args[@]}"}
  while (( $# > 0 )); do
    case "$1" in
      --dest)           need $# "${2:-}" "$1"; DEST="$2"; shift 2 ;;
      --backup-dir)     need $# "${2:-}" "$1"; BACKUP_DIR="$2"; shift 2 ;;
      --replace)        REPLACE=1; shift ;;
      --ready)          READY=1; shift ;;
      --include-root)   INCLUDE_ROOT=1; shift ;;
      --allow-no-chain) ALLOW_NO_CHAIN=1; shift ;;
      --dry-run)        DRY_RUN=1; shift ;;
      --version)        echo "${PROG} ${VERSION}"; exit 0 ;;
      -h|--help)        usage; exit 0 ;;
      --)               shift; INPUTS+=("$@"); break ;;
      -*)               usage_die "unknown option: $1" ;;
      *)                if [[ -z "$NAME" ]]; then NAME="$1"; else INPUTS+=("$1"); fi; shift ;;
    esac
  done
  [[ -n "$NAME" ]] || usage_die "give the certificate's NAME, then the files"
  [[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || usage_die "NAME may contain only letters, digits, dot, underscore and hyphen (as a [cert:NAME] section)"
  (( ${#INPUTS[@]} > 0 )) || usage_die "name the files (or the folder) you were given"
  local home="${HOME:-}"
  if [[ -z "$DEST" ]]; then
    [[ -n "$home" ]] || usage_die "HOME is not set: give --dest DIR"
    DEST="${home}/f5-cert-push/certs/incoming/${NAME}"
  fi
  if [[ -z "$BACKUP_DIR" ]]; then BACKUP_DIR="${home:-/root}/f5-cert-push/certs/previous"; fi
}

for t in openssl awk sed grep sort sha256sum mktemp date cmp head tr wc; do
  command -v "$t" >/dev/null 2>&1 || { echo "${PROG}: required tool not found: ${t}" >&2; exit 2; }
done

WORK=""
cleanup() { if [[ -n "$WORK" && -d "$WORK" ]]; then rm -rf -- "$WORK"; fi; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

make_work() {
  local base
  for base in /dev/shm "${TMPDIR:-}" /tmp; do
    [[ -n "$base" && -d "$base" && -w "$base" ]] || continue
    if WORK="$(mktemp -d "${base}/${PROG}.XXXXXXXX" 2>/dev/null)"; then chmod 700 "$WORK"; mkdir "$WORK/c" "$WORK/k"; return 0; fi
  done
  die "cannot create a private scratch directory"
}

#######################################################################
# Reading the files
#######################################################################
NC=0 NK=0
declare -A SRC_OF=()       # scratch file -> the file it came from

# Split the PEM blocks of one kind out of FILE into DIR/PREFIX.N.pem.
split_pem() {   # split_pem FILE DIR PREFIX BEGIN-REGEX END-REGEX  -> prints how many
  local file="$1" dir="$2" pfx="$3" b="$4" e="$5" n
  n="$(tr -d '\r' <"$file" | awk -v D="$dir" -v P="$pfx" -v B="$b" -v E="$e" '
    $0 ~ B { n++; on = 1; f = D "/" P "." n ".pem" }
    on { print > f }
    on && $0 ~ E { on = 0; close(f) }
    END { print n + 0 }')"
  printf '%s' "$n"
}

# These two add to NC/NK and SRC_OF, so they must not run in a subshell: the
# number found is left in GOT_N.
GOT_N=0
add_certs_from_pem() {   # add_certs_from_pem PEMFILE ORIGIN
  local t n i
  t="$(mktemp -d "$WORK/s.XXXXXX")"
  n="$(split_pem "$1" "$t" c '^-----BEGIN CERTIFICATE-----' '^-----END CERTIFICATE-----')"
  for (( i = 1; i <= n; i++ )); do
    if openssl x509 -in "$t/c.$i.pem" -noout 2>/dev/null; then
      NC=$((NC + 1)); openssl x509 -in "$t/c.$i.pem" -out "$WORK/c/$NC.pem" 2>/dev/null; SRC_OF["c/$NC"]="$2"
    else
      warn "${2}: certificate ${i} does not parse; ignored"
    fi
  done
  rm -rf -- "$t"
  GOT_N="$n"
}

add_keys_from_pem() {   # add_keys_from_pem PEMFILE ORIGIN
  local t n i
  t="$(mktemp -d "$WORK/s.XXXXXX")"
  n="$(split_pem "$1" "$t" k '^-----BEGIN (RSA |EC )?PRIVATE KEY-----' '^-----END (RSA |EC )?PRIVATE KEY-----')"
  for (( i = 1; i <= n; i++ )); do
    if grep -q 'ENCRYPTED' "$t/k.$i.pem"; then
      err "${2}: the private key is passphrase-protected. Make an unencrypted copy first:  openssl pkey -in '${2}' -out key-plain.pem"
      continue
    fi
    if openssl pkey -in "$t/k.$i.pem" -out "$WORK/k/$((NK + 1)).pem" 2>/dev/null; then
      NK=$((NK + 1)); SRC_OF["k/$NK"]="$2"
    else
      warn "${2}: private key ${i} does not parse; ignored"
    fi
  done
  rm -rf -- "$t"
  GOT_N="$n"
}

read_input() {   # read_input FILE
  local f="$1" nc=0 nk=0 got=0 tmp sz
  if [[ -L "$f" ]]; then warn "${f}: a symbolic link; ignored"; return 0; fi
  if [[ ! -f "$f" ]]; then warn "${f}: not a regular file; ignored"; return 0; fi
  if [[ ! -r "$f" ]]; then err "${f}: cannot read it"; return 1; fi
  sz="$(wc -c <"$f")"
  if (( sz == 0 )); then warn "${f}: empty; ignored"; return 0; fi
  if (( sz > 1048576 )); then warn "${f}: larger than 1 MiB, not a certificate file; ignored"; return 0; fi
  tmp="$WORK/in.pem"
  if grep -q -- '-----BEGIN ENCRYPTED PRIVATE KEY-----' "$f"; then
    err "${f}: the private key is passphrase-protected. Make an unencrypted copy first:  openssl pkey -in '${f}' -out key-plain.pem"
    got=1
  fi
  if grep -Eq -- '-----BEGIN (RSA |EC )?PRIVATE KEY-----' "$f"; then
    add_keys_from_pem "$f" "$f"; nk="$GOT_N"; got=1
  fi
  if grep -q -- '-----BEGIN CERTIFICATE-----' "$f"; then
    add_certs_from_pem "$f" "$f"; nc="$GOT_N"; got=1
  fi
  if grep -q -- '-----BEGIN PKCS7-----' "$f"; then
    if openssl pkcs7 -in "$f" -print_certs -out "$tmp" 2>/dev/null; then add_certs_from_pem "$tmp" "$f"; nc="$GOT_N"; got=1; fi
  fi
  if (( ! got )) && grep -q -- '-----BEGIN ' "$f"; then
    warn "${f}: PEM of a kind that is not used here ($(grep -m1 -- '-----BEGIN ' "$f" | tr -d '\r' | sed 's/-----//g')); ignored"
    return 0
  fi
  if (( ! got )); then
    # binary: PKCS#12 (checked first: OpenSSL 3 would otherwise open it as a DER
    # certificate, keep the certificate and drop the key), DER certificate, DER
    # PKCS#7 or DER key. A PKCS#12 file is a SEQUENCE starting with version 3.
    if [[ "$f" =~ \.(pfx|p12)$ ]] || openssl asn1parse -inform DER -in "$f" 2>/dev/null | sed -n 2p | grep -q 'INTEGER *:03$'; then
      read_pkcs12 "$f" || return 1
      return 0
    fi
    if openssl x509 -inform DER -in "$f" -passin pass: -out "$tmp" 2>/dev/null </dev/null; then
      add_certs_from_pem "$tmp" "$f"; nc="$GOT_N"; got=1
    elif openssl pkcs7 -inform DER -in "$f" -print_certs -out "$tmp" 2>/dev/null && grep -q 'BEGIN CERTIFICATE' "$tmp"; then
      add_certs_from_pem "$tmp" "$f"; nc="$GOT_N"; got=1
    elif openssl pkey -inform DER -in "$f" -passin pass: -out "$tmp" 2>/dev/null </dev/null; then
      add_keys_from_pem "$tmp" "$f"; nk="$GOT_N"; got=1
    fi
  fi
  if (( got )); then
    info "${f}: $( (( nc > 0 )) && printf '%s certificate(s) ' "$nc")$( (( nk > 0 )) && printf '%s private key(s)' "$nk")"
  else
    warn "${f}: not a certificate or key this tool can read; ignored"
  fi
  return 0
}

# A PKCS#12 file needs its password: asked for on the terminal, by openssl itself.
read_pkcs12() {   # read_pkcs12 FILE
  local f="$1" out="$WORK/p12.pem" nc nk legacy=""
  if [[ ! -t 0 ]]; then
    err "${f}: a PKCS#12 (.pfx/.p12) file needs its password; run this on a terminal, or convert it first:"
    err "    openssl pkcs12 -in '${f}' -nodes -out bundle.pem      (add -legacy on OpenSSL 3 if it fails)"
    return 1
  fi
  info "${f}: PKCS#12; openssl asks for its password (the import password):"
  if ! openssl pkcs12 -in "$f" -nodes -out "$out" 2>"$WORK/p12.err"; then
    if grep -qi 'unsupported\|legacy' "$WORK/p12.err" && [[ "$(openssl pkcs12 -help 2>&1)" == *-legacy* ]]; then
      legacy=yes
      info "retrying with -legacy (an older .pfx); openssl asks for the password again:"
      openssl pkcs12 -legacy -in "$f" -nodes -out "$out" 2>"$WORK/p12.err" || legacy=failed
    fi
    if [[ "$legacy" != yes ]]; then err "${f}: cannot open it: $(head -c 300 "$WORK/p12.err" | tr '\n' ' ')"; rm -f -- "$out"; return 1; fi
  fi
  add_keys_from_pem "$out" "$f"; nk="$GOT_N"
  add_certs_from_pem "$out" "$f"; nc="$GOT_N"
  rm -f -- "$out"
  info "${f}: ${nc} certificate(s) and ${nk} private key(s) in the PKCS#12 file"
  return 0
}

#######################################################################
# Working out which is which
#######################################################################
declare -A C_FP=() C_SUBJ=() C_ISS=() C_END=() C_ENDS=() C_CA=() C_PUB=() K_PUB=()
pub_of_cert() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}'; }
pub_of_key()  { openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}'; }
readonly EMPTY_SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

index_all() {
  local i f fp
  local -A seen=()
  for (( i = 1; i <= NC; i++ )); do
    f="$WORK/c/$i.pem"
    fp="$(openssl x509 -in "$f" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')"
    if [[ -n "${seen[$fp]:-}" ]]; then rm -f -- "$f"; continue; fi   # the same certificate twice
    seen[$fp]=1
    C_FP[$i]="$fp"
    C_SUBJ[$i]="$(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 | sed 's/^subject= *//')"
    C_ISS[$i]="$(openssl x509 -in "$f" -noout -issuer -nameopt RFC2253 | sed 's/^issuer= *//')"
    C_ENDS[$i]="$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)"
    C_END[$i]="$(date -d "${C_ENDS[$i]}" +%s 2>/dev/null || echo 0)"
    if [[ "$(openssl x509 -in "$f" -noout -text 2>/dev/null | grep -A1 'X509v3 Basic Constraints')" == *CA:TRUE* ]]; then C_CA[$i]=1; else C_CA[$i]=0; fi
    C_PUB[$i]="$(pub_of_cert "$f")"
  done
  for (( i = 1; i <= NK; i++ )); do K_PUB[$i]="$(pub_of_key "$WORK/k/$i.pem")"; done
}

# Does certificate A's key sign certificate B? (B is issued by A)
signs() {   # signs A B
  [[ "${C_SUBJ[$1]}" == "${C_ISS[$2]}" ]] || return 1
  openssl verify -partial_chain -no_check_time -trusted "$WORK/c/$1.pem" "$WORK/c/$2.pem" >/dev/null 2>&1
}

LEAF="" KEY=""
declare -a CHAIN=()
ROOT=""

pick() {
  local i k best="" bk="" now
  now="$(date +%s)"
  (( NK > 0 )) || { err "no private key among the files: the key (often a .key file) must be given too"; return 1; }
  (( ${#C_FP[@]} > 0 )) || { err "no certificate among the files"; return 1; }
  # the server certificate: not a CA, and its public key is one of the private keys'
  for i in "${!C_FP[@]}"; do
    (( C_CA[$i] == 0 )) || continue
    for (( k = 1; k <= NK; k++ )); do
      [[ -n "${K_PUB[$k]}" && "${K_PUB[$k]}" != "$EMPTY_SHA256" && "${C_PUB[$i]}" == "${K_PUB[$k]}" ]] || continue
      if [[ -z "$best" ]] || (( C_END[$i] > C_END[$best] )); then best="$i"; bk="$k"; fi
    done
  done
  if [[ -z "$best" ]]; then
    err "none of the certificates matches the private key$( (( NK > 1 )) && printf 's'). Check that the key and the certificate belong together"
    for i in "${!C_FP[@]}"; do (( C_CA[$i] == 0 )) && err "    certificate: ${C_SUBJ[$i]} (expires ${C_ENDS[$i]}) from ${SRC_OF[c/$i]}"; done
    return 1
  fi
  LEAF="$best"; KEY="$bk"
  for i in "${!C_FP[@]}"; do
    [[ "$i" != "$LEAF" && "${C_CA[$i]}" == 0 && "${C_PUB[$i]}" == "${C_PUB[$LEAF]}" ]] || continue
    warn "also matching the key, but older (ignored): ${C_SUBJ[$i]}, expires ${C_ENDS[$i]} (${SRC_OF[c/$i]})"
  done
  if (( ${C_END[$LEAF]} <= now )); then
    err "the certificate matching the key expired on ${C_ENDS[$LEAF]}: ${C_SUBJ[$LEAF]} (${SRC_OF[c/$LEAF]})"
    return 1
  fi
  # the chain: from the server certificate, each issuer that really signed it
  local cur="$LEAF" nxt depth=0
  local -A used=([$LEAF]=1)
  while (( depth < 10 )); do
    depth=$((depth + 1))
    [[ "${C_SUBJ[$cur]}" != "${C_ISS[$cur]}" ]] || break      # self-signed: the top
    nxt=""
    for i in "${!C_FP[@]}"; do
      [[ -z "${used[$i]:-}" ]] || continue
      signs "$i" "$cur" || continue
      # several candidates (an old and a renewed intermediate): the latest
      if [[ -z "$nxt" ]] || (( C_END[$i] > C_END[$nxt] )); then nxt="$i"; fi
    done
    [[ -n "$nxt" ]] || break
    used[$nxt]=1
    if [[ "${C_SUBJ[$nxt]}" == "${C_ISS[$nxt]}" ]]; then ROOT="$nxt"; break; fi
    CHAIN+=("$nxt"); cur="$nxt"
  done
  if (( ${#CHAIN[@]} == 0 )); then
    if [[ -n "$ROOT" ]]; then
      warn "the server certificate is issued directly by a root (${C_SUBJ[$ROOT]}); there are no intermediates"
    elif (( ! ALLOW_NO_CHAIN )); then
      err "no intermediate certificate for ${C_ISS[$LEAF]} among the files. Add the intermediate (CA bundle) file your certificate authority gave you, or use --allow-no-chain"
      return 1
    else
      warn "no intermediate found (--allow-no-chain): chain.pem is not written"
    fi
  elif [[ -z "$ROOT" ]]; then
    i="${CHAIN[${#CHAIN[@]}-1]}"
    info "the chain ends at an intermediate issued by ${C_ISS[$i]} (its root is not among the files, which is normal)"
  fi
  for i in "${!C_FP[@]}"; do
    [[ -z "${used[$i]:-}" ]] || continue
    warn "not used (not in this certificate's chain): ${C_SUBJ[$i]}, expires ${C_ENDS[$i]} (${SRC_OF[c/$i]})"
  done
  return 0
}

#######################################################################
# Writing
#######################################################################
describe() {
  local san kt
  san="$(openssl x509 -in "$WORK/c/$LEAF.pem" -noout -text 2>/dev/null | awk '/Subject Alternative Name/ { getline; gsub(/^ +/, ""); print; exit }')"
  kt="$(openssl x509 -in "$WORK/c/$LEAF.pem" -noout -text 2>/dev/null | awk -F': ' '/Public Key Algorithm/ { a = $2 } /Public-Key:/ { b = $2 } END { print a " " b }')"
  ok "server certificate: ${C_SUBJ[$LEAF]}"
  info "    names:   ${san:-(no subject alternative names)}"
  info "    expires: ${C_ENDS[$LEAF]}   key: ${kt}"
  info "    from:    ${SRC_OF[c/$LEAF]}   key from: ${SRC_OF[k/$KEY]}"
  local i n=0
  for i in ${CHAIN[@]+"${CHAIN[@]}"}; do n=$((n + 1)); info "    chain ${n}: ${C_SUBJ[$i]} (expires ${C_ENDS[$i]})"; done
  if [[ -n "$ROOT" ]]; then
    info "    root:    ${C_SUBJ[$ROOT]} $( (( INCLUDE_ROOT )) && printf '(included in chain.pem: --include-root)' || printf '(left out of chain.pem)')"
  fi
}

build() {
  local o="$WORK/out" i
  mkdir -m 700 "$o"
  cp -- "$WORK/c/$LEAF.pem" "$o/cert.pem"
  cp -- "$WORK/k/$KEY.pem" "$o/privkey.pem"
  : > "$o/chain.pem"
  for i in ${CHAIN[@]+"${CHAIN[@]}"}; do cat -- "$WORK/c/$i.pem" >> "$o/chain.pem"; done
  if (( INCLUDE_ROOT )) && [[ -n "$ROOT" ]]; then cat -- "$WORK/c/$ROOT.pem" >> "$o/chain.pem"; fi
  [[ -s "$o/chain.pem" ]] || rm -f -- "$o/chain.pem"
  # final check, as f5-cert-push will do it: the chain verifies the certificate
  if [[ -s "$o/chain.pem" ]]; then
    local top="$ROOT"
    if (( ${#CHAIN[@]} > 0 )); then top="${CHAIN[${#CHAIN[@]}-1]}"; fi
    top="$WORK/c/${top}.pem"
    if ! openssl verify -partial_chain -trusted "$top" -untrusted "$o/chain.pem" "$o/cert.pem" >/dev/null 2>&1; then
      err "the chain does not verify the certificate (openssl verify); nothing written"
      return 1
    fi
  fi
  return 0
}

# A folder that others can write to (an upload folder shared by a group) must be sticky: then nobody else can
# rename, replace or remove what this run creates there. find -H: a --dest that is a link is judged by the
# folder it points to. Portable to BSD find.
dest_unsafe() {
  [[ -n "$(find -H "$1" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) ! -perm -1000 -print 2>/dev/null)" ]]
}

install_out() {
  local o="$WORK/out" f stamp bk made=0 have="" t
  if [[ -e "$DEST" && ! -d "$DEST" ]]; then err "${DEST} is not a folder"; return 1; fi
  if [[ -d "$DEST" ]] && dest_unsafe "$DEST"; then
    err "${DEST} can be written to by other users but is not sticky (chmod +t): refusing to write there"
    return 1
  fi
  for f in cert.pem chain.pem privkey.pem fullchain.pem READY; do
    if [[ -e "$DEST/$f" || -L "$DEST/$f" ]]; then
      if [[ -L "$DEST/$f" || ! -f "$DEST/$f" ]]; then err "${DEST}/${f} is a link or not a plain file: remove it first"; return 1; fi
      have+=" $f"
    fi
  done
  if [[ -n "$have" && $REPLACE -eq 0 ]]; then
    err "${DEST} already has:${have}. Add --replace to replace them (the old files are kept in ${BACKUP_DIR}/)"
    return 1
  fi
  if (( DRY_RUN )); then
    info "DRY RUN: would write ${DEST}/{cert.pem$( [[ -e "$o/chain.pem" ]] && printf ',chain.pem'),privkey.pem}$( (( READY )) && printf ' and then READY')$( [[ -n "$have" ]] && printf '; replacing%s' "$have")"
    return 0
  fi
  if [[ ! -d "$DEST" ]]; then
    mkdir -p -- "$DEST" || { err "cannot create ${DEST}"; return 1; }
    chmod 700 -- "$DEST" 2>/dev/null || true
    made=1
  fi
  if [[ -n "$have" ]]; then
    stamp="$(date -u +%Y%m%d-%H%M%S)"
    bk="${BACKUP_DIR}/${NAME}-${stamp}"
    mkdir -p -- "$bk" && chmod 700 -- "$bk" || { err "cannot create ${bk}"; return 1; }
    for f in $have; do
      mv -- "$DEST/$f" "$bk/$f" || { err "cannot move ${DEST}/${f} to ${bk}/"; return 1; }
    done
    info "the previous files are in ${bk}/"
  fi
  # Each file goes to a new name made by mktemp (created exclusively, mode 600, unpredictable), then is renamed
  # into place: nothing is written through a name someone else could have planted, READY included.
  for f in cert.pem chain.pem privkey.pem; do
    [[ -e "$o/$f" ]] || continue
    t="$(mktemp "$DEST/.${f}.XXXXXXXX")" || { err "cannot write in ${DEST}"; return 1; }
    cat -- "$o/$f" > "$t" && mv -f -- "$t" "$DEST/$f" \
      || { rm -f -- "$t"; err "cannot write ${DEST}/${f}"; return 1; }
  done
  if (( READY )); then
    t=""
    t="$(mktemp "$DEST/.READY.XXXXXXXX")" && mv -f -- "$t" "$DEST/READY" \
      || { [[ -n "$t" ]] && rm -f -- "$t"; err "cannot create ${DEST}/READY"; return 1; }
  fi
  ok "wrote ${DEST}/: cert.pem$( [[ -e "$DEST/chain.pem" ]] && printf ', chain.pem'), privkey.pem$( (( READY )) && printf ', READY')$( (( made )) && printf ' (new folder)')"
  return 0
}

main() {
  local f x bad=0
  parse_args "$@"
  make_work
  for x in "${INPUTS[@]}"; do
    if [[ -d "$x" && ! -L "$x" ]]; then
      local n=0
      # (fd 3, so that openssl can still ask for a .pfx password on the terminal)
      while IFS= read -r -d '' f <&3; do read_input "$f" || bad=1; n=$((n + 1)); done \
        3< <(find "$x" -mindepth 1 -maxdepth 1 -type f ! -name '.*' ! -name READY ! -name FAILED -print0 | sort -z)
      (( n > 0 )) || warn "${x}: no files in it"
    else
      read_input "$x" || bad=1
    fi
  done
  if (( bad )); then warn "some of the files could not be read (see above); continuing with the others"; fi
  index_all
  pick || exit 1
  describe
  build || exit 1
  install_out || exit 1
  if (( ! DRY_RUN )); then
    if (( READY )); then
      info "next: f5-cert-install.sh installs it on its next run (or run it now), then pushes it"
    else
      info "next: point [cert:${NAME}] at these files (cert, chain, key = ${DEST}/...), then"
      info "      f5-cert-push.sh --validate, then --check, then --deploy NAME --dry-run, then deploy"
    fi
  fi
  exit 0
}

main "$@"
