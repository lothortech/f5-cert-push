#!/usr/bin/env bash
# Regression tests for the findings of the reviews: the adversarial review of
# 2.0.0 (R1-R13 and the additional observations), and the code reviews of 2.1.0
# (B1-B10), 2.1.1 (F1-F5) and 2.2.0 (G1-G7); see REVIEW.md, "Fixed issues". Also the
# cases for what 2.4.0 added (server-ssl profiles, discovery, --rename-profile).
# Each case reproduces the reported failure and requires the safe outcome.
# Needs no BIG-IP: the script's own functions are loaded and the BIG-IP is
# replaced by a local stand-in that runs the remote scripts with bash, with the
# BIG-IP paths (/var/run/f5-cert-push.lock, /config/filestore) moved into a
# temporary directory and tmsh replaced by a stub.
#
#   tests/regress.sh          T_VERBOSE=1 tests/regress.sh
#
# Some wrapper cases need root (they check real kernel permission behaviour as an
# unprivileged uploader); they are skipped otherwise.

# The cases set globals that the loaded script's functions read, and assign associative-array
# keys (CERT_HAVE_CHAIN[site]=...), which shellcheck reports as unused / unassigned variables.
# shellcheck disable=SC2034,SC2154

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PUSH="${REGRESS_PUSH:-$(cd "${T_DIR}/.." && pwd)/f5-cert-push.sh}"
INSTALL="$(cd "${T_DIR}/.." && pwd)/f5-cert-install.sh"
export PUSH INSTALL

# Run a case function in a subshell; it must exit 0 for the case to pass.
check() {   # check DESC FUNCTION
  local d="$1"; shift
  OUT="$( ( "$@" ) 2>&1 )"; RC=$?
  if (( RC == 0 )); then t_pass "$d"; else t_fail "$d" "case returned ${RC}"; printf '%s\n' "$OUT" | sed 's/^/      | /' | tail -12; fi
}

# Load the push script's functions into this (sub)shell without running main.
load_push() {
  # shellcheck disable=SC1090
  source <(sed -e '$d' -e 's/^declare -a /declare -ga /' -e 's/^declare -A /declare -gA /' "$PUSH")
  trap - EXIT INT TERM HUP
  set +f
  WORK="$(mktemp -d "${TMP}/work.XXXXXX")"
}
load_install() {
  # shellcheck disable=SC1090
  source <(sed -e '$d' -e 's/^declare -a /declare -ga /' "$INSTALL")
  trap - EXIT INT TERM HUP
  set +f
}

# A local stand-in for the BIG-IP (see the header).
emu_init() {
  EMU="$(mktemp -d "${TMP}/emu.XXXXXX")"
  mkdir -p "$EMU/run" "$EMU/fs/files_d/Common_d/certificate_d" "$EMU/fs/files_d/Common_d/certificate_key_d" "$EMU/bin" "$EMU/shared" "$EMU/vartmp"
  cat > "$EMU/bin/tmsh" <<'EOF'
#!/usr/bin/env bash
# tmsh stub: logs its arguments (and stdin when used as a batch), exits TMSH_RC.
if (( $# == 0 )); then cat >> "${EMU}/tmsh.stdin"; else printf '%s\n' "$*" >> "${EMU}/tmsh.log"; fi
exit "${TMSH_RC:-0}"
EOF
  chmod 755 "$EMU/bin/tmsh"
  export EMU
  REMOTE_TIMEOUT=6
  f5_sh() {
    local s="$1"; shift
    s="${s//\/var\/run\/f5-cert-push.lock/${EMU}/run/f5-cert-push.lock}"
    s="${s//\/var\/run\/f5-cert-push.guard/${EMU}/run/f5-cert-push.guard}"
    s="${s//\/config\/filestore/${EMU}/fs}"
    s="${s//\/var\/tmp\/f5-cert-push./${EMU}/vartmp/f5-cert-push.}"
    printf '%s\n' "$s" | PATH="${EMU}/bin:${PATH}" bash -s -- "$@" 2>>"${WORK}/ssh.err"
  }
  f5_get() { cp -- "$1" "$2"; }
  sleep() { :; }
}
emu_lock() {   # take the emulated BIG-IP lock for token $1
  REMOTE_LOCK_TOKEN="$1"
  f5_sh "${R_LOCK}" 30 "$1" "test owner" | grep -q 'LOCK|OK'
}
emu_obj() {   # emu_obj cert|key NAME FILE   (an object in the emulated filestore)
  local sub=certificate_d
  [[ "$1" == key ]] && sub=certificate_key_d
  cp -- "$3" "${EMU}/fs/files_d/Common_d/${sub}/:Common:${2}_1001_1"
}

echo "== setup: test PKI"
# REGRESS_PKI: use a test PKI made elsewhere (by this suite's pki_init / pki_leaf), for
# hosts whose OpenSSL is too old to make one (the BIG-IP itself: OpenSSL 1.0.2).
if [[ -n "${REGRESS_PKI:-}" ]]; then
  P="$REGRESS_PKI"
else
  P="${TMP}/pki"; pki_init "$P"
  pki_leaf "$P" a a.test DNS:a.test
  pki_leaf "$P" b b.test DNS:b.test
fi
export P

#######################################################################
echo "== R1-R3: the upload wrapper's trust boundary"
#######################################################################
r1_failed_symlink() {
  load_install
  INCOMING="${TMP}/r1-in"; mkdir -p "$INCOMING/site"
  printf 'DO NOT OVERWRITE\n' > "${TMP}/r1-victim"
  ln -s "${TMP}/r1-victim" "$INCOMING/site/FAILED"
  reject site 'privkey.pem is missing' >/dev/null 2>&1
  [[ "$(cat "${TMP}/r1-victim")" == 'DO NOT OVERWRITE' ]] || { echo "victim was overwritten"; return 1; }
  [[ -f "$INCOMING/site/FAILED" && ! -L "$INCOMING/site/FAILED" ]] || { echo "FAILED is not a regular file"; return 1; }
  grep -q 'privkey.pem is missing' "$INCOMING/site/FAILED"
}
check "R1: a planted FAILED symlink is replaced, its target is not written" r1_failed_symlink

r2_unlink_race() {
  load_install
  INCOMING="${TMP}/r2-in"; mkdir -p "$INCOMING/site"
  printf 'UPLOADED KEY\n' > "$INCOMING/site/privkey.pem"
  printf 'ROOT FILE TO PRESERVE\n' > "${TMP}/r2-victim"
  # The uploader swaps the file for a link at the worst moment: just before removal.
  # (the wrapper removes uploads from inside the folder, with relative names)
  rm() {
    if [[ "${*: -1}" == ./privkey.pem && -f ./privkey.pem && ! -L ./privkey.pem ]]; then
      command rm -f -- ./privkey.pem; ln -s "${TMP}/r2-victim" ./privkey.pem; touch "${TMP}/r2-swapped"
    fi
    command rm "$@"
  }
  shred() { echo "shred must not be used on uploads" >&2; return 1; }
  clear_upload site
  [[ -e "${TMP}/r2-swapped" ]] || { echo "test setup: the swap did not happen"; return 1; }
  [[ "$(cat "${TMP}/r2-victim")" == 'ROOT FILE TO PRESERVE' ]] || { echo "victim altered"; return 1; }
  [[ ! -e "$INCOMING/site/privkey.pem" && ! -L "$INCOMING/site/privkey.pem" ]]
}
check "R2: removing an upload never writes through a swapped-in link" r2_unlink_race

r3_untrusted_parent() {
  local base="${TMP}/r3" rc=0
  mkdir -p "$base/open/incoming/site" "$base/store"
  chmod 777 "$base/open"                     # writable by anyone, no sticky bit
  : > "$base/open/incoming/site/READY"
  out="$("$INSTALL" --config "${TMP}/none.conf" --incoming "$base/open/incoming" --store "$base/store" --push-bin "$PUSH" --no-push 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"refusing to use"* ]] || { echo "rc=$rc out=$out"; return 1; }
}
check "R3: an upload directory below a directory others can write to is refused" r3_untrusted_parent

r3_unsafe_folder() {
  local base="${TMP}/r3b" rc=0
  mkdir -p "$base/incoming/site" "$base/store"
  chmod 777 "$base/incoming/site"            # uploaders could rename things root created
  cp "$P/a.pem" "$base/incoming/site/cert.pem"; cp "$P/a.key" "$base/incoming/site/privkey.pem"
  cp "$P/a.chain.pem" "$base/incoming/site/chain.pem"; : > "$base/incoming/site/READY"
  out="$("$INSTALL" --config "${TMP}/none.conf" --incoming "$base/incoming" --store "$base/store" --push-bin "$PUSH" --no-push 2>&1)" || rc=$?
  [[ "$out" == *"ignoring upload folder site"* && ! -e "$base/store/site" ]] || { echo "rc=$rc out=$out"; return 1; }
}
check "R3: an upload folder that is writable without the sticky bit is not processed" r3_unsafe_folder

r3_folder_swap() {
  # Codex's reproduction: the folder is swapped for a link to a private directory
  # just before the copy. As one user who owns everything the swap itself succeeds
  # (the permission model is what stops a real uploader; see the root case below),
  # so this checks the second line of defence: the copy is made through the folder
  # held as the working directory, which a later rename cannot redirect.
  load_install
  INCOMING="${TMP}/r3s-in"; WORK="${TMP}/r3s-work"; STORE="${TMP}/r3s-store"; DRY_RUN=1
  mkdir -p "$INCOMING/site" "$WORK" "${TMP}/r3s-private"
  printf 'uploader data
' > "$INCOMING/site/cert.pem"
  printf 'ROOT ONLY SOURCE
' > "${TMP}/r3s-private/cert.pem"
  timeout() {
    if [[ ! -e "${TMP}/r3s-swapped" ]]; then
      mv "$INCOMING/site" "$INCOMING/site.old"; ln -s "${TMP}/r3s-private" "$INCOMING/site"; touch "${TMP}/r3s-swapped"
    fi
    command timeout "$@"
  }
  process_upload site >/dev/null 2>&1 || true
  [[ -e "${TMP}/r3s-swapped" ]] || { echo "test setup: the swap did not happen"; return 1; }
  [[ "$(cat "$WORK/site/cert.pem" 2>/dev/null)" != 'ROOT ONLY SOURCE' ]]
}
check "R3: swapping the upload folder during the copy does not redirect it" r3_folder_swap

r3_hardlink() {
  load_install
  INCOMING="${TMP}/r3c-in"; WORK="${TMP}/r3c-work"; STORE="${TMP}/r3c-store"; DRY_RUN=1
  mkdir -p "$INCOMING/site" "$WORK"
  cp "$P/a.key" "${TMP}/r3c-secret.key"
  ln "${TMP}/r3c-secret.key" "$INCOMING/site/privkey.pem"
  process_upload site >/dev/null 2>&1 && return 1
  [[ ! -e "$WORK/site/privkey.pem" ]]
}
check "R3: a hard-linked upload file is refused before it is read" r3_hardlink

if [[ "$(id -u)" == 0 ]] && command -v setpriv >/dev/null 2>&1; then
  # Real permissions, real kernel: the uploader is an unprivileged account in the
  # upload group; the folders are set up as docs/MANUAL-UPLOAD.md says.
  r3_kernel() {
    local base gid=65534 u="setpriv --reuid=65534 --regid=65534 --clear-groups"
    base="$(mktemp -d /srv/f5cp-regress.XXXXXX 2>/dev/null || mktemp -d /var/tmp/f5cp-regress.XXXXXX)"
    chmod 755 "$base"
    install -d -m 750 -o root -g "$gid" "$base/incoming"
    install -d -m 3770 -o root -g "$gid" "$base/incoming/site"
    printf 'ROOT SECRET\n' > "$base/victim"; chmod 600 "$base/victim"
    # 1. the uploader cannot replace the upload folder
    if $u mv "$base/incoming/site" "$base/incoming/site.old" 2>/dev/null; then echo "uploader could rename the folder"; rm -rf "$base"; return 1; fi
    # 2. a FAILED symlink planted by the uploader does not redirect root's write
    $u ln -s "$base/victim" "$base/incoming/site/FAILED"
    ( load_install; INCOMING="$base/incoming"; reject site "test" >/dev/null 2>&1 )
    [[ "$(cat "$base/victim")" == 'ROOT SECRET' ]] || { echo "victim overwritten"; rm -rf "$base"; return 1; }
    # 3. the uploader cannot replace the root-owned FAILED file
    if $u sh -c "rm -f '$base/incoming/site/FAILED' || exit 1; ln -s '$base/victim' '$base/incoming/site/FAILED'" 2>/dev/null; then
      echo "uploader could replace root's FAILED"; rm -rf "$base"; return 1
    fi
    rm -rf "$base"
  }
  check "R1-R3 (as root, real permissions): the uploader cannot swap the folder or root's files" r3_kernel
else
  t_skip "R1-R3 (as root, real permissions)" "needs root and setpriv"
fi

r_chmod_list() {
  ! grep -q '"\${rel}"/\*\.pem' "$INSTALL"
}
check "observation: the wrapper no longer relies on a glob under noglob" r_chmod_list

#######################################################################
echo "== R4: a lost reply is not taken to mean 'unchanged'"
#######################################################################
r4_unknown_is_changed() {
  load_push; emu_init
  J_PREFIX=site; J_TS=20261005-120000; J_PART=Common; J_CERT=site; CERT_HAVE_CHAIN[site]=0
  J_TARGETS=('profile|entry|old-cert|none|old-key'); J_CREATED=(); J_CHANGED=0; J_AUTOROLL=yes
  f5_mut() { return "${ST_UNKNOWN}"; }
  job_switch_profiles >/dev/null 2>&1 && return 1
  [[ "$J_CHANGED" == 1 && "$J_UNKNOWN" == 1 ]] || { echo "J_CHANGED=$J_CHANGED J_UNKNOWN=$J_UNKNOWN"; return 1; }
  job_rollback() { J_CHANGED=0; return 0; }
  job_remove_created() { return 0; }
  job_handle_failure "lost reply" >/dev/null 2>&1
  echo "result=$J_RESULT rc=$J_RC"
  [[ "$J_RESULT" == CRITICAL && "$J_RC" == 5 && "$REMOTE_LOCK_KEEP" == 1 ]]
}
check "R4: an unknown switch outcome counts as changed, and is CRITICAL even after a rollback" r4_unknown_is_changed

r4_outcome_read_back() {
  load_push; emu_init
  J_TS=20261005-120000
  emu_lock tok-A || return 1
  local calls=0 out rc=0
  # The first connection carries the step but loses the reply; the step completes
  # on the "BIG-IP" and its stored result is read back.
  local real; real="$(declare -f f5_sh)"
  eval "emu_sh${real#f5_sh}"
  f5_sh() {
    if [[ "$1" == *'STEPEND|'* && "$1" != *'STEP|NOLOCK'* ]]; then emu_sh "$@" >/dev/null; return 255; fi
    emu_sh "$@"
  }
  out="$(f5_mut 'echo "TXN|OK"; exit 0')" || rc=$?
  echo "rc=$rc out=$out"
  [[ "$rc" == 0 && "$out" == *'TXN|OK'* ]]
}
check "R4: when the reply is lost, the step's real outcome is read back from the BIG-IP" r4_outcome_read_back

r4_never_started() {
  load_push; emu_init
  J_TS=20261005-120000
  emu_lock tok-A || return 1
  local real rc=0; real="$(declare -f f5_sh)"
  eval "emu_sh${real#f5_sh}"
  f5_sh() { if [[ "$1" == *'STEPEND|'* && "$1" != *'STEP|NOLOCK'* ]]; then return 255; fi; emu_sh "$@"; }
  f5_mut 'echo should-not-run' >/dev/null || rc=$?
  [[ "$rc" == "${ST_NOTRUN}" ]]
}
check "R4: a step that never reached the BIG-IP is reported as not run" r4_never_started

r4_failed_txn_confirmed() {
  load_push; emu_init
  J_PREFIX=site; J_TS=20261005-120000; J_PART=Common; J_CERT=site; CERT_HAVE_CHAIN[site]=0
  J_TARGETS=('profile|entry|old-cert|none|old-key'); J_CREATED=(); J_CHANGED=0
  f5_mut() { printf 'TXNOUT|01070000:3: boom\nTXN|FAILED\n'; return 1; }
  # the device still shows the old bindings
  job_probe_profiles() { PR_STATE=([profile]=OK); ENT_LIST=('profile|entry|old-cert|none|old-key|none'); return 0; }
  job_remove_created() { return 0; }
  job_switch_profiles >/dev/null 2>&1 && return 1
  [[ "$J_CHANGED" == 0 ]] || return 1
  # ... but if the device does NOT show the old bindings, it is treated as changed
  job_probe_profiles() { PR_STATE=([profile]=OK); ENT_LIST=('profile|entry|new-cert|none|new-key|none'); return 0; }
  J_CHANGED=0
  job_switch_profiles >/dev/null 2>&1 && return 1
  [[ "$J_CHANGED" == 1 ]]
}
check "R4: a reported transaction failure is confirmed on the device before calling it unchanged" r4_failed_txn_confirmed

#######################################################################
echo "== R5: a rollback must find and match every target"
#######################################################################
r5_missing_entry() {
  load_push; emu_init
  RV_DIR="${TMP}/r5"; mkdir -p "$RV_DIR"
  INV_BIND=('profile|entry|old-cert|none|old-key'); INV_OBJ=(); INV_ABSENT=(); INV_LEGACY=0
  f5_mut() { echo '[+] restored'; return 0; }
  job_probe_profiles() { PR_STATE=(); ENT_LIST=(); return 0; }
  restore_and_verify >/dev/null 2>&1 && { echo "accepted a missing entry"; return 1; }
  job_probe_profiles() { PR_STATE=([profile]=OK); ENT_LIST=('profile|entry|old-cert|none|old-key|none' 'profile|entry|old-cert|none|old-key|none'); return 0; }
  restore_and_verify >/dev/null 2>&1 && { echo "accepted a duplicated entry"; return 1; }
  job_probe_profiles() { PR_STATE=([profile]=OK); ENT_LIST=('profile|entry|old-cert|none|old-key|none'); return 0; }
  restore_and_verify >/dev/null 2>&1
}
check "R5: rollback verification fails on a missing or duplicated entry, passes on an exact match" r5_missing_entry

r5_object_contents() {
  load_push; emu_init
  RV_DIR="${TMP}/r5b"; mkdir -p "$RV_DIR"
  cp "$P/a.pem" "$RV_DIR/cert.1.x"; cp "$P/a.key" "$RV_DIR/key.2.x"
  INV_BIND=(); INV_ABSENT=('cert|gone.pem'); INV_LEGACY=0
  INV_OBJ=('fix|cert|site-cert.pem|cert.1.x' 'fix|key|site-privkey.pem|key.2.x')
  f5_mut() { return 0; }
  emu_obj cert site-cert.pem "$P/b.pem"; emu_obj key site-privkey.pem "$P/a.key"
  # objinfo is answered from the emulated filestore
  objinfo_read() {
    local s n f
    for s in "$@"; do
      n="${s#*:}"
      case "$s" in
        cert:*) f="${EMU}/fs/files_d/Common_d/certificate_d/:Common:${n}_1001_1"
                if [[ -f "$f" ]]; then OBJ_OK["cert:$n"]=1; OBJ_FP[$n]="$(fp_pem <"$f")"; fi ;;
        certall:*) f="${EMU}/fs/files_d/Common_d/certificate_d/:Common:${n}_1001_1"
                if [[ -f "$f" ]]; then OBJ_CERTS[$n]="$(pem_fps_joined "$f")"; fi ;;
        keypub:*) f="${EMU}/fs/files_d/Common_d/certificate_key_d/:Common:${n}_1001_1"
                if [[ -f "$f" ]]; then OBJ_KEYPUB[$n]="$(keypub_of "$f")"; fi ;;
      esac
    done
  }
  restore_and_verify >/dev/null 2>&1 && { echo "accepted the wrong certificate content"; return 1; }
  emu_obj cert site-cert.pem "$P/a.pem"
  emu_obj cert gone.pem "$P/a.pem"
  restore_and_verify >/dev/null 2>&1 && { echo "accepted an object that should not exist"; return 1; }
  rm -f "${EMU}/fs/files_d/Common_d/certificate_d/:Common:gone.pem_1001_1"
  restore_and_verify >/dev/null 2>&1
}
check "R5: rollback verification compares restored object contents and absent objects" r5_object_contents

#######################################################################
echo "== R6: tmsh exit status is checked"
#######################################################################
r6_txn() {
  load_push; emu_init
  local out rc=0
  out="$(printf '%s\n' "$R_LIB" "$R_TXN" | TMSH_RC=1 PATH="${EMU}/bin:${PATH}" bash -s -- bind:p:e:c:none:k)" || rc=$?
  echo "rc=$rc out=$out"
  [[ "$rc" != 0 && "$out" == *'TXN|FAILED'* && "$out" != *'TXN|OK'* ]]
}
check "R6: a transaction whose tmsh exits non-zero is a failure, even with no error text" r6_txn

r6_install() {
  load_push; emu_init
  local out rc=0
  mkdir -p "${TMP}/r6stage"; : > "${TMP}/r6stage/cert.pem"
  out="$(printf '%s\n' "$R_LIB" "$R_INSTALL" | TMSH_RC=1 PATH="${EMU}/bin:${PATH}" bash -s -- "${TMP}/r6stage" new-cert:x.pem:cert.pem)" || rc=$?
  [[ "$rc" != 0 && "$out" == *'FAIL|'* ]]
}
check "R6: an install whose tmsh exits non-zero is a failure" r6_install

r6_save() {
  load_push; emu_init
  local out rc=0
  # transaction succeeds, the save fails without printing anything
  cat > "$EMU/bin/tmsh" <<'EOF'
#!/usr/bin/env bash
if (( $# == 0 )); then cat >/dev/null; exit 0; fi
[[ "$1" == save ]] && exit 1
exit 0
EOF
  out="$(printf '%s\n' "$R_LIB" "$R_TXN" | PATH="${EMU}/bin:${PATH}" bash -s -- bind:p:e:c:none:k)" || rc=$?
  [[ "$rc" == 2 && "$out" == *'SAVE|FAILED'* ]]
}
check "R6: a failed save after the transaction is reported" r6_save

#######################################################################
echo "== R10: backups are complete and verified"
#######################################################################
# A complete backup through the emulated BIG-IP, then the generated restore script.
backup_fixture() {
  load_push; emu_init
  F5_BACKUP_ROOT="${EMU}/shared"; F5_NAME=a; F5_HOST=h; J_PREFIX=site; J_TS=20261005-120000; J_DEP=d
  J_CERT=c; J_FP=TESTFP; J_MODE=atomic; J_FIXED=yes; J_PART=Common
  J_TARGETS=('profile|entry|old-cert.pem|old-chain.pem|old-key.pem')
  J_BDIR_L="${TMP}/bk-local.$RANDOM"
  emu_obj cert old-cert.pem "$P/a.pem"; emu_obj cert old-chain.pem "$P/a.chain.pem"; emu_obj key old-key.pem "$P/a.key"
  emu_obj cert site-cert.pem "$P/b.pem"; emu_obj key site-privkey.pem "$P/b.key"
  OBJ_OK=([cert:site-cert.pem]=1 [key:site-privkey.pem]=1)   # chain/fullchain fixed objects do not exist yet
  emu_lock tok-A || return 1
}
r10_complete() {
  backup_fixture
  job_backup >/dev/null 2>&1 || { cat "${WORK}/ssh.err"; return 1; }
  grep -q '^absent|cert|site-chain.pem$' "$J_BDIR_L/INVENTORY" || return 1
  grep -q '^bind|profile|entry|old-cert.pem|old-chain.pem|old-key.pem$' "$J_BDIR_L/INVENTORY" || return 1
  grep -q "restore-${J_TS}.sh" "$J_BDIR_L/SHA256SUMS" && grep -q ' INVENTORY$' "$J_BDIR_L/SHA256SUMS"
}
check "R10: a complete backup records every item, and its checksums cover the restore script" r10_complete

r10_incomplete() {
  backup_fixture
  f5_mut() { printf 'FILE|restore-20261005-120000.sh\n'; return 0; }
  f5_get() { printf 'not a restore script\n' > "$2"; }
  job_backup >/dev/null 2>&1 && return 1
  return 0
}
check "R10: a backup reply without its checksums, inventory or PEM copies is refused" r10_incomplete

r10_tampered() {
  backup_fixture
  local real; real="$(declare -f f5_get)"
  f5_get() { cp -- "$1" "$2"; [[ "$2" == */key.* ]] && printf 'x' >> "$2"; return 0; }
  job_backup >/dev/null 2>&1 && return 1
  return 0
}
check "R10: a backup whose copy does not match its checksums is refused" r10_tampered

r10_inventory_mismatch() {
  backup_fixture
  # the BIG-IP side "forgets" one of the planned items
  R_BACKUP="$(printf '%s
' "$R_BACKUP" | sed 's/^      echo "obj|\$mode|\$t|\$name|\$out" >> "\$BDIR\/INVENTORY"$/      [ "$t" = cert ] || echo "obj|$mode|$t|$name|$out" >> "$BDIR\/INVENTORY"/')"
  [[ "$R_BACKUP" == *'[ "$t" = cert ] ||'* ]] || { echo "test setup: pattern not found"; return 1; }
  job_backup >/dev/null 2>&1 && return 1
  return 0
}
check "R10: a backup that lacks a planned item is refused (inventory compared with the plan)" r10_inventory_mismatch

r13_restore_save_failure() {
  backup_fixture
  job_backup >/dev/null 2>&1 || return 1
  local rs="${J_BDIR_R}/restore-${J_TS}.sh" out rc=0
  bash -n "$rs" || return 1
  cat > "$EMU/bin/tmsh" <<'EOF'
#!/usr/bin/env bash
if (( $# == 0 )); then cat >/dev/null; exit 0; fi
[[ "$1" == save ]] && exit 1
[[ "$1 $2" == "-q list" ]] && { echo "sys file ssl-cert x {"; exit 0; }
exit 0
EOF
  out="$(PATH="${EMU}/bin:${PATH}" bash "$rs" 2>&1)" || rc=$?
  echo "rc=$rc"
  [[ "$rc" != 0 && "$out" != *'restored the state'* ]]
}
check "R6: the generated restore script fails when the configuration save fails" r13_restore_save_failure

r10_restore_integrity() {
  backup_fixture
  job_backup >/dev/null 2>&1 || return 1
  local rs="${J_BDIR_R}/restore-${J_TS}.sh" rc=0
  printf '# tampered\n' >> "$rs"
  PATH="${EMU}/bin:${PATH}" bash "$rs" >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 10 && ! -s "${EMU}/tmsh.log" ]]
}
check "R10: a restore script that was altered refuses to run (exit 10, nothing done)" r10_restore_integrity

r10_restore_full() {
  backup_fixture
  job_backup >/dev/null 2>&1 || return 1
  local rs="${J_BDIR_R}/restore-${J_TS}.sh" rc=0
  # objects exist (ensure), so only the fixed ones are reinstalled; absent ones are removed
  cat > "$EMU/bin/tmsh" <<'EOF'
#!/usr/bin/env bash
if (( $# == 0 )); then cat >> "${EMU}/tmsh.stdin"; exit 0; fi
printf '%s\n' "$*" >> "${EMU}/tmsh.log"
[[ "$1 $2" == "-q list" ]] && { echo "sys file x {"; exit 0; }
exit 0
EOF
  PATH="${EMU}/bin:${PATH}" bash "$rs" >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 0 ]] || return 1
  grep -q 'install sys crypto cert site-cert.pem' "${EMU}/tmsh.log" \
    && grep -q 'delete sys crypto cert site-chain.pem' "${EMU}/tmsh.log" \
    && grep -q 'modify ltm profile client-ssl profile cert-key-chain modify { entry { cert old-cert.pem chain old-chain.pem key old-key.pem } }' "${EMU}/tmsh.stdin" \
    && grep -q '^save sys config' "${EMU}/tmsh.log"
}
check "R10: the restore script reinstalls, rebinds, removes new objects and saves" r10_restore_full

#######################################################################
echo "== R7: signals"
#######################################################################
r7_signal_after_change() {
  local rc=0
  bash -c '
    source <(sed "\$d" "$PUSH")
    WORK="$(mktemp -d)"
    J_CHANGED=1; J_AUTOROLL=yes; JOB_ACTIVE=1; J_DEP=d; J_F5=f; J_TS=20261005-120000
    job_rollback() { touch "$WORK/../r7-rolled-back.$$"; J_CHANGED=0; return 0; }
    job_remove_created() { return 0; }
    remote_lock_release() { return 0; }
    kill -TERM "$$"
    sleep 1
    exit 99
  ' >/dev/null 2>&1 || rc=$?
  echo "rc=$rc"
  [[ "$rc" == 3 ]]
}
check "R7: SIGTERM after a change rolls back and exits 3" r7_signal_after_change

r7_signal_codex() {
  # Codex's reproduction verbatim in spirit: only J_CHANGED=1 is set (no job flag).
  local rc=0
  bash -c '
    source <(sed "\$ d" "$PUSH")
    WORK="$(mktemp -d)"
    J_CHANGED=1; J_AUTOROLL=yes
    job_rollback() { touch "$WORK/../r7c-rolled-back"; J_CHANGED=0; return 0; }
    job_remove_created() { return 0; }
    remote_lock_release() { return 0; }
    kill -TERM "$$"; sleep 1; exit 99
  ' >/dev/null 2>&1 || rc=$?
  echo "rc=$rc"
  [[ "$rc" == 3 ]]
}
check "R7: a signal while the BIG-IP may have changed always leads to a rollback (exit 3)" r7_signal_codex

r7_signal_deferred() {
  local rc=0 out
  out="$(bash -c '
    source <(sed "\$d" "$PUSH")
    WORK="$(mktemp -d)"
    J_CHANGED=1; J_AUTOROLL=yes; JOB_ACTIVE=1; J_DEP=d; J_F5=f; J_TS=20261005-120000
    job_rollback() { echo ROLLBACK; J_CHANGED=0; return 0; }
    job_remove_created() { return 0; }
    remote_lock_release() { return 0; }
    mut_begin
    kill -TERM "$$"
    echo STEP-FINISHED
    mut_end
    sig_check
    exit 99
  ' 2>&1)" || rc=$?
  echo "rc=$rc"
  [[ "$rc" == 3 && "$out" == *STEP-FINISHED*ROLLBACK* ]]
}
check "R7: a signal during a BIG-IP step waits for the step, then recovers" r7_signal_deferred

r7_signal_unchanged() {
  local rc=0
  bash -c '
    source <(sed "\$d" "$PUSH")
    WORK="$(mktemp -d)"
    J_CHANGED=0; JOB_ACTIVE=1; J_DEP=d; J_F5=f
    job_remove_created() { return 0; }
    remote_lock_release() { return 0; }
    kill -INT "$$"; sleep 1; exit 99
  ' >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 130 ]]
}
check "R7: a signal before any change exits 130" r7_signal_unchanged

#######################################################################
echo "== R8: the BIG-IP lock is a lease with fencing"
#######################################################################
r8_lease() {
  load_push; emu_init
  local L="${EMU}/run/f5-cert-push.lock" out
  out="$(f5_sh "${R_LOCK}" 30 tok-A 'A')"; [[ "$out" == 'LOCK|OK|new' ]] || return 1
  # A keeps renewing: a directory older than the stale time is NOT taken over
  touch -d '40 minutes ago' "$L"
  out="$(f5_sh "${R_BEAT}" tok-A)"; [[ "$out" == 'BEAT|OK' ]] || return 1
  out="$(f5_sh "${R_LOCK}" 30 tok-B 'B')"; [[ "$out" == LOCK\|BUSY* ]] || { echo "renewed lock taken: $out"; return 1; }
  # A stops renewing: after the stale time B takes over ...
  touch -d '31 minutes ago' "$L/beat"
  out="$(f5_sh "${R_LOCK}" 30 tok-B 'B')"; [[ "$out" == 'LOCK|OK|stale' ]] || { echo "$out"; return 1; }
  # ... and A is fenced: its next step does not run
  J_TS=1; REMOTE_LOCK_TOKEN=tok-A
  local rc=0
  f5_mut 'touch "$EMU/A-ran"' >/dev/null || rc=$?
  [[ "$rc" == "${ST_LOCKLOST}" && ! -e "$EMU/A-ran" ]] || { echo "rc=$rc"; return 1; }
  # A's release does not remove B's lock
  out="$(f5_sh "${R_UNLOCK}" tok-A)"; [[ "$out" == 'UNLOCK|NOTOURS' && "$(sed -n 1p "$L/owner")" == tok-B ]]
}
check "R8: a renewed lock is never taken over; an expired one is, and the old owner is fenced" r8_lease

r8_config() {
  local rc=0 conf="${TMP}/r8.conf"
  mkconf "$conf" <<'EOF'
[f5:a]
host = 10.0.0.1
remote_timeout = 1200
remote_lock_stale_minutes = 30
[cert:c]
cert = /etc/x.crt
key = /etc/x.key
[deploy:d]
f5 = a
cert = c
EOF
  "$PUSH" --config "$conf" --list >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 2 ]]
}
check "R8: a lock lease shorter than the step timeout is a configuration error" r8_config

r8_local_lock() {
  load_push
  F5_NAME=a; F5_HOST=h; F5_PORT=22; CFG[f5:a\|lock_dir]="${TMP}/r8locks"
  lock_acquire || return 1
  ( lock_acquire ) && { echo "second acquire succeeded"; return 1; }
  # a dead owner's lock is taken over
  release_all_locks
  mkdir -p "${TMP}/r8locks/h_22.lock"; echo 999999 > "${TMP}/r8locks/h_22.lock/pid"
  lock_acquire >/dev/null 2>&1 || return 1
  [[ "$(cat "${TMP}/r8locks/h_22.lock/pid")" == "$$" || "$(cat "${TMP}/r8locks/h_22.lock/pid")" == "$BASHPID" ]]
}
check "R8: the local lock excludes a second run and takes over a dead owner's lock" r8_local_lock

#######################################################################
echo "== R9: a failed fixed-name refresh is a failed deployment"
#######################################################################
r9_fixed_failure() {
  load_push
  CFG[deploy:d\|cert]=c
  prepare_cert() { return 0; }
  job_init() { J_MODE=atomic; J_FIXED=yes; J_CERT=c; J_PREFIX=c; J_TS=20261005-120000; J_DEP=d; J_F5=f
               J_RESULT=''; J_RC=0; J_MSG=''; J_CHANGED=0; J_UNKNOWN=0; J_AUTOROLL=yes; J_TARGETS=('p|e|c|none|k'); J_CREATED=(); }
  job_lock() { return 0; }
  job_probe() { X_VERSION=17.1.3.4; X_FAILOVER=active; X_SYNC=standalone; return 0; }
  job_gate() { return 0; }; job_select_targets() { return 0; }; job_objinfo() { return 0; }
  job_report_state() { return 0; }; job_is_current() { return 1; }
  job_backup() { return 0; }; job_stage() { return 0; }; job_install_versioned() { return 0; }
  job_switch_profiles() { J_CHANGED=1; return 0; }; job_verify_bindings() { return 0; }
  job_verify_endpoints() { return 0; }
  job_install_fixed() { J_CHANGED=1; job_fail 1 'partial fixed-name install failed'; }
  job_rollback() { echo ROLLBACK; J_CHANGED=0; return 0; }
  job_remove_created() { return 0; }; job_unstage() { return 0; }; job_prune() { return 0; }
  lock_release() { return 0; }
  CERT_END[c]='test date'
  run_job d f >/dev/null 2>&1
  echo "result=$J_RESULT rc=$J_RC"
  [[ "$J_RESULT" == ROLLED_BACK && "$J_RC" == 3 ]]
}
check "R9: a failed fixed-name refresh rolls back and exits 3 (not UPDATED/0)" r9_fixed_failure

r9_fixed_verify() {
  load_push
  J_CERT=c; J_PREFIX=c; J_PART=Common; J_FP=AAA; CERT_KEYPUB[c]=k1; CERT_HAVE_CHAIN[c]=1; CERT_CHAINFP[c]=CCC; CERT_FULLFP[c]=AAA,CCC
  objinfo_read() { OBJ_CERTS=([c-cert.pem]=AAA [c-fullchain.pem]=AAA,CCC [c-chain.pem]=CCC); OBJ_KEYPUB=([c-privkey.pem]=OLDKEY); }
  job_verify_fixed && { echo "accepted a key that was not replaced"; return 1; }
  objinfo_read() { OBJ_CERTS=([c-cert.pem]=AAA [c-fullchain.pem]=AAA,OLD [c-chain.pem]=CCC); OBJ_KEYPUB=([c-privkey.pem]=k1); }
  job_verify_fixed && { echo "accepted a fullchain whose intermediate was not replaced"; return 1; }
  objinfo_read() { OBJ_CERTS=([c-cert.pem]=AAA [c-fullchain.pem]=AAA,CCC [c-chain.pem]=CCC); OBJ_KEYPUB=([c-privkey.pem]=k1); }
  job_verify_fixed
}
check "R9: the fixed-name objects are read back (a key left behind is caught)" r9_fixed_verify

#######################################################################
echo "== R11: fullchain"
#######################################################################
r11() {
  local conf="${TMP}/r11.conf" rc=0
  mkconf "$conf" <<EOF
[f5:a]
host = 127.0.0.1
[cert:c]
cert = $P/a.pem
key = $P/a.key
chain = $P/a.chain.pem
fullchain = $P/b.full.pem
chain_check = warn
[deploy:d]
f5 = a
cert = c
EOF
  "$PUSH" --config "$conf" --validate >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 1 ]] || { echo "mismatched fullchain accepted (rc=$rc)"; return 1; }
  sed -i "s#b.full.pem#a.full.pem#" "$conf"
  "$PUSH" --config "$conf" --validate >/dev/null 2>&1
}
check "R11: a fullchain that does not match cert+chain is refused; a matching one is accepted" r11

#######################################################################
echo "== R12: overlapping targets"
#######################################################################
r12_conf() {   # r12_conf PROFILE-A PROFILE-B [EXTRA-F5-SECTION]
  local conf="${TMP}/r12.conf"
  mkconf "$conf" <<EOF
[f5:a]
host = 10.0.0.1
[f5:alias]
host = 10.0.0.1
[cert:c]
cert = /etc/x.crt
key = /etc/x.key
[cert:b]
cert = /etc/y.crt
key = /etc/y.key
[deploy:one]
f5 = a
cert = c
profile = $1
[deploy:two]
f5 = ${3:-a}
cert = b
profile = $2
EOF
  "$PUSH" --config "$conf" --list >/dev/null 2>&1
}
r12() {
  local rc
  rc=0; r12_conf shared /Common/shared || rc=$?;           [[ "$rc" == 2 ]] || { echo "bare vs qualified accepted"; return 1; }
  rc=0; r12_conf shared shared:rsa || rc=$?;               [[ "$rc" == 2 ]] || { echo "implicit vs explicit entry accepted"; return 1; }
  rc=0; r12_conf shared shared alias || rc=$?;             [[ "$rc" == 2 ]] || { echo "same device via an alias accepted"; return 1; }
  rc=0; r12_conf shared:rsa shared:ecdsa || rc=$?;         [[ "$rc" == 0 ]] || { echo "disjoint RSA/ECDSA entries refused"; return 1; }
  rc=0; r12_conf one /Other/one || rc=$?;                  [[ "$rc" == 0 ]] || { echo "different partitions refused"; return 1; }
}
check "R12: targets are compared by device, partition and entry" r12

#######################################################################
echo "== R13: manual rollback does not need the new certificate"
#######################################################################
r13() {
  local conf="${TMP}/r13.conf" out rc=0
  mkconf "$conf" <<EOF
[f5:a]
host = 127.0.0.1
port = 1
connect_timeout = 3
lock_dir = ${TMP}/r13locks
[cert:c]
cert = ${TMP}/missing-cert.pem
key = ${TMP}/missing-key.pem
[deploy:d]
f5 = a
cert = c
EOF
  out="$("$PUSH" --config "$conf" --all --rollback --set 20261005-120000 2>&1)" || rc=$?
  echo "rc=$rc"; printf '%s\n' "$out" | tail -3
  [[ "$out" != *'unbound variable'* && "$out" == *'lock on the BIG-IP'* ]]
}
check "R13: --rollback reaches the BIG-IP even when the local certificate files are missing" r13

r13_fetch_all_files() {
  # Found by the BIG-IP suite while testing 2.1.0: ssh inside a while-read loop
  # swallowed the rest of the file list, so only the first file was fetched. The
  # real f5_get is used here, with an ssh stand-in that (like ssh) drains stdin.
  load_push; emu_init
  eval "$(sed -n '/^f5_get() {/,/^}/p' "$PUSH")"      # the real f5_get again
  SSH_OPTS=(-T); F5_USER=root; F5_HOST=bigip           # as f5_load would set them
  mkdir -p "${EMU}/sshbin"
  cat > "${EMU}/sshbin/ssh" <<'EOF'
#!/usr/bin/env bash
cmd="${@: -1}"
cat >/dev/null
eval "$cmd"
EOF
  chmod 755 "${EMU}/sshbin/ssh"
  PATH="${EMU}/sshbin:${PATH}"
  J_TS=20261005-120000; J_BDIR_R="${EMU}/shared/site/${J_TS}"; mkdir -p "$J_BDIR_R"
  local f
  for f in INVENTORY MANIFEST SHA256SUMS cert.1.a key.2.b "restore-${J_TS}.sh"; do echo "$f" > "${J_BDIR_R}/${f}"; done
  fetch_backup_set "${TMP}/r13-fetch" || { echo "$VB_ERR"; return 1; }
  [[ "$(ls "${TMP}/r13-fetch" | wc -l)" == 6 ]] || { ls "${TMP}/r13-fetch"; return 1; }
  # and f5_get itself never reads its caller's stdin
  local rest
  rest="$(printf 'line1
line2
' | { f5_get "${J_BDIR_R}/MANIFEST" "${TMP}/r13-one"; cat; })"
  [[ "$rest" == $'line1
line2' ]] || { echo "f5_get consumed stdin: '$rest'"; return 1; }
}
check "R13: --rollback copies every file of the backup set from the BIG-IP" r13_fetch_all_files

r13_legacy() {
  load_push
  local d="${TMP}/legacy" ts=20260930-162806
  cp -r "${T_DIR}/fixtures/legacy-2.0.0/${ts}" "$d"
  verify_backup_set "$d" "$ts" || { echo "$VB_ERR"; return 1; }
  [[ "$INV_LEGACY" == 1 && ${#INV_BIND[@]} == 2 && ${#INV_OBJ[@]} == 3 ]] || { echo "binds=${#INV_BIND[@]} objs=${#INV_OBJ[@]}"; return 1; }
  [[ "${INV_BIND[1]}" == 'www-clientssl|e1|site-cert-20260901-120000.pem|site-chain-20260901-120000.pem|site-privkey-20260901-120000.pem' ]]
}
check "R13: a backup set written by 2.0.0 can still be read and verified" r13_legacy

#######################################################################
echo "== Additional observations"
#######################################################################
o_log_lines() {
  load_push
  local out
  out="$(err $'first line\n[+] forged success' 2>&1)"
  [[ "$(printf '%s\n' "$out" | sed -n 2p)" == '    | [+] forged success' ]]
}
check "observation: a multi-line message cannot forge a log record" o_log_lines

o_collect() {
  load_push
  J_PREFIX=site; J_TS=20261005-120000; J_PART=Common; J_CERT=site; CERT_HAVE_CHAIN[site]=0; STAGE_DIR=/var/tmp/f5-cert-push.abcdef
  J_CREATED=()
  f5_mut() { printf 'CREATED|cert|/Common/somebody-elses.pem\n'; return 0; }
  job_install_versioned >/dev/null 2>&1 || return 1
  [[ "${J_CREATED[*]}" == 'key:site-privkey-20261005-120000.pem cert:site-cert-20261005-120000.pem' ]] || { echo "${J_CREATED[*]}"; return 1; }
}
check "observation: only the objects this run asked for are ever recorded as created" o_collect

#######################################################################
echo "== Second review (2.1.0, B1-B10)"
#######################################################################
b1_marker() {
  load_push; emu_init; emu_lock A || return 1; J_TS=20261006-120000
  local real; real="$(declare -f f5_sh)"; eval "emu_sh${real#f5_sh}"
  # the real wrapper runs, but its last reply line is lost; the step's own output
  # imitates an end line
  f5_sh() { if [[ "$1" == *'STEP|NOLOCK'* ]]; then emu_sh "$@"; else emu_sh "$@" | sed '$d'; return 124; fi; }
  local rc=0
  f5_mut $'echo "STEPEND|0"\necho "STEPEND|x|0"\nexit 1' >/dev/null || rc=$?
  echo "returned=$rc"
  [[ "$rc" == 1 ]]
}
check "B1: a step's own output cannot pass for its end line; the recorded status (1) is returned" b1_marker

b2_late_start() {
  load_push; emu_init; emu_lock A || return 1; J_TS=20261006-120000
  local real; real="$(declare -f f5_sh)"; eval "emu_sh${real#f5_sh}"
  # the step is dispatched but held back until after the outcome has been read
  f5_sh() { if [[ "$1" == *'STEP|NOLOCK'* ]]; then emu_sh "$@"; else printf '%s' "$1" > "${EMU}/queued.sh"; return 124; fi; }
  local rc=0
  f5_mut 'touch "${EMU}/late-change"' >/dev/null || rc=$?
  [[ "$rc" == "${ST_NOTRUN}" ]] || { echo "rc=$rc"; return 1; }
  emu_sh "$(cat "${EMU}/queued.sh")" >/dev/null 2>&1      # ... and now it arrives
  [[ ! -e "${EMU}/late-change" ]] || { echo "the cancelled step still ran"; return 1; }
}
check "B2: a step reported as not run is cancelled on the BIG-IP and can never start later" b2_late_start

b3_guard() {
  load_push; emu_init; emu_lock A || return 1
  local L="${EMU}/run/f5-cert-push.lock" out
  touch -d '31 minutes ago' "$L/beat"
  # A is in the middle of a fence check (holds the guard) and renews; C, which saw
  # the expired beat, must wait for the guard and then find the lease renewed.
  ( exec 8>>"${EMU}/run/f5-cert-push.guard"; flock 8; command sleep 2; touch "$L/beat" ) &
  command sleep 0.5
  out="$(f5_sh "${R_LOCK}" 30 C 'C')"
  wait
  echo "C: $out"
  [[ "$out" == LOCK\|BUSY* && "$(sed -n 1p "$L/owner")" == A ]]
}
check "B3: lock take-over is serialised with renewal: a lease renewed during the attempt is not taken" b3_guard

b4_bundle() {
  load_push; emu_init
  RV_DIR="${TMP}/b4"; mkdir -p "$RV_DIR"
  cat "$P/a.pem" "$P/a.chain.pem" > "$RV_DIR/bundle.pem"
  emu_obj cert bundle.pem /dev/null
  cat "$P/a.pem" "$P/b.pem" > "${EMU}/fs/files_d/Common_d/certificate_d/:Common:bundle.pem_1001_1"
  INV_OBJ=('fix|cert|bundle.pem|bundle.pem'); INV_BIND=(); INV_ABSENT=(); INV_LEGACY=0
  f5_mut() { return 0; }
  cat > "${EMU}/bin/tmsh" <<'STUB'
#!/usr/bin/env bash
echo "sys file ssl-cert bundle.pem {"; echo "    fingerprint SHA256/00"; echo "}"
STUB
  restore_and_verify >/dev/null 2>&1 && { echo "accepted a bundle whose second certificate differs"; return 1; }
  cat "$P/a.pem" "$P/a.chain.pem" > "${EMU}/fs/files_d/Common_d/certificate_d/:Common:bundle.pem_1001_1"
  restore_and_verify >/dev/null 2>&1 || { echo "refused an identical bundle"; return 1; }
}
check "B4: rollback verification compares every certificate in a bundle" b4_bundle

b4_backup_parse() {
  load_push
  local d="${TMP}/b4b" ts=20261006-120000
  mkdir -p "$d"; cp "$P/a.pem" "$d/bundle.pem"
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'bm90LWEtY2VydGlmaWNhdGU=' '-----END CERTIFICATE-----' >> "$d/bundle.pem"
  printf 'obj|fix|cert|bundle.pem|bundle.pem\n' > "$d/INVENTORY"
  echo metadata > "$d/MANIFEST"; echo 'exit 0' > "$d/restore-$ts.sh"
  ( cd "$d" && sha256sum bundle.pem INVENTORY MANIFEST "restore-$ts.sh" > SHA256SUMS )
  verify_backup_set "$d" "$ts" 'obj|fix|cert|bundle.pem' && return 1
  return 0
}
check "B4: a backup whose second certificate does not parse is refused" b4_backup_parse

b5_store() {
  local base="${TMP}/b5" rc=0
  mkdir -p "$base/in" "$base/store"; chmod 1777 "$base/store"
  printf 'KEEP ME\n' > "$base/victim"; ln -s "$base/victim" "$base/store/.lock"
  "$INSTALL" --config "${TMP}/none.conf" --incoming "$base/in" --store "$base/store" --push-bin "$PUSH" --no-push >/dev/null 2>&1 || rc=$?
  echo "rc=$rc"
  [[ "$rc" == 2 && "$(cat "$base/victim")" == 'KEEP ME' ]] || return 1
  # a private store with a planted .lock link is refused too
  rm -f "$base/store/.lock"; chmod 700 "$base/store"; ln -s "$base/victim" "$base/store/.lock"; rc=0
  "$INSTALL" --config "${TMP}/none.conf" --incoming "$base/in" --store "$base/store" --push-bin "$PUSH" --no-push >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 2 && "$(cat "$base/victim")" == 'KEEP ME' ]]
}
check "B5: a store others can write to, or a .lock that is a link, is refused; nothing is written" b5_store

b6_hardlink() {
  load_install
  local d="${TMP}/b6" stg="${TMP}/b6-copy"
  mkdir -p "$d" "$stg"; chmod 3770 "$d"
  printf 'upload\n' > "$d/cert.pem"; printf 'PRIVATE SENTINEL\n' > "${TMP}/b6-victim"
  cd "$d" || return 1
  timeout() { command rm -f cert.pem; command ln "${TMP}/b6-victim" cert.pem; command timeout "$@"; }
  local rc=0 out
  out="$(copy_upload_files "$stg")" || rc=$?
  echo "rc=$rc $out"
  [[ "$rc" == 1 && "$out" == REJECT* ]] || return 1
  ! cmp -s "${TMP}/b6-victim" "$stg/cert.pem"
}
check "B6: a file swapped for a hard link between the check and the open is refused, not copied" b6_hardlink

b7_legacy_edited() {
  load_push
  local d="${TMP}/b7" ts=20260930-162806
  cp -r "${T_DIR}/fixtures/legacy-2.0.0/${ts}" "$d"
  # a profile change spelled differently from 2.0.0's own lines
  printf '%s\n' "printf '%s\\n' 'modify ltm profile client-ssl victim cert-key-chain modify { e { cert new.pem chain none key new.key } }' | tmsh" >> "$d/restore-${ts}.sh"
  verify_backup_set "$d" "$ts" && { echo "an edited 2.0.0 restore script was accepted"; return 1; }
  echo "$VB_ERR"; [[ "$VB_ERR" == *'not exactly what version 2.0.0 generates'* ]]
}
check "B7: a 2.0.0 restore script that is not exactly what 2.0.0 generated is refused" b7_legacy_edited

b8_signal() {
  local rc=0
  bash -c '
    source <(sed "\$ d" "$PUSH")
    WORK="$(mktemp -d)"
    RES_JOB=(previous); RES_RESULT=(CRITICAL); RES_RC=(5); RES_MSG=(uncertain)
    J_CHANGED=1; JOB_ACTIVE=1; J_AUTOROLL=yes; J_DEP=d; J_F5=f
    job_rollback() { J_CHANGED=0; return 0; }
    job_remove_created() { return 0; }
    remote_lock_release() { return 0; }
    kill -TERM "$$"; sleep 1; exit 99
  ' >/dev/null 2>&1 || rc=$?
  echo "rc=$rc"
  [[ "$rc" == 5 ]]
}
check "B8: after a signal the exit code is the worst of the whole run (an earlier CRITICAL stays 5)" b8_signal

b9_unknown_install() {
  load_push
  J_PREFIX=site; J_TS=20261006-120000; J_PART=Common; J_CERT=c
  CERT_HAVE_CHAIN[c]=0; J_CREATED=(); STAGE_DIR=/var/tmp/f5-cert-push.abcdef
  J_CHANGED=0; J_UNKNOWN=0; J_AUTOROLL=yes; J_DEP=d; J_F5=f; REMOTE_LOCK_KEEP=0
  f5_mut() { return "$ST_UNKNOWN"; }
  job_remove_created() { touch "${TMP}/b9-removed"; return 0; }
  job_unstage() { return 0; }
  lock_release() { echo "keep=$REMOTE_LOCK_KEEP" > "${TMP}/b9-release"; }
  job_install_versioned >/dev/null 2>&1 && return 1
  job_abort 'install failed' >/dev/null 2>&1
  echo "result=$J_RESULT rc=$J_RC $(cat "${TMP}/b9-release")"
  [[ "$J_RESULT" == CRITICAL && "$J_RC" == 5 && "$(cat "${TMP}/b9-release")" == keep=1 && ! -e "${TMP}/b9-removed" ]]
}
check "B9: an install that never reported is CRITICAL, keeps the BIG-IP lock and deletes nothing" b9_unknown_install

b10_local_owner_write() {
  load_push
  local l="${TMP}/b10-lock" rc=0
  mv() { return 1; }
  lock_take "$l" 2>/dev/null || rc=$?
  echo "rc=$rc"
  [[ "$rc" == 1 && ! -e "$l" && ${#HELD_LOCKS[@]} == 0 ]]
}
check "B10: a local lock whose owner cannot be recorded is not taken" b10_local_owner_write

# ---- third review (of 2.1.1): F1-F5 ------------------------------------

f1_unknown_install_keeps_stage() {
  load_push
  local stage=/var/tmp/f5-cert-push.abcdef
  J_PREFIX=site; J_TS=20261006-120000; J_PART=Common; J_CERT=c
  CERT_HAVE_CHAIN[c]=0; J_CREATED=(); STAGE_DIR="$stage"
  J_CHANGED=0; J_UNKNOWN=0; J_AUTOROLL=yes; J_DEP=d; J_F5=f; REMOTE_LOCK_KEEP=0
  f5_mut() { return "$ST_UNKNOWN"; }
  f5_sh() { echo "$*" >> "${TMP}/f1-f5sh"; }       # any removal would come through here
  remote_remove_stage() { touch "${TMP}/f1-removed"; STAGE_DIR=""; }
  lock_release() { echo "keep=$REMOTE_LOCK_KEEP" > "${TMP}/f1-release"; }
  job_install_versioned >/dev/null 2>&1 && return 1
  job_abort 'install failed' >/dev/null 2>&1
  echo "result=$J_RESULT rc=$J_RC $(cat "${TMP}/f1-release") removed=$([[ -e "${TMP}/f1-removed" ]] && echo yes || echo no) STAGE_DIR=${STAGE_DIR}"
  [[ "$J_RESULT" == CRITICAL && "$J_RC" == 5 && "$(cat "${TMP}/f1-release")" == keep=1 \
     && ! -e "${TMP}/f1-removed" && ! -e "${TMP}/f1-f5sh" && -z "$STAGE_DIR" ]] || return 1
  # and an ordinary failure still removes the stage
  STAGE_DIR="$stage"; J_UNKNOWN=0; REMOTE_LOCK_KEEP=0
  job_unstage >/dev/null 2>&1
  [[ -e "${TMP}/f1-removed" && -z "$STAGE_DIR" ]]
}
check "F1: an install that never reported keeps its staging files (it may still be reading them)" f1_unknown_install_keeps_stage

f2_store_planted() {
  local base="${TMP}/f2" rc=0
  mkdir -p "$base/in/site" "$base/store"
  chmod 755 "$base/in"; chmod 700 "$base/store"; chmod 3770 "$base/in/site"
  cp -- "$P/a.pem" "$base/in/site/cert.pem"; cp -- "$P/a.chain.pem" "$base/in/site/chain.pem"
  cp -- "$P/a.key" "$base/in/site/privkey.pem"; : > "$base/in/site/READY"
  printf 'PRESERVE ME\n' > "$base/victim"
  local -a args=(--incoming "$base/in" --store "$base/store" --push-bin "$PUSH" --no-push --allow-older --min-days 0)
  # a .push-pending link left in a (now private) store: refused, nothing written
  ln -s "$base/victim" "$base/store/.push-pending"
  "$INSTALL" "${args[@]}" >"${TMP}/f2.out" 2>&1 || rc=$?
  echo "symlink: rc=$rc $(grep -o 'refusing[^:]*' "${TMP}/f2.out" | head -1)"
  [[ "$rc" == 2 && "$(cat "$base/victim")" == 'PRESERVE ME' && -e "$base/in/site/READY" ]] || return 1
  grep -q -- "$base/store/.push-pending" "${TMP}/f2.out" || return 1
  # a hard link to an outside file: refused
  rm -f "$base/store/.push-pending"; ln "$base/victim" "$base/store/.push-pending"; rc=0
  "$INSTALL" "${args[@]}" >/dev/null 2>&1 || rc=$?
  echo "hard link: rc=$rc"
  [[ "$rc" == 2 && "$(cat "$base/victim")" == 'PRESERVE ME' ]] || return 1
  # a group/other-writable entry deeper in the store: refused
  rm -f "$base/store/.push-pending"; mkdir -p "$base/store/site/releases"; chmod 777 "$base/store/site/releases"; rc=0
  "$INSTALL" "${args[@]}" >/dev/null 2>&1 || rc=$?
  echo "writable entry: rc=$rc"
  [[ "$rc" == 2 ]] || return 1
  # a clean store: installed, and .push-pending is a private regular file
  # (the wrapper's chain check needs OpenSSL 1.1.0+, so not on the BIG-IP itself)
  if [[ "$(openssl version 2>/dev/null)" == *" 1.0."* ]]; then echo "clean install not checked: OpenSSL 1.0"; return 0; fi
  rm -rf "$base/store/site"; rc=0
  "$INSTALL" "${args[@]}" >/dev/null 2>&1 || rc=$?
  echo "clean: rc=$rc pending=$(stat -c '%F %a' "$base/store/.push-pending" 2>&1)"
  [[ "$rc" == 0 && -f "$base/store/.push-pending" && ! -L "$base/store/.push-pending" \
     && "$(stat -c %a "$base/store/.push-pending")" == 600 && -L "$base/store/site/current" ]] || return 1
  # and the store the wrapper made itself passes its own check on the next run
  rc=0; "$INSTALL" "${args[@]}" >/dev/null 2>&1 || rc=$?
  echo "rerun: rc=$rc"; [[ "$rc" == 0 ]]
}
check "F2: anything in the store not made by the wrapper (.push-pending link, hard link, writable entry) is refused" f2_store_planted

f3_unknown_prune() {
  load_push
  J_KEEP=1; J_MODE=atomic; J_PREFIX=site; F5_PART=Common
  F5_BACKUP_ROOT="${TMP}/f3-remote"; F5_BACKUP_LOCAL="${TMP}/f3-none"
  local calls="${TMP}/f3-calls" rc=0
  # the backup prune never reports: the object prune must not be dispatched
  f5_mut() { echo x >> "$calls"; return "$ST_UNKNOWN"; }
  job_prune >/dev/null 2>&1 || rc=$?
  echo "backups: rc=$rc calls=$(wc -l < "$calls")"
  [[ "$rc" == 1 && "$(wc -l < "$calls")" == 1 ]] || return 1
  # the object prune never reports
  rm -f "$calls"; rc=0
  f5_mut() { echo x >> "$calls"; [[ "$(wc -l < "$calls")" == 1 ]] && return 0; return "$ST_UNKNOWN"; }
  job_prune >/dev/null 2>&1 || rc=$?
  echo "objects: rc=$rc"; [[ "$rc" == 1 ]] || return 1
  # an ordinary failure is only a warning
  f5_mut() { return 1; }; rc=0
  job_prune >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 0 ]] || return 1
  # in a deployment: CRITICAL, exit 5, the BIG-IP lock kept
  job_prune() { return 1; }
  job_unstage() { :; }
  lock_release() { echo "keep=$REMOTE_LOCK_KEEP" > "${TMP}/f3-release"; }
  # the end of run_job (after the deployment is verified), as a function of its own
  { echo 'f3_tail() {'; sed -n '/^  J_CHANGED=0; JOB_ACTIVE=0$/,/^  lock_release$/p' "$PUSH"; echo '}'; } > "${TMP}/f3-tail.sh"
  grep -q 'job_prune' "${TMP}/f3-tail.sh" || { echo "could not find the end of run_job"; return 1; }
  J_CERT=c; CERT_END[c]="Dec 1 00:00:00 2026 GMT"; X_SYNC=standalone; J_DEP=d; J_F5=f; J_TS=t; CONFIG_FILE=x
  # shellcheck disable=SC1090
  source "${TMP}/f3-tail.sh"; f3_tail >/dev/null 2>&1
  echo "result=$J_RESULT rc=$J_RC $(cat "${TMP}/f3-release")"
  [[ "$J_RESULT" == CRITICAL && "$J_RC" == 5 && "$(cat "${TMP}/f3-release")" == keep=1 ]]
}
check "F3: a pruning step that never reported keeps the BIG-IP lock and makes the run CRITICAL" f3_unknown_prune

f4_copy_src_one_open() {
  load_push
  local src="${TMP}/f4-src" small="${TMP}/f4-small" big="${TMP}/f4-big" dst="${TMP}/f4-dst" rc=0
  printf 'small\n' > "$small"; head -c 1048577 /dev/zero > "$big"
  ln -s "$small" "$src"
  # swap the link after the first look at the file (the old code then opened it again)
  wc() { command wc "$@"; command rm -f -- "$src"; command ln -s "$big" "$src"; }
  copy_src "$src" "$dst" || rc=$?
  local size; size="$(command wc -c < "$dst" 2>/dev/null || echo none)"
  echo "rc=$rc size=$size"
  # either the small file was copied, or the copy was refused; never more than 1 MiB
  [[ ( "$rc" == 0 && "$size" == 6 ) || ( "$rc" == 1 && ! -e "$dst" ) ]] || return 1
  # a file over 1 MiB opened directly is refused and leaves nothing behind
  unset -f wc; rc=0
  copy_src "$big" "$dst" || rc=$?
  [[ "$rc" == 1 && ! -e "$dst" ]] || return 1
  # and an ordinary file is copied as it is
  rc=0; copy_src "$small" "$dst" || rc=$?
  [[ "$rc" == 0 && "$(cat "$dst")" == small ]]
}
check "F4: copy_src opens the source once: a file swapped after the size check cannot get past the 1 MiB limit" f4_copy_src_one_open

f5_trust_path_named() {
  load_install
  local base="${TMP}/f5-open" rc=0
  mkdir -p "$base/incoming"; chmod 777 "$base"
  trusted_tree "$base/incoming" || rc=$?
  echo "rc=$rc TRUST_BAD=$TRUST_BAD"
  [[ "$rc" == 1 && "$TRUST_BAD" == "$base" ]] || return 1
  # and the wrapper's refusal names it
  local out; rc=0
  out="$("$INSTALL" --incoming "$base/incoming" --store "${TMP}/f5-store" --push-bin "$PUSH" --no-push 2>&1)" || rc=$?
  echo "$out" | head -2
  [[ "$rc" == 2 && "$out" == *"${base} can be changed"* ]]
}
check "F5: a refused upload or store directory names the directory that is unsafe" f5_trust_path_named

# ---- 2.2.0: config-sync and discovery (no BIG-IP needed) ----------------------
echo "== 2.2.0: config-sync"

PROBE_PAIR='SELF|f5a.example
DG|Sync-Failover|sync-failover|disabled|f5a.example,f5b.example
DG|device_trust_group|sync-only|enabled|f5a.example,f5b.example
DG|gtm|sync-only|disabled|f5a.example
DGSTATUS|Sync-Failover|In Sync
DGCID|Sync-Failover:f5a.example|/Common/f5a.example|2026-Oct-07_22:39:51
DGCID|Sync-Failover:f5b.example|/Common/f5a.example|2026-Oct-07_22:39:51'

y1_select() {
  load_push
  J_DEP=d; J_F5=f
  parse_sync_lines "$PROBE_PAIR"
  sync_select || return 1
  echo "group=$J_SYNC_G peers=$(sync_peers)"
  [[ "$J_SYNC_G" == Sync-Failover && "$(sync_peers)" == f5b.example ]] || return 1
  CFG[deploy:d|sync]=no; sync_select; [[ -z "$J_SYNC_G" ]] || return 1; unset 'CFG[deploy:d|sync]'
  CFG[f5:f|sync_group]=nosuch; sync_select >/dev/null 2>&1 && return 1; unset 'CFG[f5:f|sync_group]'
  # standalone: no group with another member
  parse_sync_lines 'SELF|solo.example
DG|gtm|sync-only|disabled|solo.example'
  sync_select && [[ -z "$J_SYNC_G" ]] || return 1
  # two sync-failover groups: the operator must choose
  parse_sync_lines "$PROBE_PAIR
DG|Other|sync-failover|disabled|f5a.example,f5c.example"
  sync_select >/dev/null 2>&1 && return 1
  CFG[f5:f|sync_group]=Other; sync_select && [[ "$J_SYNC_G" == Other ]]
}
check "sync: the device group is the one sync-failover group shared with another unit; sync = no and sync_group are honoured" y1_select

y2_precheck() {
  load_push
  J_DEP=d; J_F5=f
  parse_sync_lines "$PROBE_PAIR"
  sync_select || return 1
  # the check reads the group afresh (R_SYNCSTATE), not the probe's earlier answer
  f5_sh() { printf '%s
' "${PROBE_PAIR/DGSTATUS|Sync-Failover|In Sync/DGSTATUS|Sync-Failover|Changes Pending}" | grep -E '^DG(STATUS|CID)'; }
  sync_precheck >/dev/null 2>&1 && return 1
  echo "$J_MSG"
  [[ "$J_MSG" == *"'Changes Pending', not In Sync"* && "$J_SYNC_PRE" == 0 ]] || return 1
  f5_sh() { printf '%s
' "$PROBE_PAIR" | grep -E '^DG(STATUS|CID)'; }
  sync_precheck && [[ "$J_SYNC_PRE" == 1 ]]
}
check "sync: a device group that is not In Sync is refused before any change" y2_precheck

y3_job_sync() {
  load_push
  J_DEP=d; J_F5=f; CFG[defaults|sync_timeout]=2
  parse_sync_lines "$PROBE_PAIR"; sync_select || return 1
  J_SYNC_BASE='/Common/f5a.example|T1'     # recorded by sync_precheck before the change
  sleep() { :; }
  local n="${TMP}/y3.n"; echo 0 > "$n"
  f5_mut() { echo "SYNC|STARTED"; return 0; }
  # pending twice, then In Sync with matching commits
  f5_sh() {
    local c; c=$(( $(cat "$n") + 1 )); echo "$c" > "$n"
    if (( c < 3 )); then printf '%s\n' 'DGSTATUS|Sync-Failover|Changes Pending' 'DGCID|Sync-Failover:f5a.example|/Common/f5a.example|T2' 'DGCID|Sync-Failover:f5b.example|/Common/f5a.example|T1'
    else printf '%s\n' 'DGSTATUS|Sync-Failover|In Sync' 'DGCID|Sync-Failover:f5a.example|/Common/f5a.example|T2' 'DGCID|Sync-Failover:f5b.example|/Common/f5a.example|T2'; fi
  }
  job_sync always >/dev/null 2>&1 || { echo "sync not confirmed: $SYNC_ERR"; return 1; }
  # "In Sync" with different commits is not accepted (a stale status)
  f5_sh() { printf '%s\n' 'DGSTATUS|Sync-Failover|In Sync' 'DGCID|Sync-Failover:f5a.example|/Common/f5a.example|T2' 'DGCID|Sync-Failover:f5b.example|/Common/f5a.example|T1'; }
  job_sync always >/dev/null 2>&1 && return 1
  echo "$SYNC_ERR"; [[ "$SYNC_ERR" == *"did not report In Sync"* ]] || return 1
  # config-sync itself fails
  f5_mut() { echo "FAIL|01070734:3: Configuration error"; return 1; }
  job_sync always >/dev/null 2>&1 && return 1
  echo "$SYNC_ERR"; [[ "$SYNC_ERR" == *"01070734:3: Configuration error"* ]]
}
check "sync: success needs In Sync AND matching commits on every member; a timeout or a config-sync error is reported" y3_job_sync

y4_peer_job() {
  load_push
  J_DEP=d; J_F5=f2; X_SELF=f5b.example; DRY_RUN=0; PEER_PASS=0
  job_select_targets() { return 0; }; job_objinfo() { return 0; }
  job_is_current() { return 0; }
  peer_job >/dev/null 2>&1; [[ "$J_RESULT" == DEFER ]] || { echo "first pass: $J_RESULT"; return 1; }
  PEER_PASS=1; J_RC=0
  peer_job >/dev/null 2>&1; [[ "$J_RESULT" == STANDBY && "$J_RC" == 1 ]] || { echo "no active: $J_RESULT"; return 1; }
  PEER_DONE[d|f5b.example]="synced|f5a"; J_RC=0
  peer_job >/dev/null 2>&1; [[ "$J_RESULT" == IN_SYNC && "$J_RC" == 0 ]] || { echo "synced: $J_RESULT"; return 1; }
  job_is_current() { return 1; }
  peer_job >/dev/null 2>&1; [[ "$J_RESULT" == NOT_SYNCED && "$J_RC" == 1 ]] || { echo "not current: $J_RESULT"; return 1; }
  PEER_DONE[d|f5b.example]="failed|f5a"; J_RC=0
  peer_job >/dev/null 2>&1; [[ "$J_RESULT" == SKIPPED && "$J_RC" == 0 ]]
}
check "sync: a standby is checked only after its active unit; IN_SYNC, NOT_SYNCED, SKIPPED or STANDBY as the case may be" y4_peer_job

y5_order() {
  load_push
  JOBS=("d|b" "d|a")
  run_job() { echo "$2" >> "${TMP}/y5.order"
    if [[ "$2" == b && "$PEER_PASS" == 0 ]]; then J_RESULT=DEFER; else J_RESULT=UPDATED; fi; }
  f5_close() { :; }
  run_jobs >/dev/null 2>&1
  echo "order=$(paste -sd, "${TMP}/y5.order") results=${RES_JOB[*]}"
  [[ "$(paste -sd, "${TMP}/y5.order")" == b,a,b && "${RES_JOB[*]}" == "d@a d@b" ]]
}
check "sync: a standby listed first is run again after the active unit, and recorded once" y5_order

y6_discovery_helpers() {
  load_push
  [[ "$(dest_hostport Common/10.1.10.10:https)" == 10.1.10.10:443 ]] || return 1
  [[ "$(dest_hostport /P/10.0.0.5%2:8443)" == 10.0.0.5:8443 ]] || return 1
  [[ "$(dest_hostport Common/2001:db8::1.443)" == '[2001:db8::1]:443' ]] || return 1
  [[ -z "$(dest_hostport Common/0.0.0.0:any)" ]] || return 1
  [[ "$(draft_name /Common/www-example)" == www-example ]] || return 1
  [[ "$(draft_name '/Part/my odd')" == my-odd ]]
}
check "discovery: virtual server destinations become verify addresses; profile names become section names" y6_discovery_helpers

# ---- fourth review (of 2.2.0): G1-G7 ----------------------------------------
echo "== Fourth review (2.2.0, G1-G7)"

G_PAIR_OLD='SELF|unit-a
DG|ha-group|sync-failover|disabled|unit-a,unit-b
DGSTATUS|ha-group|In Sync
DGCID|ha-group:unit-a|unit-a|OLD
DGCID|ha-group:unit-b|unit-a|OLD'

g1_precheck_commits() {
  load_push
  J_DEP=site; J_F5=a
  parse_sync_lines "$G_PAIR_OLD"; sync_select || return 1
  # the fresh read says In Sync, but the members' commits differ
  f5_sh() { printf '%s\n' 'DGSTATUS|ha-group|In Sync' 'DGCID|ha-group:unit-a|unit-a|NEW' 'DGCID|ha-group:unit-b|unit-a|OLD'; }
  sync_precheck >/dev/null 2>&1 && { echo "accepted divergent commits"; return 1; }
  echo "$J_MSG" | head -c 160; echo
  [[ "$J_SYNC_PRE" == 0 && "$J_MSG" == *"different last commits"* ]] || return 1
  # consistent: accepted, and this unit's commit is remembered
  f5_sh() { printf '%s\n' 'DGSTATUS|ha-group|In Sync' 'DGCID|ha-group:unit-a|unit-a|OLD' 'DGCID|ha-group:unit-b|unit-a|OLD'; }
  sync_precheck && [[ "$J_SYNC_PRE" == 1 && "$J_SYNC_BASE" == 'unit-a|OLD' ]]
}
check "G1: the pre-change check needs In Sync AND the same commit on every member, read fresh" g1_precheck_commits

g2_old_snapshot() {
  load_push
  J_DEP=site; J_F5=a; CFG[defaults|sync_timeout]=2
  parse_sync_lines "$G_PAIR_OLD"; sync_select || return 1
  f5_sh() { printf '%s\n' 'DGSTATUS|ha-group|In Sync' 'DGCID|ha-group:unit-a|unit-a|OLD' 'DGCID|ha-group:unit-b|unit-a|OLD'; }
  sync_precheck >/dev/null 2>&1 || return 1
  f5_mut() { echo 'SYNC|STARTED'; return 0; }
  sleep() { SECONDS=$((SECONDS + 3)); }
  local rc=0
  job_sync always >/dev/null 2>&1 || rc=$?
  echo "old snapshot: rc=$rc"
  [[ "$rc" == 1 ]] || return 1
  # with no recorded commit at all, success is never claimed
  local base="$J_SYNC_BASE"; J_SYNC_BASE=""; rc=0
  job_sync always >/dev/null 2>&1 || rc=$?
  echo "no baseline: rc=$rc"; J_SYNC_BASE="$base"
  [[ "$rc" == 1 ]] || return 1
  # the new commit on every member: accepted
  f5_sh() { printf '%s\n' 'DGSTATUS|ha-group|In Sync' 'DGCID|ha-group:unit-a|unit-a|NEW' 'DGCID|ha-group:unit-b|unit-a|NEW'; }
  job_sync always >/dev/null 2>&1
}
check "G2: after a sync, the pre-change commit is never accepted as proof; only the new commit on every member" g2_old_snapshot

g3_unknown_sync() {
  load_push
  J_DEP=site; J_F5=a; CFG[defaults|sync_timeout]=1
  parse_sync_lines "$G_PAIR_OLD"; sync_select || return 1
  f5_sh() { printf '%s\n' 'DGSTATUS|ha-group|In Sync' 'DGCID|ha-group:unit-a|unit-a|OLD' 'DGCID|ha-group:unit-b|unit-a|OLD'; }
  sync_precheck >/dev/null 2>&1 || return 1
  f5_mut() { return "$ST_UNKNOWN"; }
  f5_sh() { printf '%s\n' 'DGSTATUS|ha-group|Changes Pending' 'DGCID|ha-group:unit-a|unit-a|NEW' 'DGCID|ha-group:unit-b|unit-a|OLD'; }
  sleep() { SECONDS=$((SECONDS + 3)); }
  local rc=0
  job_sync always >/dev/null 2>&1 || rc=$?
  echo "job_sync rc=$rc"
  [[ "$rc" == 2 ]] || return 1
  # in a deployment: CRITICAL, exit 5, the BIG-IP lock kept
  job_unstage() { :; }; job_prune() { return 0; }
  lock_release() { echo "keep=$REMOTE_LOCK_KEEP" > "${TMP}/g3-release"; }
  { echo 'g3_tail() {'; sed -n '/^  J_CHANGED=0; JOB_ACTIVE=0$/,/^  lock_release$/p' "$PUSH"; echo '}'; } > "${TMP}/g3-tail.sh"
  grep -q 'job_sync always' "${TMP}/g3-tail.sh" || { echo "could not find the end of run_job"; return 1; }
  J_CERT=c; CERT_END[c]="Dec 1 00:00:00 2026 GMT"; X_SYNC=high-availability; J_TS=t; CONFIG_FILE=x
  # shellcheck disable=SC1090
  source "${TMP}/g3-tail.sh"; g3_tail >/dev/null 2>&1
  echo "result=$J_RESULT rc=$J_RC $(cat "${TMP}/g3-release")"
  [[ "$J_RESULT" == CRITICAL && "$J_RC" == 5 && "$(cat "${TMP}/g3-release")" == keep=1 ]]
}
check "G3: a config-sync that never reported, and never showed the new commit, is CRITICAL and keeps the BIG-IP lock" g3_unknown_sync

g_seed() {
  printf '%s\n' '[f5:box]' 'host = 192.0.2.10' > "$1"
  CONFIG_FILE="$1"; J_PART=Common; F5S=(box); DEPLOYS=(); SECT_SEEN=([f5:box]=1)
  D_PAIR[box]='standalone|box'; D_SELF[box]=unit-a; D_FO[box]=active
  D_ROWS=('box|clientssl|rsa|site-cert.pem|site-chain.pem|site-key.pem')
  D_NENT[box\|clientssl]=1
  D_CERTS=('box|site-cert.pem|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|2030-01-01|example.test')
  D_VS=('box|clientssl|vs-one|192.0.2.20:443')
}

g4_write_race() {
  load_push
  local draft="${TMP}/g4-draft.conf" victim="${TMP}/g4-victim"
  printf 'PRESERVE THIS FILE\n' > "$victim"
  g_seed "${TMP}/g4-base.conf"
  WRITE_CONFIG="$draft"; SEL_F5=()
  discover_one() { ln -s "$victim" "$WRITE_CONFIG"; return 0; }   # planted after the early check
  local rc=0
  action_discover >/dev/null 2>&1 || rc=$?
  echo "rc=$rc victim=$(head -1 "$victim")"
  [[ "$rc" != 0 && "$(cat "$victim")" == 'PRESERVE THIS FILE' && -L "$draft" ]] || return 1
  [[ -z "$(ls -A "$TMP" | grep '^\.f5-cert-push-draft')" ]] || { echo "temporary file left"; return 1; }
  # a clean name: written, mode 0600
  rm -f "$draft"; unset -f discover_one; discover_one() { return 0; }
  g_seed "${TMP}/g4-base.conf"; rc=0
  action_discover >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 0 && -f "$draft" && ! -L "$draft" && "$(stat -c %a "$draft")" == 600 ]]
}
check "G4: --write-config never writes through, or over, anything at its name (even one planted during discovery)" g4_write_race

g5_entry_coverage() {
  load_push
  local draft="${TMP}/g5-draft.conf"
  g_seed "${TMP}/g5-base.conf"
  DEPLOYS=(existing); SECT_SEEN=([f5:box]=1 [cert:old]=1 [deploy:existing]=1)
  CFG[deploy:existing\|f5]=box; CFG[deploy:existing\|cert]=old; CFG[deploy:existing\|profile]='clientssl:rsa'
  D_ROWS=('box|clientssl|rsa|site-cert.pem|none|site-key.pem' 'box|clientssl|ecdsa|other-cert.pem|none|other-key.pem')
  D_NENT[box\|clientssl]=2
  D_CERTS+=('box|other-cert.pem|BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB|2030-01-01|other.test')
  write_draft_config "$draft" box >/dev/null 2>&1 || return 1
  sed -n '/^# Suggested by/,$p' "$draft" | grep '^profile'
  sed -n '/^# Suggested by/,$p' "$draft" | grep -q '^profile = clientssl:ecdsa$' || return 1
  ! sed -n '/^# Suggested by/,$p' "$draft" | grep -q '^profile = clientssl:rsa$'
}
check "G5: a deployment for one entry of a profile does not hide the profile's other entries from the draft" g5_entry_coverage

g6_cn_sni() {
  load_push
  local draft="${TMP}/g6-draft.conf" rc=0
  g_seed "${TMP}/g6-base.conf"
  D_CERTS=('box|site-cert.pem|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|2030-01-01|Example Certificate')
  write_draft_config "$draft" box >/dev/null 2>&1 || return 1
  grep '^verify' "$draft"
  grep -q '^verify  = 192\.0\.2\.20:443$' "$draft" || return 1
  "$PUSH" --config "$draft" --list >/dev/null 2>&1 || rc=$?
  echo "--list rc=$rc"; [[ "$rc" == 0 ]]
}
check "G6: a CN that is not a host name is not used as the SNI name; the draft stays valid" g6_cn_sni

g7_docs() {
  local root; root="$(cd "${T_DIR}/.." && pwd)"
  ! grep -q 'It does not synchronise an HA pair' "$root/README.md" && ! grep -q 'HA synchronisation is manual' "$root/docs/OPERATIONS.md"
}
check "G7: the documentation no longer says HA sync is manual" g7_docs

# ---- found in the 2.2.1 CLI walk-through (H1-H3) ------------------------------
echo "== CLI walk-through (2.2.1, H1-H3)"

h_discover_fixture() {
  load_push
  f5_load() { F5_USER=root; F5_HOST=192.0.2.1; F5_PART=Common; }
  f5_close() { :; }
  f5_sh() {
    case "$1" in
      *'self-device'*) printf '%s\n' 'VERSION|17.1.3.4' 'FAILOVER|active' 'SELF|unit-a' ;;
      *) printf '%s\n' \
          'DP|/Common/site-ssl|site|/Common/site.crt|/Common/ca.crt|/Common/site.key|false' \
          'DP|/Common/gui-ssl|lothortech-wildcard-privkey_lothortech-wildcard-cert-20260821-151651_0|/Common/gui.crt|none|/Common/gui.key|false' \
          'VS|/Common/vs1|Common/10.1.10.81:https|/Common/site-ssl,/Common/tcp' \
          'CERT|/Common/site.crt|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|1900000000|site.example' \
          'CERT|/Common/gui.crt|BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB|1900000000|gui.example' \
          'CERT|/Common/ca.crt|CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC|1900000000|Issuing CA' \
          'CERT|/Common/spare.crt|DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD|1900000000|spare.example' \
          'CERT|/Common/site-cert-20260101-120000.pem|EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE|1900000000|site.example' \
          'CERT|/Common/default.crt|FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF|1900000000|localhost' ;;
    esac
  }
}

h1_long_entry() {
  h_discover_fixture
  local out; out="$(discover_one box 2>&1)"
  printf '%s\n' "$out" | grep -E 'profile|skipped'
  [[ "$out" == *"profile gui-ssl"* && "$out" != *"unexpected characters"* ]]
}
check "H1: discovery lists a profile entry with a long (web-UI generated) name instead of skipping it" h1_long_entry

h2_unused_certs() {
  h_discover_fixture
  local out; out="$(discover_one box 2>&1)"
  printf '%s\n' "$out" | sed -n '/not used by any/,$p'
  [[ "$out" == *"certificates not used by any client-ssl or server-ssl profile"* && "$out" == *"spare.crt"*"CN spare.example"* ]] || return 1
  # in use (as certificate or chain), system certificates and kept versions are not listed as unused
  local unused; unused="$(printf '%s\n' "$out" | sed -n '/not used by any/,/older certificate/p')"
  [[ "$unused" != *"site.crt "* && "$unused" != *"ca.crt"* && "$unused" != *"default.crt"* ]] || return 1
  [[ "$out" == *"1 older certificate version(s) kept"* ]]
}
check "H2: discovery lists the certificates that no profile uses (system certificates and kept versions aside)" h2_unused_certs

h3_probe_keytype() {
  load_push
  CERT_ALGO[r]=rsaEncryption; CERT_ALGO[e]=id-ecPublicKey; CERT_ALGO[x]=ED25519
  [[ "$(cert_keytype r)" == rsa && "$(cert_keytype e)" == ec && -z "$(cert_keytype x)" ]] || return 1
  # the probe asks for the deployed key type first, and falls back to a plain handshake
  local s="$R_ENDPOINT"
  [[ "$s" == *'-cipher aECDSA -sigalgs ECDSA+SHA256'* && "$s" == *'for opts in "$o1" "$o2" ""'* ]] || return 1
  # and the job passes the key type to it
  declare -f job_verify_endpoints | grep -q 'R_ENDPOINT}" "$host" "$port" "$sni" "$(cert_keytype "$J_CERT")"'
}
check "H3: the endpoint check asks for the deployed key type (RSA or ECDSA) on a profile serving both" h3_probe_keytype

h4_validate_disabled() {
  local d="${TMP}/h4" rc=0 out
  mkdir -p "$d"
  mkconf "$d/c.conf" <<EOF
[defaults]
backup_dir_local = ${d}/b
[f5:a]
host = 192.0.2.1
[cert:good]
cert = ${P}/a.pem
key = ${P}/a.key
chain = ${P}/a.chain.pem
[cert:placeholder]
cert = /path/to/certs/x/cert.pem
key = /path/to/certs/x/privkey.pem
[deploy:on]
f5 = a
cert = good
profile = p1
[deploy:off]
enabled = no
f5 = a
cert = placeholder
profile = p2
EOF
  out="$("$PUSH" --config "$d/c.conf" --validate 2>&1)" || rc=$?
  printf '%s\n' "$out" | tail -3
  [[ "$rc" == 0 && "$out" == *"not checked: certificate 'placeholder' is used only by disabled"* ]] || return 1
  # enabling it makes validation check (and refuse) it
  sed -i 's/^enabled = no$/enabled = yes/' "$d/c.conf"; rc=0
  "$PUSH" --config "$d/c.conf" --validate >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 1 ]]
}
check "H4: --validate skips a certificate used only by disabled deployments (a draft placeholder), and says so" h4_validate_disabled

#######################################################################
echo "== 2.4.0: server-ssl profiles, discovery, --rename-profile"
#######################################################################
i1_server_targets() {
  load_push
  F5_PART=Common; J_PART=Common; J_PREFIX=site; J_PROF=(); J_SPROF=(srv-ok)
  f5_sh() { printf '%s\n' 'VERSION|17.5.1.3' 'SPROFILE|srv-ok|OK|/Common/old.crt|none|/Common/old.key|none'; }
  job_probe && job_select_targets || return 1
  echo "targets: ${J_STARGETS[*]}"
  [[ "${J_STARGETS[*]}" == 'srv-ok|old.crt|none|old.key' && ${#J_TARGETS[@]} == 0 ]] || return 1
  J_SPROF=(srv-none)
  f5_sh() { printf '%s\n' 'SPROFILE|srv-none|OK|none|none|none|none'; }
  job_probe; job_select_targets >/dev/null 2>&1 && { echo "accepted a profile without a certificate"; return 1; }
  [[ "$J_MSG" == *"no certificate and key of its own"* ]] || return 1
  J_SPROF=(srv-pp)
  f5_sh() { printf '%s\n' 'SPROFILE|srv-pp|OK|a.crt|none|a.key|$M$xx$yy'; }
  job_probe; job_select_targets >/dev/null 2>&1 && { echo "accepted a passphrase"; return 1; }
  [[ "$J_MSG" == *"passphrase"* ]] || return 1
  J_SPROF=(gone)
  f5_sh() { printf '%s\n' 'SPROFILE|gone|MISSING'; }
  job_probe; job_select_targets >/dev/null 2>&1 && return 1
  [[ "$J_MSG" == *"server-ssl profile 'gone' does not exist"* ]] || return 1
  # a hostile name read back is refused
  J_SPROF=(srv-ok)
  f5_sh() { printf '%s\n' 'SPROFILE|srv-ok|OK|a;reboot|none|a.key|none'; }
  job_probe >/dev/null 2>&1 && return 1
  return 0
}
check "2.4.0: server-ssl targets: read and selected; no certificate, a passphrase, a missing profile or a hostile name refused" i1_server_targets

i2_backup_server() {
  backup_fixture
  J_STARGETS=('srv|old-cert.pem|none|old-key.pem')
  job_backup >/dev/null 2>&1 || { cat "${WORK}/ssh.err"; return 1; }
  grep -q '^sbind|srv|old-cert.pem|none|old-key.pem$' "$J_BDIR_L/INVENTORY" || return 1
  # the shared objects are backed up once
  [[ "$(grep -c '^obj|keep|key|old-key.pem|' "$J_BDIR_L/INVENTORY")" == 1 ]] || return 1
  local rs="${J_BDIR_R}/restore-${J_TS}.sh" rc=0
  cat > "$EMU/bin/tmsh" <<'EOF'
#!/usr/bin/env bash
if (( $# == 0 )); then cat >> "${EMU}/tmsh.stdin"; exit 0; fi
printf '%s\n' "$*" >> "${EMU}/tmsh.log"
[[ "$1 $2" == "-q list" ]] && { echo "sys file x {"; exit 0; }
exit 0
EOF
  PATH="${EMU}/bin:${PATH}" bash "$rs" >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 0 ]] || return 1
  grep -q 'modify ltm profile server-ssl srv cert old-cert.pem chain none key old-key.pem' "${EMU}/tmsh.stdin" \
    && grep -q 'modify ltm profile client-ssl profile cert-key-chain modify' "${EMU}/tmsh.stdin" \
    && [[ "$(grep -c 'create cli transaction' "${EMU}/tmsh.stdin")" == 1 ]]
}
check "2.4.0: a server-ssl profile is backed up, and restored in the same transaction as the client-ssl entries" i2_backup_server

i3_txn_server() {
  load_push; emu_init
  local out rc=0
  out="$(printf '%s\n' "$R_LIB" "$R_TXN" | PATH="${EMU}/bin:${PATH}" bash -s -- bind:p:e:c:none:k sbind:/Common/s:c:ch:k)" || rc=$?
  cat "${EMU}/tmsh.stdin"
  [[ "$rc" == 0 && "$out" == *'TXN|OK'* ]] || return 1
  grep -qx 'modify ltm profile server-ssl /Common/s cert c chain ch key k' "${EMU}/tmsh.stdin" \
    && grep -qx 'modify ltm profile client-ssl p cert-key-chain modify { e { cert c chain none key k } }' "${EMU}/tmsh.stdin" \
    && [[ "$(head -1 "${EMU}/tmsh.stdin")" == 'create cli transaction' && "$(tail -1 "${EMU}/tmsh.stdin")" == 'submit cli transaction' ]]
}
check "2.4.0: client-ssl entries and server-ssl profiles are switched in ONE transaction" i3_txn_server

i4_inventory_sbind() {
  load_push
  local d="${TMP}/i4"; mkdir -p "$d"
  printf 'sbind|srv|c.pem|none|k.pem\n' > "$d/INVENTORY"
  parse_inventory "$d" 20260101-000000 && [[ "${INV_SBIND[*]}" == 'srv|c.pem|none|k.pem' ]] || return 1
  local bad
  for bad in 'sbind|srv|c.pem|none' 'sbind|srv;x|c.pem|none|k.pem' 'sbind|srv|c.pem|none|k.pem|extra' 'sbind|srv|$(x)|none|k.pem'; do
    printf '%s\n' "$bad" > "$d/INVENTORY"
    parse_inventory "$d" 20260101-000000 && { echo "accepted: $bad"; return 1; }
  done
  return 0
}
check "2.4.0: a backup inventory's server-ssl lines are strictly parsed" i4_inventory_sbind

i5_check_server_bindings() {
  load_push
  F5_PART=Common
  f5_sh() { printf '%s\n' 'PROFILE|p|OK|false' 'ENTRY|p|e|c1|none|k1|none' 'SPROFILE|s|OK|c1|none|k1|none'; }
  check_bindings 'p|e|c1|none|k1' '=srv|s|c1|none|k1' >/dev/null 2>&1 || { echo "a matching pair was refused"; return 1; }
  check_bindings 'p|e|c1|none|k1' '=srv|s|c2|none|k1' >/dev/null 2>&1 && { echo "a server-ssl mismatch was accepted"; return 1; }
  f5_sh() { printf '%s\n' 'PROFILE|p|OK|false' 'ENTRY|p|e|c1|none|k1|none' 'SPROFILE|s|MISSING'; }
  check_bindings '=srv|s|c1|none|k1' >/dev/null 2>&1 && { echo "a missing server-ssl profile was accepted"; return 1; }
  return 0
}
check "2.4.0: the bindings check covers server-ssl profiles (match, mismatch, missing)" i5_check_server_bindings

i6_sync_status_forms() {
  load_push
  local s="${TMP}/i6"; mkdir -p "$s"
  cat > "$s/tmsh" <<'EOF'
#!/usr/bin/env bash
# field-fmt: nothing usable (as reported on 17.5); the plain listing has the groups
case "$*" in
  *"sync-status field-fmt"*) printf '%s\n' 'cm sync-status {' '    color green' '}' ;;
  *"show cm sync-status"*) printf '%s\n' 'CM::Sync Status' 'Status    In Sync' 'Details   unit-a: connected (for 99 seconds)' \
       '          Sync-Failover (In Sync): All devices in the device group are in sync' \
       '          device_trust_group (In Sync): All devices in the device group are in sync' ;;
esac
exit 0
EOF
  chmod 755 "$s/tmsh"
  local out
  out="$(printf '%s\n' "$R_SYNCSTATE" | PATH="$s:$PATH" bash -s)"
  echo "$out"
  [[ "$out" == *'DGSTATUS|Sync-Failover|In Sync'* && "$out" == *'DGSTATUS|device_trust_group|In Sync'* && "$out" != *'unit-a'* ]] || return 1
  # the field-fmt form, quoted
  cat > "$s/tmsh" <<'EOF'
#!/usr/bin/env bash
case "$*" in *"sync-status field-fmt"*) printf '%s\n' '    details.0.details "Sync-Failover (Changes Pending): There is a possible change conflict"' ;; esac
exit 0
EOF
  out="$(printf '%s\n' "$R_SYNCSTATE" | PATH="$s:$PATH" bash -s)"
  echo "$out"
  [[ "$out" == *'DGSTATUS|Sync-Failover|Changes Pending'* ]]
}
check "2.4.0: device-group status is read from a quoted field-fmt value, or from the plain listing" i6_sync_status_forms

i7_discovery_server() {
  h_discover_fixture
  CONFIG_FILE="${TMP}/i7.conf"; printf '[f5:box]\nhost = 192.0.2.1\n' > "$CONFIG_FILE"
  f5_sh() {
    case "$1" in
      *'self-device'*) printf '%s\n' 'VERSION|17.5.1.3' 'FAILOVER|active' 'SELF|unit-a' ;;
      *) printf '%s\n' \
          'DP|/Common/Site-SSL-2023|e1|/Common/site_2023.crt|/Common/ca.crt|/Common/site.key|false' \
          'DS|/Common/site-serverssl|/Common/site_2023.crt|none|/Common/site.key' \
          'DS|/Common/serverssl|none|none|none' \
          'DS|/Common/other-serverssl|/Common/copy-of-site.crt|none|/Common/site.key' \
          'VS|/Common/vs1|Common/10.1.10.81:https|/Common/Site-SSL-2023,/Common/site-serverssl' \
          'VS|/Common/vs2|Common/10.1.10.82:https|/Common/Site-SSL-2023' \
          'VS|/Common/vs3|Common/10.1.10.83:https|/Common/Site-SSL-2023' \
          'VS|/Common/vs4|Common/10.1.10.84:https|/Common/Site-SSL-2023' \
          'CERT|/Common/site_2023.crt|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|1900000000|*.site.example' \
          'CERT|/Common/copy-of-site.crt|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|1900000000|*.site.example' \
          'CERT|/Common/ca.crt|CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC|1900000000|Issuing CA' ;;
    esac
  }
  local out d="${TMP}/i7"; mkdir -p "$d"
  discover_one box > "$d/out" 2>&1      # not in $(...): it fills the D_* arrays the draft needs
  out="$(cat "$d/out")"
  printf '%s\n' "$out" | grep -E 'profile|server-ssl'
  [[ "$out" == *"server-ssl profile site-serverssl"* && "$out" == *"1 server-ssl profile(s) present no certificate"* ]] || return 1
  local unused; unused="$(printf '%s\n' "$out" | sed -n '/not used by any/,$p')"
  [[ "$unused" != *copy-of-site* ]] || { echo "a certificate used by a server-ssl profile is listed as unused"; return 1; }
  write_draft_config "$d/draft.conf" box >/dev/null 2>&1 || return 1
  cat "$d/draft.conf"
  # one certificate section (by fingerprint), named after the profile; both server-ssl profiles in it
  [[ "$(grep -c '^\[cert:' "$d/draft.conf")" == 1 && "$(grep -c '^\[deploy:' "$d/draft.conf")" == 1 ]] || return 1
  grep -qx '\[cert:Site-SSL-2023\]' "$d/draft.conf" && grep -qx 'object_prefix = Site-SSL-2023' "$d/draft.conf" || return 1
  grep -qx 'server_profile = site-serverssl' "$d/draft.conf" && grep -qx 'server_profile = other-serverssl' "$d/draft.conf" || return 1
  grep -q "^cert          = ${d}/certs/incoming/Site-SSL-2023/cert.pem\$" "$d/draft.conf" || return 1
  # at most three active verify lines; the rest commented out
  [[ "$(grep -c '^verify  = ' "$d/draft.conf")" == 3 && "$(grep -c '^#verify = ' "$d/draft.conf")" == 1 ]] || return 1
  # the draft loads
  chmod 600 "$d/draft.conf"
  "$PUSH" --config "$d/draft.conf" --list >/dev/null 2>&1
}
check "2.4.0: discovery lists server-ssl profiles; the draft groups by fingerprint, names sections after profiles, adds server_profile, caps verify lines" i7_discovery_server

# A tmsh stand-in for --rename-profile: two virtual servers use /Common/old.
rn_stub() {
  cat > "$EMU/bin/tmsh" <<'EOF'
#!/usr/bin/env bash
L="${EMU}/tmsh.log"
if (( $# == 0 )); then cat >> "${EMU}/tmsh.stdin"; [[ -e "${EMU}/txn-fail" ]] && { echo "01070734:3: Configuration error"; exit 1; }; exit 0; fi
printf '%s\n' "$*" >> "$L"
case "$*" in
  "-q")   # a batch on stdin
    in="$(cat)"
    if [[ "$in" == *"list ltm virtual recursive profiles"* ]]; then
      printf '%s\n' 'ltm virtual Common/vs1 {' '    profiles {' '        Common/old {' '            context clientside' '        }' '        Common/tcp { }' '    }' '}' \
                    'ltm virtual Common/vs2 {' '    profiles {' '        Common/http { }' '        Common/old {' '            context clientside' '        }' '    }' '}' \
                    'ltm virtual Common/vs3 {' '    profiles {' '        Common/other { context clientside }' '    }' '}'
    fi ;;
  "-q list ltm profile client-ssl /Common/old"|"-q list ltm profile client-ssl /Common/old app-service")
    printf '%s\n' 'ltm profile client-ssl old {' '    app-service none' '    cert-key-chain {' '        e1 {' '            cert site.crt' '            key site.key' '        }' '    }' '    defaults-from clientssl' '}' ;;
  "-q list ltm profile client-ssl /Common/new") [[ -e "${EMU}/new-exists" ]] && echo 'ltm profile client-ssl new { }' ;;
  "load sys config merge file "*" verify") : ;;
  "load sys config merge file "*) touch "${EMU}/new-exists" ;;
esac
exit 0
EOF
  chmod 755 "$EMU/bin/tmsh"
}
rn_apply() {   # rn_apply VS... -> runs R_RENAME_APPLY in the stand-in; sets RN_OUT, RN_RC
  RN_RC=0
  RN_OUT="$(f5_sh "${R_LIB}"$'\n'"${R_VSUSE}"$'\n'"${R_RENAME_APPLY}" client-ssl /Common/old /Common/new new "${EMU}/shared/_profile-renames/T1" T1 0 "$@")" || RN_RC=$?
}
i8_rename_apply() {
  load_push; emu_init; rn_stub
  rn_apply /Common/vs1:clientside /Common/vs2:clientside
  echo "rc=$RN_RC"; echo "$RN_OUT"
  [[ "$RN_RC" == 0 && "$RN_OUT" == *'COPIED|/Common/new'* && "$RN_OUT" == *'MOVED|2'* && "$RN_OUT" == *SAVED* ]] || return 1
  local b="${EMU}/shared/_profile-renames/T1"
  [[ "$(head -1 "$b/new-profile.conf")" == 'ltm profile client-ssl new {' ]] || return 1
  # checked (verify) before it was loaded
  grep -n 'load sys config merge' "${EMU}/tmsh.log" | head -1 | grep -q 'verify$' || return 1
  grep -qx 'modify ltm virtual /Common/vs1 profiles delete { /Common/old } profiles add { /Common/new { context clientside } }' "${EMU}/tmsh.stdin" || return 1
  [[ "$(grep -c 'create cli transaction' "${EMU}/tmsh.stdin")" == 1 ]] || return 1
  bash -n "$b/undo-T1.sh" || return 1
  grep -q "modify ltm virtual /Common/vs2 profiles delete { /Common/new } profiles add { /Common/old { context clientside } }" "$b/undo-T1.sh" \
    && grep -q 'tmsh delete ltm profile client-ssl /Common/new' "$b/undo-T1.sh"
}
check "2.4.0: --rename-profile copies (verified first), moves every planned virtual server in one transaction, writes an undo script" i8_rename_apply

i9_rename_changed() {
  load_push; emu_init; rn_stub
  rn_apply /Common/vs1:clientside      # vs2 also uses it now: not what was planned
  echo "rc=$RN_RC $RN_OUT"
  [[ "$RN_RC" == 3 && "$RN_OUT" == *CHANGED* && ! -e "${EMU}/shared/_profile-renames/T1" ]] || return 1
  ! grep -q 'load sys config' "${EMU}/tmsh.log" && [[ ! -s "${EMU}/tmsh.stdin" ]]
}
check "2.4.0: --rename-profile changes nothing if the virtual servers using the profile are not the ones planned" i9_rename_changed

i10_rename_move_fails() {
  load_push; emu_init; rn_stub
  touch "${EMU}/txn-fail"
  rn_apply /Common/vs1:clientside /Common/vs2:clientside
  echo "rc=$RN_RC $RN_OUT"
  [[ "$RN_RC" == 2 && "$RN_OUT" == *'FAIL|move|'* && "$RN_OUT" == *'REMOVED|/Common/new'* ]] || return 1
  grep -q 'delete ltm profile client-ssl /Common/new' "${EMU}/tmsh.log"
}
check "2.4.0: --rename-profile removes the copy again when the move fails" i10_rename_move_fails

i11_rename_read() {
  load_push; emu_init; rn_stub
  local out
  out="$(f5_sh "${R_LIB}"$'\n'"${R_VSUSE}"$'\n'"${R_RENAME_READ}" /Common/old /Common/new)"
  echo "$out" | grep -v '^CFG'
  [[ "$out" == *'TYPE|client-ssl'* && "$out" == *'NEW|ABSENT'* ]] || return 1
  [[ "$out" == *'VS|/Common/vs1|clientside'* && "$out" == *'VS|/Common/vs2|clientside'* && "$out" != *'vs3'* ]] || return 1
  [[ "$out" == *'CFG|ltm profile client-ssl old {'* && "$out" != *'APP|'* ]]
}
check "2.4.0: --rename-profile reads the profile's kind, the virtual servers that use it and its configuration" i11_rename_read

i12_rename_cli() {
  load_push
  local d="${TMP}/i12"; mkdir -p "$d"
  printf '[f5:a]\nhost = 192.0.2.1\n[f5:b]\nhost = 192.0.2.2\n' > "$d/c.conf"; chmod 600 "$d/c.conf"
  local out rc
  rc=0; out="$("$PUSH" --config "$d/c.conf" --rename-profile old --to new 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"exactly one --f5"* ]] || { echo "$out"; return 1; }
  rc=0; out="$("$PUSH" --config "$d/c.conf" --rename-profile old --f5 a 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"needs --to"* ]] || { echo "$out"; return 1; }
  rc=0; out="$("$PUSH" --config "$d/c.conf" --rename-profile 'old;x' --to new --f5 a 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"not a profile name"* ]] || { echo "$out"; return 1; }
  rc=0; out="$("$PUSH" --config "$d/c.conf" --rename-profile old --to /Other/new --f5 a 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"same partition"* ]] || { echo "$out"; return 1; }
  rc=0; out="$("$PUSH" --config "$d/c.conf" --rename-profile old --to old --f5 a 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"are the same"* ]] || { echo "$out"; return 1; }
  rc=0; out="$("$PUSH" --config "$d/c.conf" --list --to x 2>&1)" || rc=$?
  [[ "$rc" == 2 ]]
}
check "2.4.0: --rename-profile refuses a missing or second --f5, no --to, a bad name, another partition, the same name" i12_rename_cli

#######################################################################
echo "== 2.5.0: --json and the run record"
#######################################################################
j1_escape() {
  command -v python3 >/dev/null 2>&1 || { echo "no python3"; return 0; }
  load_push
  local s out
  s=$'quote " back \\ tab\t nl\n cr\r bell\a nul-ish \001 caf\303\251 end'
  out="$(jq_s "$s")"
  # valid JSON, a string, printable ASCII only, the special characters kept
  python3 -c 'import json,sys; v=json.loads(sys.argv[1]); assert isinstance(v,str); assert all(32<=ord(c)<127 or c in "\t\n" for c in v), repr(v); assert "\"" in v and "\\" in v and "\t" in v and "\n" in v, repr(v)' "$out" || { echo "$out"; return 1; }
  [[ "$(jq_s '')" == '""' ]] || return 1
  [[ "$(jq_n 12)" == 12 && "$(jq_n x)" == null && "$(jq_n '')" == null && "$(jq_n -3)" == -3 ]] || return 1
  [[ "$(jq_arr)" == '[]' && "$(jq_arr a 'b"c')" == '["a","b\"c"]' ]] || return 1
}
check "2.5.0: JSON strings are valid, printable ASCII, and escape quotes, backslashes, tabs and newlines" j1_escape

j2_record() {
  command -v python3 >/dev/null 2>&1 || { echo "no python3"; return 0; }
  load_push
  local d="${TMP}/j2"; mkdir -p "$d"
  printf '[defaults]\nbackup_dir_local = %s/b\nrun_records = 3\n[f5:a]\nhost = 192.0.2.1\n' "$d" > "$d/c.conf"; chmod 600 "$d/c.conf"
  CONFIG_FILE="$d/c.conf"; parse_config "$CONFIG_FILE"; validate_config
  ACTION=run; CHECK_ONLY=1; ACTION_RAN=1; CFG_LOADED=1; RUN_TRIGGER=certbot
  RES_JOB=("web@a" 'odd"name@a'); RES_RESULT=(UPTODATE FAILED); RES_RC=(0 1); RES_MSG=("" $'two\nlines'); RES_SET=("" "20260101-000000")
  MSG_ERRORS=('boom "x"'); MSG_WARNINGS=()
  local i f
  for i in 1 2 3 4 5; do
    RUN_START_EPOCH=$(( $(date +%s) - 100 + i ))
    run_record_write 1 2026-01-01T00:00:00Z 2026-01-01T00:00:01Z
  done
  local n; n="$(ls "$d/b/_runs" | wc -l | tr -d ' ')"
  [[ "$n" == 3 ]] || { echo "kept $n records, want 3"; return 1; }
  f="$(ls "$d/b/_runs/"*.json | tail -1)"
  [[ "$(stat -c %a "$f")" == 600 ]] || { echo "mode $(stat -c %a "$f")"; return 1; }
  for f in "$d/b/_runs/"*; do [[ "$f" == *.json ]] || { echo "temp files left"; return 1; }; done
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["trigger"]=="certbot" and d["mode"]=="check" and d["status"]=="failed" and d["exit_code"]==1, d; assert len(d["results"])==2 and d["results"][1]["backup_set"]=="20260101-000000" and d["results"][1]["message"]=="two\nlines", d; assert d["errors"]==["boom \"x\""], d' "$f" || return 1
  # run_record_mode = 0640 is honoured, and a bad value is refused (the parser keeps state between files, so it is reset)
  reset_cfg() { CFG=(); F5S=(); CERTS=(); DEPLOYS=(); SECT_SEEN=(); MSG_ERRORS=(); MSG_WARNINGS=(); }
  reset_cfg
  printf '[defaults]\nbackup_dir_local = %s/m\nrun_record_mode = 0640\n[f5:a]\nhost = 192.0.2.1\n' "$d" > "$d/cm.conf"; chmod 600 "$d/cm.conf"
  CONFIG_FILE="$d/cm.conf"; parse_config "$CONFIG_FILE"; validate_config
  RUN_START_EPOCH=$(date +%s); run_record_write 0 a b
  f="$(ls "$d/m/_runs/"*.json | tail -1)"
  [[ "$(stat -c %a "$f")" == 640 ]] || { echo "run_record_mode 0640 gave mode $(stat -c %a "$f")"; return 1; }
  reset_cfg
  printf '[defaults]\nrun_record_mode = 0666\n[f5:a]\nhost = 192.0.2.1\n' > "$d/cb.conf"; chmod 600 "$d/cb.conf"
  CONFIG_FILE="$d/cb.conf"; parse_config "$CONFIG_FILE"
  validate_config >/dev/null 2>&1 || true
  [[ "${MSG_ERRORS[*]}" == *"run_record_mode"* ]] || { echo "run_record_mode 0666 was accepted: ${MSG_ERRORS[*]:-no errors}"; return 1; }
  reset_cfg
  # run_records = 0 turns it off
  rm -rf "$d/b"
  printf '[defaults]\nbackup_dir_local = %s/b\nrun_records = 0\n[f5:a]\nhost = 192.0.2.1\n' "$d" > "$d/c0.conf"; chmod 600 "$d/c0.conf"
  CONFIG_FILE="$d/c0.conf"; parse_config "$CONFIG_FILE"; validate_config
  run_record_write 0 a b
  [[ ! -e "$d/b/_runs" ]]
}
check "2.5.0: run records are private, atomic, valid JSON, pruned to run_records, and run_records = 0 disables them" j2_record

echo
t_summary
