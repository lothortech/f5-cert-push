#!/usr/bin/env bash
# Runs the BIG-IP suite (tests/f5.sh) against an EMULATED BIG-IP: no device needed.
#
#   tests/sim.sh                 a standalone unit and an HA pair, every scenario
#   tests/sim.sh single|pair     only one of them
#   F5_TEST_ONLY="s2 p3" tests/sim.sh pair
#   SIM_VERSION=17.5.1 SIM_QUOTED=1 tests/sim.sh pair   (the sync-status form seen on 17.5)
#
# The emulator (tests/sim/fake-tmsh.py) models the parts of a BIG-IP that the tool
# and the suite use: profiles, virtual servers, certificate and key objects with a
# file store, transactions, config merge and save, device groups, config-sync, commit
# ids and failover, and a minimal data plane (openssl s_client to a virtual server
# address returns the certificate its client-ssl profile presents). The ssh and
# ssh-keyscan in tests/sim/client-bin stand in for the network: a command "on the
# BIG-IP" runs here, with /config, /shared, /var/run and /var/tmp moved into the
# emulated unit's directory. It is a model, written from the BIG-IP's documented and
# observed behaviour: passing here does not replace a run on a lab BIG-IP, but every
# scenario of f5.sh (which passed on a real pair) must pass here too.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
modes=("${@:-single}")
[[ $# -eq 0 ]] && modes=(single pair)
rc=0
for mode in "${modes[@]}"; do
  case "$mode" in single|pair) ;; *) echo "usage: $0 [single|pair]..." >&2; exit 2 ;; esac
  W="$(mktemp -d "${TMPDIR:-/tmp}/f5-sim.XXXXXX")"
  case "$W" in */var/tmp*|*/config/*|*/shared/*|*/var/run/*)
    echo "the scratch directory ${W} contains a path the emulator rewrites; set TMPDIR elsewhere" >&2; exit 2 ;; esac
  export SIM_ROOT="$W/sim" SIM_DEVBIN="$HERE/sim/dev-bin"
  python3 "$HERE/sim/fake-tmsh.py" --init "$SIM_ROOT" "$mode" "${SIM_VERSION:-17.1.3.4}" || exit 1
  # SIM_QUOTED=1: "show cm sync-status field-fmt" quotes its details values, as reported from 17.5
  if [[ -n "${SIM_QUOTED:-}" ]]; then
    for d in "$SIM_ROOT"/dev-*; do python3 "$HERE/sim/fake-tmsh.py" --admin "$d" set quote_details true; done
  fi
  : > "$W/key"; chmod 600 "$W/key"
  echo "######## emulated BIG-IP: ${mode} (version ${SIM_VERSION:-17.1.3.4}) ########"
  (
    export PATH="$HERE/sim/client-bin:$PATH" F5_TEST_CONFIRM=yes F5_TEST_HOST=192.0.2.11 F5_TEST_KEY="$W/key"
    # s16 tests SSH host-key pinning and key authentication: the ssh stand-in has neither.
    export F5_TEST_SKIP="${F5_TEST_SKIP-s16}"
    if [[ "$mode" == pair ]]; then export F5_TEST_PEER_HOST=192.0.2.12; else unset F5_TEST_PEER_HOST; fi
    bash "$HERE/f5.sh"
  ) || rc=1
  [[ -n "${SIM_KEEP:-}" ]] && echo "emulator state kept in $W" || rm -rf "$W"
done
exit "$rc"
