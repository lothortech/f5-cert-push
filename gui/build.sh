#!/usr/bin/env bash
# build.sh - build the GUI as static Linux programs and write their SHA256SUMS.
#
#   gui/build.sh [--version V] [--out DIR] [--arch "amd64 arm64"]
#
# Needs Go (see go.mod for the version). Nothing is downloaded except the modules pinned in go.sum
# (GOFLAGS=-mod=readonly: a build never changes go.mod or go.sum). The programs have no C dependencies, carry
# no build paths (-trimpath) and no debug symbols, so the same source builds the same bytes.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ver="2.5.4" out="$here/dist" archs="amd64 arm64"
while (($#)); do
  case "$1" in
    --version) ver="${2:?--version needs a value}"; shift 2 ;;
    --out) out="${2:?--out needs a folder}"; shift 2 ;;
    --arch) archs="${2:?--arch needs a list}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "build.sh: unknown option $1" >&2; exit 2 ;;
  esac
done
[[ "$ver" =~ ^[0-9A-Za-z._+-]+$ ]] || { echo "build.sh: the version may only hold letters, digits and . _ + -" >&2; exit 2; }
command -v go >/dev/null || { echo "build.sh: go is not on the PATH" >&2; exit 1; }

mkdir -p "$out"
rm -f "$out"/f5-cert-push-gui-linux-* "$out/SHA256SUMS"
cd "$here"
export CGO_ENABLED=0 GOFLAGS=-mod=readonly
for a in $archs; do
  case "$a" in amd64|arm64) ;; *) echo "build.sh: unsupported architecture $a" >&2; exit 2 ;; esac
  echo "building linux/$a ..." >&2
  GOOS=linux GOARCH="$a" go build -trimpath -ldflags "-s -w -X main.version=$ver" -o "$out/f5-cert-push-gui-linux-$a" .
done
(cd "$out" && sha256sum f5-cert-push-gui-linux-* > SHA256SUMS && cp SHA256SUMS SHA256SUMS-gui)   # SHA256SUMS-gui is the name used on a release
echo "built version $ver into $out:" >&2
cat "$out/SHA256SUMS" >&2
