#!/usr/bin/env bash
# certbot deploy hook for a configuration that the web interface keeps (it belongs to the service account, f5gui).
#
# Install as /etc/letsencrypt/renewal-hooks/deploy/f5-cert-push-gui.sh (owner root, mode 750). certbot runs it as root
# after each renewal. Root only reads the renewed files; the service account writes its own copies and runs the tool,
# so nothing that account can change is ever used with root's rights.
#
# Once per certificate, make its folder (NAME is the folder under /etc/letsencrypt/live) and point the certificate at
# it in the configuration (cert.pem, chain.pem and privkey.pem in /etc/f5-cert-push/certs/NAME):
#     sudo runuser -u f5gui -- mkdir -p /etc/f5-cert-push/certs/NAME
# A lineage without a folder there is not managed here, and the hook leaves it alone. To fill the folder the first
# time, or to try the hook:   sudo RENEWED_LINEAGE=/etc/letsencrypt/live/NAME ./f5-cert-push-gui.sh
# shellcheck disable=SC2016   # $1 is for the inner sh
set -euo pipefail
account="${F5GUI_ACCOUNT:-f5gui}"
config="${F5GUI_CONFIG:-/etc/f5-cert-push/f5-cert-push.conf}"
tool="${F5GUI_TOOL:-/opt/f5-cert-push/f5-cert-push.sh}"

lineage="${RENEWED_LINEAGE:?certbot sets RENEWED_LINEAGE}"
name="$(basename "$lineage")"
dest="$(dirname "$config")/certs/$name"
cd /
as_service() { runuser -u "$account" -- "$@"; }

as_service test -d "$dest" || { echo "f5-cert-push: no $dest, so $name is not managed here"; exit 0; }
for f in cert chain privkey; do
  as_service sh -c 'umask 077; cat >"$1.new"' sh "$dest/$f.pem" <"$lineage/$f.pem"
done
# the tool checks that key, certificate and chain belong together before it uses them
as_service sh -c 'cd "$1" && for f in cert chain privkey; do mv -f "$f.pem.new" "$f.pem" || exit 1; done' sh "$dest"
export F5_CERT_PUSH_TRIGGER=certbot
as_service "$tool" --config "$config" --all --quiet
