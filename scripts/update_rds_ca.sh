#!/usr/bin/env bash
# Refresh infra/certs/rds-global-bundle.pem from AWS's trust store. The image copies it to
# /etc/acb/rds-ca.pem for sslmode=verify-full. Run when AWS adds a CA, then rebuild and commit.
#
#   scripts/update_rds_ca.sh
set -euo pipefail
cd "$(dirname "$0")/.."
URL="https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem"
OUT="infra/certs/rds-global-bundle.pem"
TMP="$(mktemp)"
trap 'rm -f -- "$TMP"' EXIT
curl -fsS --proto '=https' --tlsv1.2 "$URL" -o "$TMP"
COUNT="$(grep -c 'BEGIN CERTIFICATE' "$TMP" || true)"
[[ "$COUNT" -gt 0 ]] || { echo "error: no certificates in $URL" >&2; exit 1; }
openssl crl2pkcs7 -nocrl -certfile "$TMP" | openssl pkcs7 -print_certs -noout >/dev/null
mv -- "$TMP" "$OUT"
trap - EXIT
echo "$OUT: $COUNT certificates"
git diff --stat -- "$OUT" || true
