#!/bin/sh
# Run from an external client against an operator-authorized VScan staging origin.
set -eu
origin=${1:?Usage: qa/public_https_check.sh https://approved-staging-host}
case "$origin" in
    https://*) ;;
    *) exit 2 ;;
esac
hostname=${origin#https://}
case "$hostname" in
    ""|*[!A-Za-z0-9.-]*|localhost|127.*) exit 2 ;;
esac
headers=$(mktemp)
trap 'rm -f "$headers"' EXIT
status=$(curl --noproxy '*' --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 30 \
    --silent --show-error --dump-header "$headers" --output /dev/null \
    --write-out '%{http_code}' "$origin/login")
test "$status" = 200
grep -Eiq '^strict-transport-security: max-age=31536000' "$headers"
grep -Eiq '^set-cookie: __Host-vscan-session=[^;]*;.*httponly.*secure' "$headers"
printf '%s\n' 'Public trust chain, hostname, HTTPS status, HSTS and secure session cookie passed.'
