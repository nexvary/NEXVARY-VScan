#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker compose version >/dev/null

if [ ! -e .env ]; then
    VSCAN_ENV_FILE=.env python3 - <<'PY'
import os
import secrets

with open(os.open(os.environ["VSCAN_ENV_FILE"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
    output.write(f"NEXVARY_ADMIN_PASSWORD={secrets.token_urlsafe(24)}\n")
    output.write(f"SESSION_SECRET={secrets.token_urlsafe(48)}\n")
    output.write("VSCAN_HOSTNAME=localhost\n")
PY
fi

docker compose up --build --wait --wait-timeout 90
printf '%s\n' 'Open the configured HTTPS hostname. Initial admin credentials are stored in .env.'
