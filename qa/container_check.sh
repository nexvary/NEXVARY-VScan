#!/bin/sh
# Run from a disposable checkout with no .env file or existing Compose deployment.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
    printf '%s\n' 'Run the container QA only from a clean checkout.' >&2
    exit 2
fi
qa_dir=$(mktemp -d)
export COMPOSE_PROJECT_NAME="vscan-check-$$"
export VSCAN_HTTPS_PORT=3443
export VSCAN_HTTPS_IMAGE="nexvary-vscan-https:vscan-check-$$"
export VSCAN_IMAGE="nexvary-vscan:vscan-check-$$"
unset NEXVARY_ADMIN_PASSWORD SESSION_SECRET
trap 'docker compose down --volumes >/dev/null; docker image rm "$VSCAN_IMAGE" "$VSCAN_HTTPS_IMAGE" >/dev/null 2>&1 || :; rm -rf "$qa_dir"' EXIT

./deploy/install.sh
test "$(stat -c %a .env)" = 600
docker compose exec -T vscan sh -eu -c '
    dpkg --compare-versions "$(dpkg-query -W -f="\${Version}" libpam0g)" ge 1.5.2-6+deb12u3
    dpkg --compare-versions "$(dpkg-query -W -f="\${Version}" libzstd1)" ge 1.5.4+dfsg2-5+deb12u1
    dpkg --compare-versions "$(dpkg-query -W -f="\${Version}" zlib1g)" ge 1:1.2.13.dfsg-1+deb12u1
'
docker compose exec -T https cat /data/caddy/pki/authorities/local/root.crt > "$qa_dir/root.crt"
curl --noproxy localhost --cacert "$qa_dir/root.crt" -fsS https://localhost:3443/health
curl --noproxy localhost --cacert "$qa_dir/root.crt" -fsS -D "$qa_dir/login-headers" -o /dev/null https://localhost:3443/login
grep -Ei '^set-cookie: __Host-vscan-session=.*httponly.*secure' "$qa_dir/login-headers" >/dev/null

grep -Ei '^strict-transport-security: max-age=31536000' "$qa_dir/login-headers" >/dev/null

docker compose exec -T vscan python - <<'PYTHON'
from app.outbound import get, in_scope

assert not in_scope("https://approved.example.test/outside", "https://approved.example.test/allowed")
for host in ("https", "127.0.0.1", "169.254.169.254"):
    url = f"http://{host}/"
    try:
        get(url, url, user_agent="VScan container QA")
    except ValueError as exc:
        assert "non-public address" in str(exc), str(exc)
    else:
        raise AssertionError("Private destination was not denied")
PYTHON

docker compose exec -T vscan python - <<'PY'
import sqlite3
with sqlite3.connect("/data/vscan.db") as db:
    db.execute("insert into audit_logs (actor,action,detail,created_at) values (?,?,?,datetime())",
               ("qa", "persist.test", "Container QA fixture"))
PY
./deploy/db.sh backup "$qa_dir/before.sqlite"
docker compose restart vscan
docker compose up --no-build --wait --wait-timeout 90
docker compose exec -T vscan python - <<'PY'
import sqlite3
with sqlite3.connect("/data/vscan.db") as db:
    assert db.execute("select count(*) from audit_logs where actor=?", ("qa",)).fetchone()[0] == 1
    db.execute("delete from audit_logs where actor=?", ("qa",))
PY
./deploy/db.sh restore "$qa_dir/before.sqlite"
docker compose exec -T vscan python - <<'PY'
import sqlite3
with sqlite3.connect("/data/vscan.db") as db:
    assert db.execute("select count(*) from audit_logs where actor=?", ("qa",)).fetchone()[0] == 1
PY
curl --noproxy localhost --cacert "$qa_dir/root.crt" -fsS https://localhost:3443/health
printf '\nClean installer, HTTPS, secure cookies, restart, backup and restore passed\n'
