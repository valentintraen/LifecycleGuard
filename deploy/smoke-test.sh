#!/usr/bin/env bash
# Checks the running stack of this folder (SITE_HOST=localhost), on the ports that it publishes.
set -euo pipefail

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

port=$(docker compose port proxy 443) || fail "the proxy does not publish its port 443"
port=${port##*:}
site=https://localhost
[ "$port" = 443 ] || site=$site:$port

# Caddy signs localhost with its own authority: check the certificate against it.
ca=$(mktemp)
trap 'rm -f "$ca"' EXIT
for _ in $(seq 15); do
  docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt > "$ca" 2> /dev/null &&
    curl -fsS --cacert "$ca" -o /dev/null $site/health/ 2> /dev/null && break
  sleep 1
done

[ "$(curl -fsS --cacert "$ca" $site/health/)" = ok ] || fail "/health/ over HTTPS"

# Not published by a trial installation: see demo/trial.py.
if http=$(docker compose port proxy 80 2> /dev/null) && [ "${http##*:}" != 0 ]; then
  redirect=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "http://localhost:${http##*:}/health/")
  [ "$redirect" = "308 https://localhost/health/" ] || fail "HTTP redirect: $redirect"
fi

# The home page asks for a login, and the login page finds its style sheet.
home=$(curl -sS --cacert "$ca" -o /dev/null -w '%{http_code} %{redirect_url}' $site/)
[ "$home" = "302 $site/login/?next=/" ] || fail "home page without login: $home"
css=$(curl -fsS --cacert "$ca" $site/login/ | grep -o '/static/style[^"]*\.css') ||
  fail "login page"
curl -fsS --cacert "$ca" -o /dev/null "$site$css" || fail "style sheet: $css"
images=$(curl -fsS --cacert "$ca" $site/login/ | grep -o '/static/brand/[^"]*')
for image in $images; do
  curl -fsS --cacert "$ca" -o /dev/null "$site$image" || fail "image: $image"
done
[ "$(wc -w <<< "$images")" -eq 5 ] || fail "images of the login page: $images"

for path in /login/ "$css"; do
  headers=$(curl -fsSI --cacert "$ca" "$site$path")
  grep -qi "^content-security-policy: default-src 'none'" <<< "$headers" ||
    fail "Content-Security-Policy: $path"
done

# Only the proxy may publish ports.
published=$(docker compose ps --format '{{.Service}} {{.Ports}}' | grep -e '->' | cut -d' ' -f1)
[ "$published" = proxy ] || fail "unexpected published ports: $published"

# The worker contacts untrusted servers: it reaches the database and the outside, not the application.
# The published ports of the proxy are open to every machine, therefore to the worker too.
addresses=$(docker inspect "$(docker compose ps -q web)" \
  --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}')
[ -n "$addresses" ] || fail "addresses of web"
# shellcheck disable=SC2086 # one argument per address
docker compose exec -T worker python - $addresses << 'PYTHON' || fail "isolation of the worker"
import socket
import sys


def is_reachable(host, port):
    try:
        socket.create_connection((host, port), 2).close()
    except OSError:
        return False
    return True


assert is_reachable("db.", 5432), "no database"
# An internal network has no default route.
routes = [line.split()[1] for line in open("/proc/net/route")]
assert "00000000" in routes, "no way out"
targets = [("proxy.", 80), ("web.", 8000), *((address, 8000) for address in sys.argv[1:])]
if reached := [target for target in targets if is_reachable(*target)]:
    sys.exit(f"reachable from the worker: {reached}")
PYTHON

# No container can change its image, nor has a right that it does not need. 402: NET_BIND_SERVICE and DAC_OVERRIDE.
for service in web worker db proxy; do
  docker compose exec -T "$service" sh -c '! touch /smoke-test 2> /dev/null' < /dev/null || fail "$service writes in its image"
  rights=$(docker compose exec -T "$service" sed -n 's/^\(CapBnd\|NoNewPrivs\):[[:space:]]*0*//p' /proc/1/status < /dev/null | tr '\n' ' ')
  case $service in proxy) expected="402 1 " ;; *) expected=" 1 " ;; esac
  [ "$rights" = "$expected" ] || fail "rights of $service: $rights"
done

docker compose exec -T web sh -c '! command -v pip uv && ! python -c "import pip" 2> /dev/null && ! python -c "import ensurepip" 2> /dev/null' \
  < /dev/null || fail "the image has a program that installs packages"

# Neither web nor worker can do more with the database than read and write rows.
for service in web worker; do
  docker compose exec -T "$service" python manage.py shell -v 0 << 'PYTHON' || fail "rights of $service on the database"
import os

from django.db import Error, connection, transaction

wanted = [
    "CREATE TABLE smoke_test ()",
    "CREATE ROLE smoke_test",
    "SELECT pg_read_file('/etc/passwd')",
    "COPY (SELECT 1) TO PROGRAM 'cat'",
    "ALTER ROLE lifecycleguard_app SUPERUSER",
    "SET ROLE lifecycleguard",
    "DELETE FROM django_migrations",
    "SELECT lo_create(0)",
]
assert "APP_DB_PASSWORD" not in os.environ
with connection.cursor() as cursor:
    cursor.execute("SELECT count(*) FROM inventory_server")
    for text in wanted:
        try:
            with transaction.atomic():
                cursor.execute(text)
                transaction.set_rollback(True)  # what should have been refused is never kept
        except Error:
            continue
        raise SystemExit(f"accepted: {text}")
PYTHON
done

docker compose stop db
status=$(curl -sS --cacert "$ca" -o /dev/null -w '%{http_code}' $site/health/)
docker compose start db
[ "$status" = 503 ] || fail "/health/ without a database: $status"

# The worker survives the interruption of the database.
for _ in $(seq 30); do
  docker compose exec -T worker python manage.py run_worker --check 2> /dev/null && alive=1 && break
  sleep 1
done
[ "${alive:-}" = 1 ] || fail "the worker is not alive"

echo "Smoke test passed"
