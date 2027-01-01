#!/usr/bin/env bash
# Backs up the database of the stack: deploy/backup.sh [directory]. Nothing is stopped.
# ENCRYPTION_KEY is not in it: keep a copy somewhere else.
set -euo pipefail
umask 077

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

directory=$(realpath -m "${1:-$(dirname "$0")/../backups}")
cd "$(dirname "$0")/.."
default=""
[ "$directory" != "$(pwd -P)/backups" ] || default=--default-folder
mkdir -p "$directory"
file="$directory/lifecycleguard-$(date -u +%Y%m%d-%H%M%S).dump"
[ ! -e "$file" ] || fail "$file already exists"
# A name that ends with .partial is never a complete backup.
trap 'rm -f "$file.partial"' EXIT

running=$(docker compose exec -T db psql -U lifecycleguard -d lifecycleguard -qAt < /dev/null \
  -c "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pg_dump' AND datname = 'lifecycleguard'") ||
  fail "the database could not be read"
[ "$running" = 0 ] || fail "another backup is running: try again later"
docker compose exec -T db pg_dump -U lifecycleguard -Fc --no-acl --no-large-objects lifecycleguard > "$file.partial" ||
  fail "the database could not be read"
# Read it completely: a full disk or an interruption gives a file that cannot be restored.
docker compose exec -T db pg_restore -f /dev/null < "$file.partial" || fail "the file is not complete"
tables=$(docker compose exec -T db pg_restore --list < "$file.partial" | grep -c ' TABLE DATA ' || true)
[ "$tables" -gt 0 ] || fail "no table in the file"
mv "$file.partial" "$file"
# For the page "Backups". The backup is good, even when it cannot be recorded.
[ -n "${NOT_RECORDED:-}" ] || docker compose exec -T web python manage.py record_backup "${file##*/}" "$(stat -c %s "$file")" $default < /dev/null ||
  echo "WARNING: the application does not know this backup: is it running, and up to date?" >&2
echo "Saved: $file ($(du -h "$file" | cut -f1), $tables tables)"
