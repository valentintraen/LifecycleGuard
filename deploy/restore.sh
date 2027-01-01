#!/usr/bin/env bash
# Restores a backup: deploy/restore.sh [--no-backup] [--lost-key] <file>. See docs/backup.md.
# The file is prepared beside the current database, and nothing changes before a confirmation. The current data is then
# backed up in backups/, and its database is kept under another name.
#   --no-backup   when the current data cannot be backed up
#   --lost-key    when the ENCRYPTION_KEY of the backup is lost: its secrets have to be entered again
set -euo pipefail

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

usage="usage: deploy/restore.sh [--no-backup] [--lost-key] <file>"
with_backup=1 with_key=1
while [ $# -gt 1 ]; do
  case $1 in
    --no-backup) with_backup="" ;;
    --lost-key) with_key="" ;;
    *) fail "$usage" ;;
  esac
  shift
done
[ $# -eq 1 ] && [[ $1 != -* ]] || fail "$usage"
file=$(realpath -m "$1") folder=$(dirname "$(realpath -m "$1")")
# The nearest folder that this account can see. Docker would create one that does not exist.
while [ ! -d "$folder" ]; do folder=$(dirname "$folder"); done
[ -f "$file" ] || [ ! -x "$folder" ] || fail "$file does not exist"
cd "$(dirname "$0")/.."
# The file can come from anywhere, and what is in a database can run by itself. Until it was checked and confirmed, it is
# only read by this role, which has no right but on the copy. A session of the one that administers PostgreSQL never opens it.
reader=lifecycleguard_restore
DB_PASSWORD_OF_READER=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
sql() { docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U lifecycleguard -d "$database" -qAt "$@" < /dev/null; }
copy() { docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U "$reader" -d lifecycleguard_restored -qAt "$@" < /dev/null 2> >(clean >&2); }
inside() {
  DB_PASSWORD="$DB_PASSWORD_OF_READER" docker compose run --rm -T --no-deps -e DB_NAME=lifecycleguard_restored -e DB_USER="$reader" \
    -e DB_PASSWORD migrate python manage.py "$@" < /dev/null 2>&1 | clean
}
# A message can repeat a text of the file, that would move the cursor or erase what is above.
clean() { LC_ALL=C tr -d '\000-\010\013-\037\177'; }
# A backup of the application belongs to the account of its container: that one reads it.
as_worker() { docker compose run --rm -T --no-deps --volume "$folder:/from:ro" migrate "$@" "/from/${file#"${folder%/}/"}" < /dev/null; }
content() { if [ -r "$file" ]; then cat "$file"; else as_worker cat; fi; }
unchanged="the current data did not change"

# The code that is here now, which can be older than the image: the backup must match it.
docker compose build --quiet
[ -r "$file" ] || as_worker test -f 2> /dev/null || fail "$file does not exist, or cannot be read"
docker compose up -d --wait db
# Beside the current one: nothing is lost if the file is wrong.
echo "Reading $file"
database=postgres
sql -c 'DROP DATABASE IF EXISTS lifecycleguard_restored' -c "DROP ROLE IF EXISTS $reader"
# By the standard input: an argument can be seen by the other accounts of the machine.
docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U lifecycleguard -d postgres -qAt << SQL
SET log_min_error_statement = panic;
CREATE ROLE $reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$DB_PASSWORD_OF_READER';
CREATE DATABASE lifecycleguard_restored;
REVOKE ALL ON DATABASE lifecycleguard_restored FROM PUBLIC;
GRANT CONNECT ON DATABASE lifecycleguard_restored TO $reader;
SQL
# After a refusal, nobody uses it again.
trap 'database=postgres; sql -c "ALTER ROLE $reader NOLOGIN" > /dev/null 2>&1 || true' EXIT
database=lifecycleguard_restored # still empty
sql -c "GRANT USAGE, CREATE ON SCHEMA public TO $reader"
# Its rights are not those of this machine: `migrate` gives them again.
content | docker compose exec -T db pg_restore -U "$reader" -d lifecycleguard_restored --no-owner --no-acl \
  --exit-on-error 2>&1 | clean >&2 || fail "the file cannot be restored: $unchanged"
table="SELECT count(*) FROM information_schema.tables WHERE table_name = 'inventory_server'"
[ "$(copy -c "$table")" = 1 ] || fail "this is not a backup of LifecycleGuard: $unchanged"
# First of all: it refuses a file that has something that runs by itself.
inside check_backup || fail "$unchanged"
echo "Preparing its data for this version"
inside migrate --noinput > /dev/null || fail "its data cannot be used by this version: $unchanged"
if [ -n "$with_key" ]; then
  inside check_secrets || fail "write the ENCRYPTION_KEY of the backup in .env, then try again. If it is lost: --lost-key.
$unchanged"
fi
# A backup made by the application was written while its own job ran: it is not a failure.
name=${file##*/}
[[ $name =~ ^lifecycleguard-[0-9]{8}-[0-9]{6}\.dump$ ]] || name=""
copy -c "UPDATE system_backup SET status = 'good', is_present = NULL, size = $(content | wc -c) WHERE status = 'running' AND name = '$name'" \
  -c "DELETE FROM system_backup WHERE status = 'running'" \
  -c "UPDATE jobs_job SET status = 'done', finished_at = started_at WHERE type = 'backup' AND status = 'running'" \
  -c "DELETE FROM django_session" # one of an account that was disabled since would be open again

describe() { # describe sql|copy
  "$1" -c "SELECT (SELECT count(*) FROM inventory_server) || ' servers, ' || (SELECT count(*) FROM accounts_user)
    || ' accounts, last line of the audit log: ' || coalesce((SELECT to_char(max(created_at) AT TIME ZONE 'UTC',
    'YYYY-MM-DD HH24:MI') || ' UTC' FROM audit_auditentry), 'none')"
}
# Each token that works and each account that is open, one per line: kind, key, name, role, password, servers that it sees.
# Every text comes from the file: hashed, or without what could write elsewhere on the screen.
access() { # access sql|copy
  "$1" -F $'\t' -c "$(cat << 'SQL'
WITH holder AS (
  SELECT 'token' AS kind, digest AS key, name, role, '' AS password, ARRAY(SELECT tag_id FROM api_token_tags WHERE token_id = t.id) AS tags
    FROM api_token t WHERE revoked_at IS NULL AND expires_on >= current_date
  UNION ALL
  SELECT 'account', username, username, role, password, ARRAY(SELECT tag_id FROM accounts_user_tags WHERE user_id = u.id)
    FROM accounts_user u WHERE is_active
)
SELECT kind, encode(sha256(convert_to(key, 'UTF8')), 'hex'),
  regexp_replace(name, '[[:cntrl:]\u0080-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]', '?', 'g'),
  regexp_replace(role, '[^a-z]', '?', 'g'),
  encode(sha256(convert_to(password, 'UTF8')), 'hex'),
  CASE role WHEN 'admin' THEN '' ELSE
    (SELECT string_agg(DISTINCT server_id::text, ',') FROM inventory_server_tags WHERE tag_id = ANY (tags)) END
FROM holder ORDER BY kind, name;
SQL
)"
}
echo "To restore: $(describe copy)"
database=lifecycleguard has_data=$(sql -c "$table")
if [ "$has_data" = 1 ]; then
  # Another version may not have the same tables.
  echo "Current:    $(describe sql 2> /dev/null || echo "not readable")"
  echo "WARNING: everything saved since the backup will no longer be in the application: servers, collections, accounts,"
  echo "passwords and decisions. The application stops for a few minutes."
else
  with_backup=""
  echo "Current:    empty"
fi
back=$(access copy) || fail "its accounts and tokens could not be read: $unchanged"
now=""
[ "$has_data" != 1 ] || now=$(access sql 2> /dev/null) || echo "WARNING: the current accounts and tokens cannot be read: all those of the backup are listed."
back=$(awk -F '\t' '
  NR == FNR { if (NF) { role[$1 $2] = $4; password[$1 $2] = $5; seen[$1 $2] = "," $6 "," } next }
  !NF { next }
  {
    key = $1 $2; why = ""
    if (!(key in role)) why = $1 == "token" ? ", revoked, expired or unknown now" : ", disabled or unknown now"
    else {
      if (role[key] != $4) why = why ", " role[key] " now"
      if (password[key] != $5) why = why ", other password now"
      count = split($6, servers, ","); more = 0
      if (role[key] != "admin") for (i = 1; i <= count; i++) more += !index(seen[key], "," servers[i] ",")
      if (more) why = why ", sees " more " more server(s) than now"
    }
    if (why) print "  " $1 " " $3 ": " $4 why
  }
' <(printf '%s\n' "$now") <(printf '%s\n' "$back"))
if [ -n "$back" ]; then
  echo "WARNING: these accesses become again what they were in the backup. After the restore, revoke or disable those that must not work:"
  printf '%s\n' "$back"
else
  echo "Tokens and accounts: none was revoked, disabled or limited since this backup."
fi
printf 'Restore this backup? Type "yes" to continue: '
read -r answer || true
[ "${answer:-}" = yes ] || fail "not confirmed: $unchanged"

restart() {
  echo "The application is started again with its current data." >&2
  docker compose up -d --wait proxy
}
trap restart ERR
trap 'restart; exit 1' INT TERM HUP
docker compose stop web worker
if [ -n "$with_backup" ]; then
  saved=$(NOT_RECORDED=1 deploy/backup.sh) || {
    echo "FAILED: the current data could not be backed up. To restore without it: --no-backup" >&2
    false
  }
  echo "$saved"
  saved=${saved#Saved: } saved=${saved%%.dump*}.dump
fi
# Confirmed, and without anything that runs by itself: it becomes like the current one.
database=lifecycleguard_restored
sql -1 -c "REASSIGN OWNED BY $reader TO lifecycleguard" -c "DROP OWNED BY $reader"
former="lifecycleguard_before_$(date -u +%Y%m%d_%H%M%S)"
database=postgres
sql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'lifecycleguard'" > /dev/null
# Both names change, or none.
sql -1 -c "ALTER DATABASE lifecycleguard RENAME TO $former" \
  -c 'ALTER DATABASE lifecycleguard_restored RENAME TO lifecycleguard' -c "DROP ROLE $reader"
trap - ERR EXIT
trap '' INT TERM HUP # half started would be worse than the wait
# It also gives the rights on this database to the application.
docker compose up -d --force-recreate migrate
docker compose up -d --wait proxy || {
  echo "To go back to the former database, stop web and worker, then exchange the names again:" >&2
  echo "  lifecycleguard -> another name, $former -> lifecycleguard" >&2
  fail "the application did not start with this backup: docker compose logs migrate web"
}
trap - INT TERM HUP
# The restored data does not know this backup, that was just made.
[ -z "$with_backup" ] || docker compose exec -T web python manage.py record_backup "${saved##*/}" "$(stat -c %s "$saved")" \
  --default-folder < /dev/null || true
echo "Restored. The former database is $former. When everything is right, delete it:"
echo "  docker compose exec db dropdb -U lifecycleguard $former"
lost="--lost-key"
[ -z "$with_key" ] || lost=""
docker compose exec -T web python manage.py check_secrets ${lost:+"$lost"} < /dev/null
