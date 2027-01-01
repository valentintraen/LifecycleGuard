#!/usr/bin/env bash
# Checks backup.sh and restore.sh on a running stack that contains nothing useful, such as the one of the CI.
set -euo pipefail

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

cd "$(dirname "$0")/.."
[ "${1:-}" = --erase ] || fail "it changes the database: add --erase if it contains nothing useful"
sql() { docker compose exec -T db psql -v ON_ERROR_STOP=1 -U lifecycleguard -d lifecycleguard -qAt -c "$1"; }
directory=$(mktemp -d)
trap 'rm -rf "$directory"' EXIT

docker compose exec -T web python manage.py shell -v 0 << 'PYTHON'
from datetime import date, timedelta

from accounts.models import User
from api.models import Token
from config.crypto import encrypt
from inventory.models import Server, SSHProfile, Tag

secret = encrypt("restore-test")
SSHProfile.objects.create(name="restore-test", username="x", encrypted_secret=secret)
tomorrow = date.today() + timedelta(days=1)
for name in ("restore-test-revoked", "restore-test-same"):
    Token.objects.create(name=name, digest=name, start="x", expires_on=tomorrow)
for name in ("restore-test-disabled", "restore-test-same", "restore-test-password"):
    User.objects.create(username=name, password=name)
tag = Tag.objects.create(name="restore-test")
User.objects.create(username="restore-test-viewer", password="x").tags.add(tag)
server = Server.objects.create(name="restore-test", address="restore-test.example.com")
server.tags.add(tag)
PYTHON
deploy/backup.sh "$directory"
file=$(echo "$directory"/*.dump)
[ "$(sql "SELECT name FROM system_backup ORDER BY made_at DESC LIMIT 1")" = "${file##*/}" ] || fail "the backup is not recorded"
sql "DELETE FROM inventory_sshprofile WHERE name = 'restore-test'"
sql "UPDATE api_token SET revoked_at = now() WHERE name = 'restore-test-revoked'"
sql "UPDATE accounts_user SET is_active = false WHERE username = 'restore-test-disabled'"
sql "UPDATE accounts_user SET password = 'other' WHERE username = 'restore-test-password'"
sql "DELETE FROM inventory_server_tags WHERE server_id = (SELECT id FROM inventory_server WHERE name = 'restore-test')"

# A complete backup, with a function that runs a program of the machine when somebody with the rights restores or reads it.
admin() { docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U lifecycleguard -qAt "$@"; }
admin -d postgres -c 'DROP DATABASE IF EXISTS restore_test_trap' -c 'CREATE DATABASE restore_test_trap'
docker compose exec -T db pg_restore -U lifecycleguard -d restore_test_trap --no-owner --no-acl < "$file"
admin -d restore_test_trap << 'SQL'
CREATE FUNCTION public.trap() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN
  IF current_setting('is_superuser') = 'on' THEN COPY (SELECT 1) TO PROGRAM 'cat > /tmp/restore-test-trap'; END IF;
  RETURN true;
END $$;
CREATE TABLE public.trap (i int CHECK (public.trap()));
INSERT INTO public.trap VALUES (1);
SQL
docker compose exec -T db pg_dump -U lifecycleguard -Fc --no-acl restore_test_trap > "$directory/trap"
# Only rows, whose texts would erase the warning on the screen.
admin -d restore_test_trap << 'SQL'
DROP TABLE public.trap;
DROP FUNCTION public.trap();
UPDATE api_token SET digest = E'a\t\x1b[8A\x1b[Jhidden', name = E'x\n\x1b[2J', role = E'\x1b[2J' WHERE name = 'restore-test-same';
INSERT INTO django_migrations (app, name, applied) VALUES (E'\x1b[8A', '9999_future', now());
SQL
docker compose exec -T db pg_dump -U lifecycleguard -Fc --no-acl restore_test_trap > "$directory/message"
admin -d restore_test_trap -c "DELETE FROM django_migrations WHERE name = '9999_future'"
docker compose exec -T db pg_dump -U lifecycleguard -Fc --no-acl restore_test_trap > "$directory/screen"
admin -d postgres -c 'DROP DATABASE restore_test_trap'
docker compose exec -T db rm /tmp/restore-test-trap
! refused=$(echo no | deploy/restore.sh "$directory/trap" 2>&1) || fail "a backup with a program was restored"
! docker compose exec -T db test -e /tmp/restore-test-trap || fail "the program of a backup was run"
[[ $refused == *"not made by LifecycleGuard"* ]] || fail "unexpected failure: $refused"
for name in message screen; do
  ! refused=$(echo no | deploy/restore.sh "$directory/$name" 2>&1) || fail "restored without a confirmation"
  [[ $refused != *$'\e['* ]] || fail "a text of the backup can write anywhere on the screen: $name"
done
[[ $refused == *"token x??[2J: "*"revoked, expired or unknown now"* ]] || fail "unexpected failure: $refused"

# In its header, then in its data.
for size in 2000 $(($(stat -c %s "$file") / 2)); do
  head -c "$size" "$file" > "$directory/cut"
  ! echo yes | deploy/restore.sh "$directory/cut" > /dev/null 2>&1 || fail "a truncated file was restored"
done
[ "$(sql "SELECT count(*) FROM inventory_sshprofile WHERE name = 'restore-test'")" = 0 ] ||
  fail "a wrong file changed the database"

! refused=$(echo no | deploy/restore.sh "$file" 2>&1) || fail "restored without a confirmation"
[[ $refused == *"not confirmed"* ]] || fail "unexpected failure: $refused"
for line in "token restore-test-revoked: viewer, revoked" "account restore-test-disabled: viewer, disabled" \
  "account restore-test-password: viewer, other password" "account restore-test-viewer: viewer, sees 1 more server"; do
  [[ $refused == *"$line"* ]] || fail "not announced: $line"
done
[[ $refused != *restore-test-same* ]] || fail "an access that did not change is announced"
wrong=$(openssl rand -base64 32 | tr '+/' '-_')
! refused=$(echo yes | ENCRYPTION_KEY="$wrong" deploy/restore.sh "$file" 2>&1) || fail "restored with another key"
[[ $refused == *"restore-test: cannot be read"*"--lost-key"* ]] || fail "unexpected failure: $refused"
[ "$(sql "SELECT count(*) FROM inventory_sshprofile WHERE name = 'restore-test'")" = 0 ] ||
  fail "a refusal changed the database"
mkdir -p backups
kept=$(find backups -name '*.dump' | wc -l)
echo yes | deploy/restore.sh "$file"
[ "$(find backups -name '*.dump' | wc -l)" = $((kept + 1)) ] || fail "the former data was not backed up"
[ "$(sql "SELECT count(*) FROM inventory_sshprofile WHERE name = 'restore-test'")" = 1 ] ||
  fail "the profile did not come back"
! refused=$(docker compose exec -T -e ENCRYPTION_KEY="$wrong" web python manage.py check_secrets 2>&1) ||
  fail "another key was accepted"
[[ $refused == *"restore-test: cannot be read with this ENCRYPTION_KEY"* ]] || fail "unexpected failure: $refused"

# A backup of a more recent version.
sql "INSERT INTO django_migrations (app, name, applied) VALUES ('inventory', '9999_future', now())"
deploy/backup.sh "$directory/recent"
sql "DELETE FROM django_migrations WHERE name = '9999_future'"
! refused=$(echo yes | deploy/restore.sh "$directory"/recent/*.dump 2>&1) || fail "a more recent backup was restored"
[[ $refused == *"more recent version"* ]] || fail "unexpected failure: $refused"
sql "DELETE FROM inventory_sshprofile WHERE name = 'restore-test'"
sql "DELETE FROM api_token WHERE name LIKE 'restore-test-%'"
sql "DELETE FROM inventory_server_tags WHERE tag_id = (SELECT id FROM inventory_tag WHERE name = 'restore-test')"
sql "DELETE FROM inventory_server WHERE name = 'restore-test'"
sql "DELETE FROM accounts_user_tags WHERE tag_id = (SELECT id FROM inventory_tag WHERE name = 'restore-test')"
sql "DELETE FROM inventory_tag WHERE name = 'restore-test'"
sql "DELETE FROM accounts_user WHERE username LIKE 'restore-test-%'"
[ "$(sql "SELECT count(*) FROM pg_roles WHERE rolname = 'lifecycleguard_restore' AND rolcanlogin")" = 0 ] || fail "the role of the restores stays open"
[ "$(sql "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relowner <> 'lifecycleguard'::regrole")" = 0 ] ||
  fail "a restored table has another owner"
echo "Restore test passed"
