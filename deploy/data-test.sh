#!/usr/bin/env bash
# Follows fictional data through an update, a failure, restorations and a return, in a temporary stack that is separate
# from any other one, and without a way out. About 5 minutes: deploy/data-test.sh <tag or commit of the former version>
set -euo pipefail

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

[ $# -eq 1 ] || fail "usage: deploy/data-test.sh <tag or commit>"
source=$(cd "$(dirname "$0")/.." && pwd)
former=$(git -C "$source" rev-parse --verify "$1^{commit}")
work=$(mktemp -d)
export COMPOSE_PROJECT_NAME=lifecycleguard-data-test
# In the image of this test: nothing is downloaded.
as_root() { docker run --rm --network none --user 0 --volume "$work/own:/own" "$COMPOSE_PROJECT_NAME" "$@"; }

clean() {
  for folder in "$work/guard" "$work/other"; do
    [ ! -d "$folder" ] || (cd "$folder" && docker compose down --volumes --timeout 5 > /dev/null 2>&1) || true
  done
  # Its files belong to the account of the container.
  [ ! -d "$work/own" ] || as_root sh -c "find /own -mindepth 1 -delete; chown $(id -u) /own" || true
  docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" | xargs -r docker volume rm > /dev/null || true
  docker images --format '{{.Repository}}:{{.Tag}}' "$COMPOSE_PROJECT_NAME" | xargs -r docker image rm > /dev/null || true
  rm -rf "$work"
}
trap clean EXIT

git clone --quiet "$source" "$work/code"
cd "$work/code"
git config user.name test
git config user.email test@example.com
# A key for this test only.
ssh-keygen -q -t ed25519 -N "" -C test -f "$work/key"
echo "releases namespaces=\"git\" $(cat "$work/key.pub")" > deploy/release-keys
release() {
  sed -i "s/^version = .*/version = \"$1\"/" pyproject.toml
  sed -i "/^name = \"lifecycleguard\"/{n;s/^version = .*/version = \"$1\"/}" uv.lock
  git add -A
  git commit --quiet -m "test: $2"
  git -c gpg.format=ssh -c user.signingkey="$work/key" tag -s -m "$2" "$2"
}
release 99.0.0rc1 v99.0.0-rc1
last=$(basename "$(find system/migrations -name '0*.py' | sort | tail -1)" .py)
cat > system/migrations/9999_wrong.py << PYTHON
from django.db import migrations


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("system", "$last")]
    operations = [
        migrations.RunSQL("DELETE FROM audit_auditentry"),
        migrations.RunSQL("SELECT 1 / 0"),
    ]
PYTHON
release 99.0.0rc2 v99.0.0-rc2

overrides() {
  local image="image: $COMPOSE_PROJECT_NAME"
  printf '%s\n' 'services:' '  proxy:' '    ports: !override ["127.0.0.1:18090:80", "127.0.0.1:18453:443"]' \
    '  web:' "    $image" '  worker:' "    $image" '  migrate:' "    $image" \
    'networks:' '  egress:' '    internal: true' > compose.override.yaml
}
sql() { docker compose exec -T db psql -v ON_ERROR_STOP=1 -U lifecycleguard -d lifecycleguard -qAt "$@" < /dev/null; }
runs() {
  [ "$(docker compose exec -T web sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml < /dev/null)" = "$1" ] || fail "$1 does not run"
  [ "$(curl -fsSk https://localhost:18453/health/)" = ok ] || fail "/health/ with $1"
}
TABLES="accounts_user inventory_sshprofile inventory_tag inventory_server collect_installation exemptions_exemption
nvd_vulnerability audit_auditentry"
data() { # the same text for the same rows, whatever their order
  local table
  for table in $TABLES; do
    echo "$table $(sql -c "SELECT count(*), md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM $table t")"
  done
}
# The worker writes in the audit log too: when it changes, say which line.
same_data() { [ "$(data)" = "$before" ] || fail "$1: the data changed: $(diff <(echo "$before") <(data))
$(sql -c "SELECT action, object_name, details FROM audit_auditentry ORDER BY id DESC LIMIT 2")"; }
# With a more recent version, a table can have more columns: the rows that matter are read one by one.
values() {
  docker compose exec -T web python manage.py shell -v 0 << 'PYTHON'
from accounts.models import User
from audit.models import AuditEntry
from collect.models import Installation
from config.crypto import decrypt
from exemptions.models import Exemption
from inventory.models import Server, SSHProfile
from nvd.models import Vulnerability

print(*User.objects.order_by("username").values_list("username", "role", "password"))
print(*((row.name, decrypt(row.encrypted_secret)) for row in SSHProfile.objects.filter(name__startswith="data-")))
print(*Server.objects.order_by("name").values_list("name", "address", "tags__name", "host_key"))
print(*Installation.objects.order_by("pk").values_list("server__name", "component__name", "version", "ended_at"))
print(*Exemption.objects.values_list("cve", "version", "reason", "author_name", "state"))
print(*Vulnerability.objects.order_by("cve").values_list("cve", "status", "content"))
print(*AuditEntry.objects.filter(object_name__startswith="data-").order_by("pk").values_list("created_at", "author_name", "action"))
PYTHON
}
same_values() { [ "$(values)" = "$known" ] || fail "$1: other values: $(diff <(echo "$known") <(values))"; }

git clone --quiet "$work/code" "$work/guard"
cd "$work/guard"
git checkout --quiet --detach "$former"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)
deploy/configure.sh localhost > /dev/null
overrides
# The official address leads to the versions of this test, on this machine only.
git config url."$work/code".insteadOf https://github.com/valentintraen/LifecycleGuard.git
docker compose up -d --build --quiet-build --wait --wait-timeout 180 proxy
docker compose exec -T web python manage.py shell -v 0 << 'PYTHON'
from django.utils import timezone

from accounts.models import User
from audit.log import record
from catalog.models import Component
from collect.models import Installation
from config.crypto import encrypt
from exemptions.models import Exemption
from inventory.models import Server, ServerTag, SSHProfile, Tag
from nvd.models import Vulnerability

now = timezone.now()
admin = User(username="data-admin", role="admin")
admin.set_password("fictional-password-1")
admin.save()
User.objects.create(username="data-viewer", role="viewer", password="!")
profile = SSHProfile.objects.create(name="data-profile", username="x", encrypted_secret=encrypt("fictional-é-secret"))
tag = Tag.objects.create(name="data-tag")
components = list(Component.objects.order_by("pk")[:5])
for number in range(20):
    server = Server.objects.create(name=f"data-{number:02}", address=f"192.0.2.{number + 1}", profile=profile, is_suspended=True)
    ServerTag.objects.create(server=server, tag=tag)
    record(admin, "server created", server, {"address": ["", server.address]})
    for component in components:
        ended = now if number % 7 == 0 else None
        Installation.objects.create(server=server, component=component, origin="package", name="x", version="1.0",
                                    full_version="1.0-1", first_seen=now, last_seen=now, ended_at=ended)
for number in range(200):
    Vulnerability.objects.create(cve=f"CVE-2026-{number:04}", status="Analyzed", modified_at=now, published_at=now,
                                 content={"configurations": [number]})
Exemption.objects.create(component=components[0], source="package", origin="package", version="1.0", cve="CVE-2026-0001",
                         reason="Fictional", state={"severity": "high"}, author=admin, author_name="data-admin", created_at=now,
                         closed_at=now, closing="undone")  # an open one would be checked again by the worker
PYTHON
before=$(data) known=$(values)
[ "$(grep -c . <<< "$known")" = 7 ] || fail "the data is not complete: $known"
deploy/backup.sh "$work/former" > /dev/null

# The former version only knows the key of the project: the one of this test is written by hand.
cp "$work/code/deploy/release-keys" deploy/release-keys-new
echo "--- update that fails halfway"
! answer=$(echo yes | deploy/update.sh v99.0.0-rc2 2>&1) || fail "a wrong version was installed"
[[ $answer == *"runs again, with its data."* ]] || fail "unexpected answer: $answer"
runs "$version"
same_data "after a failure"
same_values "after a failure"

echo "--- update"
echo yes | deploy/update.sh v99.0.0-rc1 > "$work/log" 2>&1 || fail "$(tail -20 "$work/log")"
runs 99.0.0rc1
same_values "after the update"
docker compose exec -T web python manage.py check_secrets < /dev/null
[ "$(sql -c "SELECT count(DISTINCT usename) FROM pg_stat_activity WHERE datname = 'lifecycleguard' AND usename = 'lifecycleguard_app'")" = 1 ] ||
  fail "the application does not use its own role"
[ "$(sql -c "SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication FROM pg_roles WHERE rolname = 'lifecycleguard_app'")" = f ] ||
  fail "the role has too many rights"
kept=$(sed -n 's/^database=//p' backups/last-update)
[ "$(sql -c "SELECT has_database_privilege('lifecycleguard_app', '$kept', 'CONNECT')")" = f ] || fail "the former database is open"
deploy/backup.sh "$work/recent" > /dev/null

echo "--- backup of the application"
# The folder belongs to the account of the container: a container gives it.
mkdir "$work/own"
as_root chown 10001:10001 /own
as_root chmod 700 /own # as docs/backup.md says
echo "BACKUP_DIR=$work/own" >> .env
docker compose up -d --no-build --wait proxy
docker compose exec -T web python manage.py shell -v 0 -c "
from jobs.services import enqueue_alone
from system.models import BackupSettings
BackupSettings.objects.update_or_create(pk=1, defaults={'folder': 'daily'})
enqueue_alone(None, 'backup')" < /dev/null
for _ in $(seq 60); do
  [ "$(sql -c "SELECT count(*) FROM jobs_job WHERE type = 'backup' AND status IN ('queued', 'running')")" != 0 ] || break
  sleep 1
done
[ "$(sql -c "SELECT status FROM system_backup WHERE origin = 'job'")" = good ] ||
  fail "backup of the application: $(sql -c "SELECT status, failure FROM system_backup WHERE origin = 'job'")"
own=$work/own/daily/$(sql -c "SELECT name FROM system_backup WHERE origin = 'job'")
[ "$(docker compose exec -T worker stat -c '%a %u' "/backups/daily/${own##*/}" < /dev/null)" = "600 10001" ] || fail "rights of the file"
docker compose exec -T web test ! -e /backups < /dev/null || fail "web has the folder of the backups"
docker compose exec -T web sh -c '[ -z "${BACKUP_DB_PASSWORD:-}" ]' < /dev/null || fail "web has the password of the backups"
[ "$(sql -c "SELECT has_table_privilege('lifecycleguard_backup', 'audit_auditentry', 'INSERT, UPDATE, DELETE, TRUNCATE')")" = f ] ||
  fail "the account of the backups can write"

restored() { # restored FILE NAME
  sql -c "DELETE FROM audit_auditentry" -c "DELETE FROM exemptions_exemption_installations" -c "DELETE FROM exemptions_exemption"
  echo yes | deploy/restore.sh "$1" > "$work/log" 2>&1 || fail "$2: $(tail -20 "$work/log")"
  runs 99.0.0rc1
  same_values "$2"
  docker compose exec -T web python manage.py shell -v 0 -c "
from inventory.models import Tag
Tag.objects.create(name='data-written').delete()" < /dev/null || fail "$2: the application cannot write"
}
echo "--- restorations on the same machine"
restored "$(echo "$work"/former/*.dump)" "backup of the former version"
restored "$(echo "$work"/recent/*.dump)" "backup of this version"
[ -r "$own" ] && fail "anybody can read the backup of the application"
restored "$own" "backup of the application"

echo "--- return"
echo yes | deploy/update.sh --back > "$work/log" 2>&1 || fail "$(tail -20 "$work/log")"
runs "$version"
same_data "after the return"
same_values "after the return"
if [ "$(sql -c "SELECT count(*) FROM pg_stat_activity WHERE usename = 'lifecycleguard_app'")" = 0 ]; then
  [ "$(sql -c "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'lifecycleguard_app'")" = f ] || fail "the role can still connect"
  undone=$(sql -c "SELECT datname FROM pg_database WHERE datname LIKE 'lifecycleguard_undone_%'" | tail -1)
  [ -n "$undone" ] || fail "no database of the version that was left"
  for name in lifecycleguard "$undone"; do
    left=$(docker compose exec -T db psql -qAt -U lifecycleguard -d "$name" -c "SELECT count(*) FROM pg_class
      WHERE relacl::text LIKE '%lifecycleguard_app%' OR relacl::text LIKE '%lifecycleguard_backup%'" < /dev/null)
    [ "$left" = 0 ] || fail "rights left in $name: $left"
  done
fi

echo "--- restorations on an empty machine"
docker compose down --volumes --timeout 5 > /dev/null 2>&1
key=$(sed -n 's/^ENCRYPTION_KEY=//p' .env)
git clone --quiet --branch v99.0.0-rc1 "$work/code" "$work/other" 2> /dev/null
cd "$work/other"
deploy/configure.sh localhost > /dev/null
sed -i "s|^ENCRYPTION_KEY=.*|ENCRYPTION_KEY=$key|" .env
overrides
wrong=$(openssl rand -base64 32 | tr '+/' '-_')
! answer=$(echo yes | ENCRYPTION_KEY="$wrong" deploy/restore.sh "$work"/recent/*.dump 2>&1) || fail "restored with another key"
[[ $answer == *"data-profile: cannot be read with this ENCRYPTION_KEY"* ]] || fail "unexpected answer: $answer"
# Nothing was started before, as docs/backup.md says.
echo yes | deploy/restore.sh "$own" > "$work/log" 2>&1 || fail "empty machine: $(tail -20 "$work/log")"
runs 99.0.0rc1
same_values "empty machine"
state=$(docker compose exec -T web python manage.py shell -v 0 -c "
from system.backups import failure, state
print(state()[1], failure())" < /dev/null)
[ "$state" = "Recorded None" ] || fail "a good backup is told as failed: $state"
restored "$(echo "$work"/former/*.dump)" "backup of the former version, empty machine"
restored "$(echo "$work"/recent/*.dump)" "backup of this version, empty machine"
echo "Data test passed"
