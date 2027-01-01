#!/usr/bin/env bash
# Tries update.sh in a temporary stack that is separate from any other one: an update, an update that fails, a build that
# fails, and a return to the former version. The former version is the current code too. About 7 minutes.
set -euo pipefail

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

source=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
export COMPOSE_PROJECT_NAME=lifecycleguard-update-test
clean() {
  if [ -d "$work/guard" ]; then
    (cd "$work/guard" && docker compose down --volumes --timeout 5 > /dev/null 2>&1) || true
  fi
  docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" | xargs -r docker volume rm > /dev/null || true
  docker images --format '{{.Repository}}:{{.Tag}}' "$COMPOSE_PROJECT_NAME" | xargs -r docker image rm > /dev/null || true
  rm -rf "$work"
}
trap clean EXIT

# Versions that exist nowhere else: the current code, then the same one with an error.
git clone --quiet "$source" "$work/code"
cd "$work/code"
git config user.name test
git config user.email test@example.com
# A key for this test only.
ssh-keygen -q -t ed25519 -N "" -C test -f "$work/key"
ssh-keygen -q -t ed25519 -N "" -C other -f "$work/other-key"
echo "releases namespaces=\"git\" $(cat "$work/key.pub")" > deploy/release-keys
git config gpg.format ssh
sign() { git -c user.signingkey="$1" tag -s -m "$2" "$2"; } # sign KEY TAG
release() {
  sed -i "s/^version = .*/version = \"$1\"/" pyproject.toml
  sed -i "/^name = \"lifecycleguard\"/{n;s/^version = .*/version = \"$1\"/}" uv.lock
  git add -A
  git commit --quiet -m "test: $2"
  sign "$work/key" "$2"
}
release 98.0.0 v98.0.0
release 99.0.0rc1 v99.0.0-rc1
cat > system/migrations/9999_wrong.py << 'PYTHON'
from django.db import migrations

last = "LAST"


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("system", last)]
    operations = [
        migrations.RunSQL("DELETE FROM inventory_sshprofile"),
        migrations.RunSQL("SELECT 1 / 0"),
    ]
PYTHON
last=$(basename "$(find system/migrations -name '0*.py' | sort | tail -1)" .py)
sed -i "s/LAST/$last/" system/migrations/9999_wrong.py
release 99.0.0rc2 v99.0.0-rc2
echo 'RUN false' >> Dockerfile
release 99.0.0rc10 v99.0.0-rc10
git branch v99.0.0
# Versions that must never be installed.
sign "$work/other-key" v99.1.0
git tag v99.2.0
git tag -f v1.0.0-rc0 > /dev/null
git tag -m "not signed" v99.3.0
git update-ref refs/tags/v99.4.0 "$(git rev-parse refs/tags/v99.0.0-rc1)"

git clone --quiet "$work/code" "$work/guard"
cd "$work/guard"
git checkout --quiet v98.0.0
deploy/configure.sh localhost > /dev/null
# A password that a former version did not write: the update adds it.
sed -i '/^BACKUP_DB_PASSWORD=/d' .env
chmod 640 .env
former_env=$(cat .env)
image="image: $COMPOSE_PROJECT_NAME"
printf '%s\n' 'services:' '  proxy:' '    ports: !override ["127.0.0.1:18080:80", "127.0.0.1:18443:443"]' \
  '  web:' "    $image" '  worker:' "    $image" '  migrate:' "    $image" > compose.override.yaml
docker compose up -d --build --quiet-build --wait --wait-timeout 180 proxy
sql() { docker compose exec -T db psql -v ON_ERROR_STOP=1 -U lifecycleguard -d lifecycleguard -qAt -c "$1"; }
has() { [ "$(sql "SELECT count(*) FROM information_schema.tables WHERE table_name = '$1'")" = 1 ]; }
runs() {
  [ "$(docker compose exec -T web sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)" = "$1" ] || fail "$1 does not run"
  [ "$(curl -fsSk https://localhost:18443/health/)" = ok ] || fail "/health/ with $1"
}
sql 'CREATE TABLE before_update ()'

# The official address leads to the versions of this test, on this machine only.
git config url."$work/code".insteadOf https://github.com/valentintraen/LifecycleGuard.git
update() { deploy/update.sh "$@"; }
refuses() { # refuses TEXT ARGUMENTS
  local text=$1 answer
  shift
  ! answer=$(echo no | update "$@" 2>&1) || fail "accepted: $*"
  [[ $answer == *"$text"* ]] || fail "unexpected answer: $answer"
  runs 98.0.0
}
refuses "not confirmed" v99.0.0-rc1
refuses "is never installed" main
refuses "does not exist" v97.0.0
refuses "does not exist" v99.0.0 # a branch
echo "# x" >> README.md
refuses "were modified" v99.0.0-rc1
git checkout --quiet README.md
refuses "not signed with the key" v99.1.0
refuses "is not signed" v99.2.0
refuses "is not signed" v99.3.0
refuses "signature of another version" v99.4.0
refuses "is older than" v1.0.0-rc0
# After the loss of the key, somebody writes the new one by hand: it replaces the installed one.
echo "# no key" > deploy/release-keys-new
refuses "the key of the project is not here" v99.0.0-rc1
echo "releases namespaces=\"git\" $(cat "$work/other-key.pub")" > deploy/release-keys-new
refuses "not signed with the key" v99.0.0-rc1
refuses "the code of v99.1.0 says that it is" v99.1.0
rm deploy/release-keys-new
update --verify v99.0.0-rc1 | grep -q "is signed with the key" || fail "a good signature is refused"
# They would be the most recent ones. Withdrawn at the source, they disappear here too.
git -C "$work/code" tag -d v99.1.0 v99.2.0 v99.3.0 v99.4.0 > /dev/null
[ -z "$(ls backups/*.dump 2> /dev/null)" ] || fail "a backup was made before the confirmation"

# interrupted SIGNAL: sends it to an update to 99.0.0-rc1, when the new version starts.
interrupted() {
  local pid
  echo yes > "$work/yes"
  deploy/update.sh v99.0.0-rc1 < "$work/yes" > "$work/log" 2>&1 &
  pid=$!
  until grep -q '^== Starting' "$work/log"; do
    kill -0 $pid 2> /dev/null || fail "the update stopped too early: $(tail -5 "$work/log")"
    sleep 0.2
  done
  kill "-$1" $pid
  ! wait $pid || fail "an update that was interrupted succeeded"
  flock backups/.update.lock true # what it had started ends too
}

echo "--- terminal that is closed during an update"
interrupted HUP
grep -q "v98.0.0 runs again, with its data." backups/update.log || fail "unexpected answer: $(cat backups/update.log)"
runs 98.0.0
has before_update || fail "the data was lost"

echo "--- update that is killed"
interrupted KILL
! answer=$(echo yes | update v99.0.0-rc1 2>&1) || fail "an update was accepted after another one that was killed"
[[ $answer == *"was interrupted"* ]] || fail "unexpected answer: $answer"
echo yes | update --back
runs 98.0.0
has before_update || fail "the data was lost"
rm backups/*.dump

echo "--- .env that cannot be written"
# The updates that were interrupted added it.
sed -i '/^BACKUP_DB_PASSWORD=/d' .env
chmod 440 .env
if [ "$(id -u)" != 0 ]; then
  refuses "cannot be written" v99.0.0-rc1
fi
chmod 640 .env

echo "--- update"
answer=$(echo yes | update v99.0.0-rc1 2>&1) || fail "$answer"
password=$(sed -n 's/^BACKUP_DB_PASSWORD=//p' .env)
[ ${#password} = 48 ] || fail "no password was added to .env"
[[ $answer == *"Added to .env"* && $answer != *"$password"* ]] || fail "the password is displayed, or was not added"
[ "$(stat -c %a .env)" = 640 ] || fail "the rights of .env changed"
[ "$(head -n -1 .env)" = "$former_env" ] || fail "the other lines of .env changed"
runs 99.0.0rc1
has before_update || fail "the data was lost"
[ "$(find backups -name '*.dump' | wc -l)" = 1 ] || fail "no backup"
sql 'CREATE TABLE after_update ()'

former_env=$(cat .env)

echo "--- update that fails in a migration"
! answer=$(echo yes | update v99.0.0-rc2 2>&1) || fail "a wrong version was installed"
[[ $answer == *"v99.0.0-rc1 runs again, with its data."* ]] || fail "unexpected answer: $answer"
runs 99.0.0rc1
has after_update || fail "the data was lost"

echo "--- build that fails, and the most recent version by default: rc10 comes after rc2"
started=$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q web)")
! answer=$(echo yes | update 2>&1) || fail "a wrong version was installed"
[[ $answer == *"To install: v99.0.0-rc10"*"the image could not be built"* ]] || fail "unexpected answer: $answer"
runs 99.0.0rc1
[ "$started" = "$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q web)")" ] ||
  fail "the application was stopped for a build that failed"

echo "--- return that cannot exchange the databases"
undone=lifecycleguard_undone_$(sed -n 's/^stamp=//p' backups/last-update)
docker compose exec -T db createdb -U lifecycleguard "$undone"
! answer=$(echo yes | update --back 2>&1) || fail "a return that failed was accepted"
[[ $answer == *"v99.0.0-rc1 runs again"* ]] || fail "unexpected answer: $answer"
runs 99.0.0rc1
has after_update || fail "the data was lost"
docker compose exec -T db dropdb -U lifecycleguard "$undone"

echo "--- return to the former version"
echo yes | update --back
runs 98.0.0
{ has before_update && ! has after_update; } || fail "the data is not that of the former version"
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "files were changed"
[ "$(cat .env)" = "$former_env" ] || fail "a password that exists was replaced"
echo "Update test passed"
