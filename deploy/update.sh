#!/usr/bin/env bash
# Installs a published version, on the machine of the stack:
#   deploy/update.sh             the most recent one
#   deploy/update.sh v1.2.0      this one
#   deploy/update.sh --back      return to the version and the data of before the last update
#   deploy/update.sh --env       only add to .env the passwords that this version needs, for an update made by hand
#   deploy/update.sh --verify v1.2.0      only check the signature of a version that is already here
# See docs/update.md. Only a tag signed with the key of the project is installed, never a branch.
set -Eeuo pipefail
umask 022 # the user of the image has to read the code that git writes
export GIT_TERMINAL_PROMPT=0

SERVICES="db proxy web worker"
# The official one, the same as in system/releases.py.
SOURCE=https://github.com/valentintraen/LifecycleGuard.git
PUBLISHED=refs/published # the tags of this source, and nothing else
STATE=backups/last-update
PROGRESS=backups/update-in-progress # only there during an update, or after one that was killed
TAG='^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$'
GB=$((1024 * 1024 * 1024))

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

step() { echo "== $1"; }

sql() { docker compose exec -T db psql -v ON_ERROR_STOP=1 -U lifecycleguard -d postgres -qAt "$@" < /dev/null; }

manage() { docker compose exec -T "$1" python manage.py "${@:2}" < /dev/null; }

# "1.0.0rc2" in pyproject.toml is the tag "v1.0.0-rc2".
version_here() { sed -nE 's/^version = "([0-9.]+)(rc[0-9]+)?"$/v\1-\2/p' "${1:-pyproject.toml}" | sed 's/-$//'; }

# A candidate comes before its version: "~" is sorted before the end of the text.
sorted() { sed 's/-rc/~rc/' | sort -V | sed 's/~rc/-rc/'; }

is_newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n' "$1" "$2" | sorted | tail -1)" = "$1" ]; }

confirm() {
  local answer=""
  printf '%s Type "yes" to continue: ' "$1"
  read -r answer || true
  [ "$answer" = yes ] || fail "not confirmed: nothing was changed"
}

saved() { sed -n "s/^$1=//p" "$STATE"; }

check_machine() {
  local tool
  for tool in git docker flock sort ssh-keygen; do
    command -v "$tool" > /dev/null || fail "$tool is not installed"
  done
  docker compose version > /dev/null 2>&1 || fail "Docker Compose is not installed, or Docker does not answer"
  [ -f .env ] || fail ".env does not exist: this is not an installation"
  (umask 077 && mkdir -p backups)
  exec 9> backups/.update.lock
  flock -n 9 || fail "another update is running"
  [ -z "$(git status --porcelain --untracked-files=no)" ] ||
    fail "files of the application were modified: git status"
}

# The passwords that a version can need, and that an older one did not write.
PASSWORDS="APP_DB_PASSWORD BACKUP_DB_PASSWORD"

missing_passwords() {
  local name
  for name in $PASSWORDS; do
    grep -qE "^[[:space:]]*(export[[:space:]]+)?$name[[:space:]]*=[[:space:]]*[\"']?[^\"'[:space:]#]" .env || echo "$name"
  done
}

check_env() {
  [ -r .env ] || fail ".env cannot be read by this account"
  [ -z "$(missing_passwords)" ] || [ -w .env ] ||
    fail ".env cannot be written by this account, and needs $(missing_passwords | xargs): nothing was changed"
}

# Added at the end of the same file: its owner, its rights and its other lines do not change. No value is displayed.
complete_env() {
  local names name size text=""
  names=$(missing_passwords)
  [ -n "$names" ] || return 0
  size=$(stat -L -c %s .env)
  [ -z "$(tail -c 1 .env)" ] || text=$'\n'
  for name in $names; do
    text+="$name=$(head -c 24 /dev/urandom | od -An -vtx1 | tr -d ' \n')"$'\n'
  done
  if ! printf '%s' "$text" 2> /dev/null >> .env || [ -n "$(missing_passwords)" ]; then
    truncate -s "$size" .env || true # a disk that is full
    fail ".env could not be written: nothing was changed"
  fi
  echo "Added to .env, without displaying them: $(xargs <<< "$names")"
}

check_services() {
  local running service
  running=$(docker compose ps --status running --services)
  for service in $SERVICES; do
    grep -qx "$service" <<< "$running" || fail "$service is not running: start the stack first, docker compose ps -a"
  done
}

check_jobs() {
  local jobs
  jobs=$(docker compose exec -T db psql -U lifecycleguard -d lifecycleguard -qAt \
    -c "SELECT count(*) FROM jobs_job WHERE status = 'running'" < /dev/null)
  [ "$jobs" = 0 ] || fail "$jobs job(s) are running: wait for their end, page Job runs"
}

check_space() {
  local size free
  size=$(sql -c "SELECT pg_database_size('lifecycleguard')")
  free=$(($(docker compose exec -T db df -Pk /var/lib/postgresql/data < /dev/null | awk 'NR == 2 { print $4 }') * 1024))
  # A copy of the database, and a new image.
  [ "$free" -gt $((size + 2 * GB)) ] ||
    fail "not enough space for Docker: $((free / GB)) GB free, $(((size + 2 * GB) / GB + 1)) needed"
  free=$(($(df -Pk backups | awk 'NR == 2 { print $4 }') * 1024))
  [ "$free" -gt "$size" ] || fail "not enough space for the backup: $((free / GB)) GB free, $((size / GB + 1)) needed"
}

# check_signature REF VERSION: sets `commit` and `signer`. The keys are those of the installed version, never of the one to install.
check_signature() {
  local tag=$2 object
  keys=deploy/release-keys
  # Written by hand: for a version that did not have the keys, or after the loss of the key. See docs/release-key.md.
  if [ -f deploy/release-keys-new ]; then
    keys=deploy/release-keys-new
    echo "WARNING: the signature is compared with $keys, and not with the installed key" >&2
  fi
  grep -qE '^[^#]' "$keys" 2> /dev/null || fail "the key of the project is not here, in $keys: see docs/update.md"
  # Everything is then read from this object: a tag that is moved meanwhile changes nothing.
  object=$(git rev-parse --verify --quiet "$1") || fail "the version $tag does not exist"
  [ "$(git cat-file -t "$object")" = tag ] || fail "$tag is not signed: it is not installed"
  # A former version, with its signature, under a newer name.
  [ "$(git cat-file tag "$object" | sed -n '1,/^$/s/^tag //p')" = "$tag" ] || fail "$tag has the signature of another version"
  # Only signatures of SSH: another kind would be compared with the keys that this account trusts elsewhere.
  git cat-file tag "$object" | grep -qx -- '-----BEGIN SSH SIGNATURE-----' || fail "$tag is not signed: it is not installed"
  git -c gpg.program=false -c gpg.x509.program=false -c gpg.openpgp.program=false -c gpg.ssh.program=ssh-keygen \
    -c gpg.ssh.revocationFile= -c gpg.ssh.allowedSignersFile="$PWD/$keys" verify-tag "$object" > /dev/null 2>&1 ||
    fail "$tag is not signed with the key of the project: it is not installed. If the project changed its key, a version between
$(version_here) and this one may be needed first: see docs/release-key.md. This needs git 2.34 and OpenSSH 8.2, or later"
  signer=$(LC_ALL=C git -c gpg.ssh.program=ssh-keygen -c gpg.ssh.revocationFile= -c gpg.ssh.allowedSignersFile="$PWD/$keys" \
    verify-tag "$object" 2>&1 | grep -o 'SHA256:[A-Za-z0-9+/]*' | head -1)
  commit=$(git rev-parse --verify --quiet "$object^{commit}")
}

# Sets `target`: the version asked for, or the most recent one.
choose() {
  local tags own
  installed=$(version_here)
  [[ $installed =~ $TAG ]] || fail "the installed version is not known"
  step "Reading the published versions"
  # Apart from the tags of this machine: what the project withdrew is forgotten here too, and a local tag changes nothing.
  git fetch --quiet --no-tags --prune "$SOURCE" "+refs/tags/v*:$PUBLISHED/v*" || fail "the versions could not be read from $SOURCE"
  tags=$(git for-each-ref --format='%(refname)' "$PUBLISHED/" | sed "s#^$PUBLISHED/##" | grep -E "$TAG" | sorted) || fail "no version was found"
  if [ -n "$1" ]; then
    [[ $1 =~ $TAG ]] || fail "$1 is not a version, such as v1.2.0: a branch is never installed"
    grep -qx -- "$1" <<< "$tags" || fail "the version $1 does not exist"
    target=$1
  else
    # A candidate is only proposed to those who already have one.
    [[ $installed == *-rc* ]] || tags=$(grep -v -- '-rc' <<< "$tags") || fail "no version was found"
    target=$(tail -1 <<< "$tags")
  fi
  if ! is_newer "$target" "$installed"; then
    [ -z "$1" ] || [ "$target" = "$installed" ] ||
      fail "$target is older than $installed: deploy/update.sh --back returns to the former version"
    echo "Nothing to do: $installed is installed, and the most recent version found is $target."
    exit 0
  fi
  if ! (check_signature "$PUBLISHED/$target" "$target"); then
    # Never silently the one before: something is wrong with the most recent one.
    while read -r own; do
      [ -z "$1" ] && is_newer "$own" "$installed" && (check_signature "$PUBLISHED/$own" "$own") 2> /dev/null || continue
      echo "The last version that is well signed can be installed: deploy/update.sh $own" >&2
      break
    done < <(tac <<< "$tags")
    exit 1
  fi
  check_signature "$PUBLISHED/$target" "$target" 2> /dev/null
  own=$(git show "$commit:pyproject.toml" | version_here /dev/stdin)
  [ "$own" = "$target" ] || fail "the code of $target says that it is ${own:-another version}"
}

remember() {
  local web
  former_commit=$(git rev-parse HEAD)
  former_branch=$(git symbolic-ref --quiet --short HEAD || true)
  web=$(docker compose ps -q web)
  image=$(docker inspect -f '{{.Config.Image}}' "$web")
  stamp=$(date -u +%Y%m%d_%H%M%S)
  kept_image="${image%%:*}:before_$stamp"
  database="lifecycleguard_before_$stamp"
  docker tag "$(docker inspect -f '{{.Image}}' "$web")" "$kept_image"
  # Before anything changes: `--back` can then undo an update that was killed.
  write_state "$PROGRESS"
}

write_state() {
  printf '%s\n' "from=$installed" "to=$target" "commit=$former_commit" "branch=$former_branch" \
    "image=$image" "kept_image=$kept_image" "database=$database" "stamp=$stamp" > "$1.new"
  mv "$1.new" "$1"
}

exists() { [ "$(sql -c "SELECT count(*) FROM pg_database WHERE datname = '$1'")" = 1 ]; }

start_db() { docker compose up -d --no-build --wait --wait-timeout 120 db; }

# The code and the image of before. The branch too, if it did not move.
former_code() {
  if [ -n "$former_branch" ] && [ "$(git rev-parse --verify --quiet "refs/heads/$former_branch")" = "$former_commit" ]; then
    git checkout --quiet "$former_branch"
  else
    git checkout --quiet --detach "$former_commit"
  fi
  docker tag "$kept_image" "$image"
}

disconnect() {
  sql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'lifecycleguard'" > /dev/null
}

# former_data NAME: the current database is kept under this name. Both change, or none.
former_data() {
  disconnect
  sql -1 -c "ALTER DATABASE lifecycleguard RENAME TO $1" -c "ALTER DATABASE $database RENAME TO lifecycleguard"
}

start() {
  docker compose up -d --no-build --force-recreate migrate &&
    docker compose up -d --no-build --wait --wait-timeout 300 proxy &&
    docker compose restart proxy # it reads its configuration again
}

control() {
  local running service
  running=$(docker compose ps --status running --services)
  for service in $SERVICES; do
    grep -qx "$service" <<< "$running" || { echo "$service is not running" >&2 && return 1; }
  done
  docker compose exec -T web python -m config.healthcheck < /dev/null || return 1
  manage web migrate --check > /dev/null || { echo "a migration is missing" >&2 && return 1; }
  [ "$(docker compose exec -T web cat pyproject.toml < /dev/null | version_here /dev/stdin)" = "$1" ] ||
    { echo "the running version is not $1" >&2 && return 1; }
  for _ in $(seq 30); do
    manage worker run_worker --check > /dev/null 2>&1 && return 0
    sleep 2
  done
  echo "the worker does not answer" >&2
  return 1
}

by_hand() {
  echo "The former version could not be started again. See \"By hand\" in docs/update.md." >&2
  echo "Code: $former_commit. Image: $kept_image. Database: lifecycleguard or $database." >&2
  echo "Once the cause is corrected, deploy/update.sh --back tries again." >&2
}

phase=nothing
# close_roles DATABASE: the roles of the application lose their rights on this database, which nobody uses any more, and
# can no longer log in. The former version may not know them. If it does, its `migrate` opens them again.
close_roles() {
  local role database=lifecycleguard
  ! exists "$1" || database=$1
  for role in lifecycleguard_app lifecycleguard_backup; do
    docker compose exec -T db psql -qAt -v ON_ERROR_STOP=1 -U lifecycleguard -d "$database" -c "DO \$\$ BEGIN
      IF EXISTS (SELECT FROM pg_roles WHERE rolname = '$role') THEN DROP OWNED BY $role; ALTER ROLE $role NOLOGIN; END IF;
    END \$\$" < /dev/null
  done
}

# After a failure, Ctrl+C or a terminal that is closed: everything goes back to what it was.
abort() {
  trap '' INT TERM HUP
  trap - ERR
  set +e
  echo "FAILED: $1" >&2
  case $phase in
    nothing) echo "Nothing was changed." >&2 && exit 1 ;;
    code | stopped | copied) step "Going back to $installed" >&2 ;;
  esac
  if [ "$phase" != code ]; then
    docker compose logs --no-color --tail 20 migrate web >&2
    docker compose stop web worker migrate
  fi
  former_code || problem=1
  # The database may be stopped, or be the one that did not start.
  if [ "$phase" = copied ]; then
    { start_db && former_data "lifecycleguard_failed_$stamp" && close_roles "lifecycleguard_failed_$stamp"; } || problem=1
  fi
  # Never the former code on the data of the other version.
  if [ "$phase" != code ] && [ -z "${problem:-}" ]; then
    start && control "$installed" || problem=1
  fi
  if [ -n "${problem:-}" ]; then
    by_hand
    exit 2
  fi
  echo "$installed runs again, with its data." >&2
  [ "$phase" != copied ] || echo "The database of the failed update can be deleted:
  docker compose exec db dropdb -U lifecycleguard lifecycleguard_failed_$stamp" >&2
  rm -f "$PROGRESS"
  docker image rm "$kept_image" > /dev/null
  exit 1
}

update() {
  local others
  check_machine
  [ ! -f "$PROGRESS" ] || fail "the last update was interrupted: deploy/update.sh --back returns to the former version"
  check_env
  check_services
  choose "$1"
  check_jobs
  check_space
  echo "Installed: $installed"
  echo "To install: $target, signed with the key $signer of $keys, of $(git log -1 --format=%cs "$commit"), commit ${commit:0:12}"
  echo "The application stops for a few minutes. A backup is made first."
  confirm "Update to $target?"
  complete_env

  step "Backup"
  deploy/backup.sh || fail "no backup: nothing was changed"
  remember
  trap 'abort "interrupted"' INT TERM
  # Nobody reads the messages any more, and writing them could fail.
  trap 'exec > backups/update.log 2>&1; abort "the terminal was closed"' HUP
  trap 'abort "unexpected error, line $LINENO"' ERR
  step "Building $target: the application still runs"
  phase=code
  git checkout --quiet --detach "$commit" || abort "the code could not be changed"
  docker compose build --quiet || abort "the image could not be built"

  step "Stopping the application: the running jobs finish first"
  phase=stopped
  docker compose stop web worker
  disconnect
  sql -c "CREATE DATABASE $database TEMPLATE lifecycleguard" || abort "the database could not be copied"
  phase=copied
  step "Starting $target"
  start || abort "$target did not start"
  step "Checking"
  control "$target" || abort "$target does not work"
  mv "$PROGRESS" "$STATE"
  trap - ERR INT TERM HUP
  rm -f deploy/release-keys-new # the installed version has its own keys now

  echo "Updated: $target runs."
  manage web check_secrets || echo "WARNING: see above, some secrets have to be entered again" >&2
  echo "If something is wrong: deploy/update.sh --back. Once everything is right, free the space:"
  others=$(sql -c "SELECT datname FROM pg_database WHERE datname ~ '^lifecycleguard_(before|failed|undone)_'")
  while read -r own; do
    echo "  docker compose exec db dropdb -U lifecycleguard $own"
  done <<< "$others"
  echo "  docker image rm $kept_image"
}

# It can be run again after a failure: each step looks at what is already done.
back() {
  local undone from code has_copy=1
  check_machine
  if [ -f "$PROGRESS" ]; then
    STATE=$PROGRESS
    echo "The last update was interrupted before its end."
  fi
  [ -f "$STATE" ] || fail "no update to undo is known"
  installed=$(version_here) from=$(saved from)
  former_commit=$(saved commit) former_branch=$(saved branch) stamp=$(saved stamp)
  image=$(saved image) kept_image=$(saved kept_image) database=$(saved database)
  undone=lifecycleguard_undone_$stamp
  [ "$installed" = "$(saved to)" ] || [ "$installed" = "$from" ] ||
    fail "$installed is installed, and the last update was to $(saved to)"
  [[ $database =~ ^lifecycleguard_before_[0-9_]+$ ]] || fail "$STATE is not understood"
  docker image inspect "$kept_image" > /dev/null 2>&1 || fail "the image $kept_image was deleted: see docs/update.md"
  code=$(git rev-parse HEAD)
  if ! start_db; then
    former_code
    start_db || fail "the database does not start: docker compose logs db"
  fi
  if ! exists "$database"; then
    has_copy=""
    # Already exchanged, or an update that was interrupted before the copy: the data is the former one.
    [ "$STATE" = "$PROGRESS" ] || exists "$undone" ||
      fail "the former database was deleted: use the backup, see docs/backup.md"
  fi
  # After an interruption, a job that was cut stays "running": only a worker makes it advance.
  ! grep -qx worker <<< "$(docker compose ps --status running --services)" || check_jobs
  echo "Installed: $installed"
  echo "To return to: $from, with its data of ${stamp:0:8} at ${stamp:9:2}:${stamp:11:2} UTC"
  echo "WARNING: everything saved since then will no longer be in the application: collections, servers,"
  echo "accounts, decisions. The current database is kept under another name."
  confirm "Return to $from?"
  trap '' INT TERM HUP # a return that is half done would be worse than the wait
  trap 'by_hand; exit 2' ERR
  docker compose stop web worker migrate
  # The data first: when it cannot be exchanged, nothing has changed.
  if [ -n "$has_copy" ] && ! former_data "$undone"; then
    if [ "$STATE" = "$PROGRESS" ] || [ "$(git rev-parse HEAD)" != "$code" ]; then
      by_hand
      exit 2
    fi
    docker compose up -d --no-build --wait --wait-timeout 300 proxy
    fail "the database could not be exchanged: $installed runs again"
  fi
  former_code
  close_roles "$undone"
  start && control "$from" || { docker compose logs --no-color --tail 20 migrate web >&2 && by_hand && exit 2; }
  trap - ERR INT TERM HUP
  rm "$STATE"
  echo "$from runs again."
  if exists "$undone"; then
    echo "The other database is $undone. To delete it:"
    echo "  docker compose exec db dropdb -U lifecycleguard $undone"
  fi
}

# In a function: this file can change while it runs.
main() {
  [ $# -le 1 ] || [ "$#:$1" = 2:--verify ] || fail "usage: deploy/update.sh [version | --back | --env | --verify version]"
  cd "$(dirname "$0")/.."
  case ${1:-} in
    --back) back ;;
    --env)
      [ -f .env ] || fail ".env does not exist: use deploy/configure.sh"
      check_env
      complete_env
      ;;
    --verify)
      [[ ${2:-} =~ $TAG ]] || fail "usage: deploy/update.sh --verify v1.2.0"
      check_signature "refs/tags/$2" "$2"
      echo "$2 is signed with the key $signer of $keys: commit $commit"
      ;;
    -*) fail "usage: deploy/update.sh [version | --back | --env | --verify version]" ;;
    *) update "${1:-}" ;;
  esac
  exit 0
}

main "$@"
