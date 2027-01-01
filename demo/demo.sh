#!/usr/bin/env bash
# A demonstration with fictional servers, beside any real installation: see demo/README.md.
#   demo/demo.sh up      create it (the first time, about 10 minutes and 500 MB to download)
#   demo/demo.sh down    delete it, with its data
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
readonly PROJECT=lifecycleguard-demo
readonly CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/lifecycleguard-demo"
readonly ENV_FILE="$CACHE/env"
readonly DUMP="$CACHE/public-data.dump"
export DEMO_PORT="${DEMO_PORT:-8443}"

say() { echo "==> $*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }

# What the shell exports is stronger than --env-file: never the secrets of a real installation.
UNSET=()
for name in $(grep -ohE '\$\{[A-Z_]+' compose.yaml demo/compose.yaml | tr -d '${' | sort -u); do
  [ "$name" = DEMO_PORT ] || UNSET+=(-u "$name")
done
readonly UNSET

# The only way to call docker compose here: never without the name of the project.
compose() {
  env -u COMPOSE_FILE -u COMPOSE_PROJECT_NAME -u COMPOSE_PROFILES "${UNSET[@]}" docker compose \
    --project-name "$PROJECT" --env-file "$ENV_FILE" -f compose.yaml -f demo/compose.yaml "$@"
}
# In a container of its own: the image has nothing of the demonstration.
seed() {
  # Without its value: everybody can read the arguments of a command.
  DEMO_PASSWORD=$(sed -n 's/^DEMO_PASSWORD=//p' "$ENV_FILE") \
    compose run --rm --no-deps -T --volume "$PWD/demo:/app/demo:ro" \
    --env DEMO_PASSWORD --env DEMO_PORT worker python -m demo.seed "$@"
}
sql() { compose exec -T db psql -U lifecycleguard -d lifecycleguard -AtX -v ON_ERROR_STOP=1 "$@"; }
exists() { [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")$(
  docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]; }

random() { LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c "$1" || true; }
write_env() {
  mkdir -p "$CACHE"
  [ -f "$ENV_FILE" ] && return
  (
    umask 077
    {
      echo SITE_HOST=localhost
      for name in SECRET_KEY DB_PASSWORD APP_DB_PASSWORD BACKUP_DB_PASSWORD; do
        echo "$name=$(random 50)"
      done
      echo "ENCRYPTION_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
      echo "DEMO_PASSWORD=Demo-$(random 12)"
    } > "$ENV_FILE"
  )
}

# The tables of demo/tables.txt, and nothing else: what the public sites publish.
save_public() {
  local options=()
  while read -r table; do options+=(--table "public.$table"); done < demo/tables.txt
  compose exec -T db pg_dump -U lifecycleguard -d lifecycleguard --format=custom --data-only \
    "${options[@]}" > "$DUMP.part"
  mv "$DUMP.part" "$DUMP"
}
restore_public() {
  # Written by the migrations: the row of the index of the names.
  sql -c "TRUNCATE $(paste -sd, demo/tables.txt) CASCADE" > /dev/null
  compose exec -T db pg_restore -U lifecycleguard -d lifecycleguard --data-only --exit-on-error \
    --single-transaction < "$DUMP"
  sql -c "ANALYZE" > /dev/null
}
import_public() {
  say "Download of the public data: CVEs, EPSS scores and ends of life"
  local network="${PROJECT}_demo-import" worker
  worker=$(compose ps -q worker)
  docker network create --label "com.docker.compose.project=$PROJECT" "$network" > /dev/null
  docker network connect "$network" "$worker"
  seed import
  wait_for has-data 1800
  docker network disconnect "$network" "$worker"
  docker network rm "$network" > /dev/null
}

# wait_for STEP SECONDS
wait_for() {
  local end=$((SECONDS + $2)) code
  while true; do
    code=0
    seed "$1" || code=$?
    [ "$code" -eq 0 ] && return
    [ "$code" -eq 3 ] || fail "$1"
    [ "$SECONDS" -lt "$end" ] || fail "$1: not finished after $2 seconds"
    sleep 5
  done
}

up() {
  exists && fail "The demonstration already exists. Delete it first: demo/demo.sh down"
  write_env
  say "Build and start"
  compose build --quiet web
  compose up -d --wait db
  compose run --rm -T migrate > /dev/null
  seed check
  if [ -s "$DUMP" ]; then
    say "Public data already downloaded, from $DUMP"
    restore_public
    compose up -d --wait --no-deps worker
  else
    compose up -d --wait --no-deps worker
    import_public
    save_public
  fi
  say "Fictional servers"
  seed create
  say "Comparison of their software with the CVEs"
  wait_for is-ready 900
  seed finish
  compose up -d --wait proxy
  say "Ready: https://localhost:$DEMO_PORT (the browser does not know its certificate)"
  say "Accounts: admin, morgan (manager), alex and sam (viewers), jo and kim (without a tag)"
  say "Password of all of them: $(sed -n 's/^DEMO_PASSWORD=//p' "$ENV_FILE")"
}

down() {
  write_env
  compose down --volumes --remove-orphans
  exists && fail "Something of the demonstration is still there"
  say "Deleted. The public data stays in $CACHE, for the next time."
}

case "${1:-}" in
  up | down) "$1" ;;
  *) sed -n '2,4s/^# //p' "$0"; exit 1 ;;
esac
