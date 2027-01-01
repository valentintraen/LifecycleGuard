#!/usr/bin/env bash
# Creates .env with random secrets: deploy/configure.sh <host name>. An existing file never changes.
set -euo pipefail
umask 077

fail() {
  echo "FAILED: $1" >&2
  exit 1
}

[[ $# -eq 1 && "$1" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] ||
  fail "usage: deploy/configure.sh guard.example.com (lower case, without https://)"
cd "$(dirname "$0")/.."
[ ! -e .env ] || fail ".env already exists: change it by hand"
command -v openssl > /dev/null || fail "openssl is not installed"

# Read before the file is created: a failure leaves nothing behind.
secret_key=$(openssl rand -hex 40)
db_password=$(openssl rand -hex 24)
app_db_password=$(openssl rand -hex 24)
backup_db_password=$(openssl rand -hex 24)
encryption_key=$(openssl rand -base64 32 | tr '+/' '-_')
content=$(sed -e "s/^SITE_HOST=.*/SITE_HOST=$1/" -e "s/^SECRET_KEY=.*/SECRET_KEY=$secret_key/" \
  -e "s/^DB_PASSWORD=.*/DB_PASSWORD=$db_password/" \
  -e "s/^APP_DB_PASSWORD=.*/APP_DB_PASSWORD=$app_db_password/" \
  -e "s/^BACKUP_DB_PASSWORD=.*/BACKUP_DB_PASSWORD=$backup_db_password/" \
  -e "s/^ENCRYPTION_KEY=.*/ENCRYPTION_KEY=$encryption_key/" .env.example)
printf '%s\n' "$content" > .env
echo "Created: .env. Keep a copy of ENCRYPTION_KEY in a safe place, away from the backups."
