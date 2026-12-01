#!/bin/sh
# Rotate the notesapp database password to the POSTGRES_PASSWORD now in .env.
#
# Why a script: the postgres image applies POSTGRES_PASSWORD only when it first
# creates the data volume. On an existing database, editing .env changes what
# the web app sends, not what PostgreSQL accepts. This runs ALTER ROLE on the
# live database, then recreates the containers so web picks up the new value.
#
# Usage, from the repo root with the stack running:
#   1. put a fresh POSTGRES_PASSWORD in .env (command in .env.example)
#   2. ./db/rotate_db_password.sh
#
# The new password never appears on a command line (host or container): it is
# passed as an environment variable and read inside psql with \set ... `printenv`.
set -eu
cd "$(dirname "$0")/.."

NEWPW=$(sed -n 's/^POSTGRES_PASSWORD=//p' .env | tail -n 1)
if [ "${#NEWPW}" -lt 32 ]; then
    echo "POSTGRES_PASSWORD in .env must be at least 32 characters" >&2
    exit 1
fi
export NEWPW

docker compose exec -T -e NEWPW db \
    psql -U notesapp -d notesapp -v ON_ERROR_STOP=1 -q <<'SQL'
\set pw `printenv NEWPW`
ALTER ROLE notesapp PASSWORD :'pw';
SQL
echo "notesapp role password changed."

docker compose up -d
