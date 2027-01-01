#!/bin/sh
# Data from earlier versions belongs to root. Hand over the files Netwatch writes, by
# name, then run without root. People keep other things in this folder too (a compose
# file, .env, another container's data), and those never change owner.
set -e
data="${NETWATCH_DATA_DIR:-/data}"

as_netwatch() { setpriv --reuid=netwatch --regid=netwatch --clear-groups "$@"; }
warn() { echo "WARNING: $*" >&2; }

# sh has no local variables, so nothing below may reuse "dir" or "pattern".
# own_files DIR NAME...: root's regular files with these names, directly in DIR.
# Links are not followed, and a PostgreSQL folder is never entered.
own_files() {
  dir=$1; shift
  if [ -L "$dir" ] || [ ! -d "$dir" ] || [ -e "$dir/PG_VERSION" ]; then return 0; fi
  for pattern; do
    find "$dir" -xdev -mindepth 1 -maxdepth 1 -type f -user 0 -name "$pattern" \
      -exec chown -h netwatch:netwatch {} + 2>/dev/null || true
  done
}
# own_folder DIR NAME...: a subfolder Netwatch itself made, and its files.
own_folder() {
  if [ -L "$1" ] || [ ! -d "$1" ] || [ -e "$1/PG_VERSION" ]; then return 0; fi
  find "$1" -xdev -maxdepth 0 -user 0 -exec chown -h netwatch:netwatch {} + 2>/dev/null || true
  own_files "$@"
}
# A test file is the only sure check: a read-only disk still looks writable to root.
# shellcheck disable=SC2016
try_folder='f=$(mktemp "$1/.write-XXXXXX") && rm -f "$f"'
# Makes what this user owns readable and writable again, such as after a restored backup.
# shellcheck disable=SC2016
repair='cd "$1" || exit 0
  [ ! -O backups ] || [ -w backups ] || chmod u+rwx backups
  for file in . netwatch.db netwatch.db-wal netwatch.db-shm .cookie_secret; do
    [ ! -O "$file" ] || { [ -r "$file" ] && [ -w "$file" ]; } || chmod u+rwX "$file"
  done'

run() {
  sh -c "$repair" sh "$data" 2>/dev/null || true
  if ! sh -c "$try_folder" sh "$data" 2>/dev/null; then
    warn "Netwatch cannot write to $data. If the container drops all capabilities," \
      "set user: \"10001:10001\" and give that folder to 10001."
  fi
  exec netwatch "$@"
}

[ "$(id -u)" = 0 ] || run "$@"

mkdir -p "$data"
data=$(readlink -f "$data") # The data folder itself may be a link.

# Asked before anything changes owner: under cap_drop ALL, root needs to keep the files.
if ! as_netwatch true 2>/dev/null; then
  warn "this container may not change user, so Netwatch keeps running as root. Allow CHOWN," \
    "DAC_OVERRIDE, FOWNER, SETGID and SETUID, or set user: \"10001:10001\" and give it $data."
  run "$@"
fi

# --- What Netwatch writes ---
as_netwatch sh -c "$try_folder" sh "$data" 2>/dev/null ||
  chown -h netwatch:netwatch "$data" 2>/dev/null || true
own_files "$data" netwatch.db netwatch.db-wal netwatch.db-shm netwatch.db-journal \
  'netwatch.db.pre-restore*' netwatch.db.importing .cookie_secret '.cookie_secret.*'
own_folder "$data/backups" 'netwatch-schema*'
# ----------------------------
as_netwatch sh -c "$repair" sh "$data" 2>/dev/null || true

# Some network shares refuse a change of owner. Those installs worked as root, so they still do.
for dir in "$data" "$data/backups"; do
  if [ -d "$dir" ] && ! as_netwatch sh -c "$try_folder" sh "$dir" 2>/dev/null; then
    warn "user netwatch cannot write to $dir, so Netwatch keeps running as root. Give that" \
      "folder and Netwatch's files in it to user 10001."
    run "$@"
  fi
done
for file in netwatch.db netwatch.db-wal netwatch.db-shm .cookie_secret; do
  # shellcheck disable=SC2016
  if [ -e "$data/$file" ] &&
    ! as_netwatch sh -c '[ -r "$1" ] && : >>"$1"' sh "$data/$file" 2>/dev/null; then
    warn "user netwatch cannot use $data/$file, so Netwatch keeps running as root. Give that" \
      "file to user 10001."
    run "$@"
  fi
done
export HOME="$data"
exec setpriv --reuid=netwatch --regid=netwatch --clear-groups netwatch "$@"
