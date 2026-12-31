#!/bin/sh
# Data from earlier versions belongs to root. Hand it over once, then run without root.
set -e
data="${NETWATCH_DATA_DIR:-/data}"

# Looks at the folder and the files Netwatch writes. Anything else in there does not matter.
# Repairs the mode of what this user owns. Fails when one is neither writable nor owned.
# shellcheck disable=SC2016
ready='cd "$1" || exit 1
  [ ! -O backups ] || [ -w backups ] || chmod u+rwx backups
  for file in . netwatch.db netwatch.db-wal netwatch.db-shm .cookie_secret; do
    [ -e "$file" ] || continue
    if [ -O "$file" ]; then
      [ -r "$file" ] && [ -w "$file" ] || chmod u+rwX "$file" || true
    elif [ ! -w "$file" ]; then exit 1; fi
  done'

if [ "$(id -u)" = 0 ]; then
  mkdir -p "$data"
  as_netwatch="setpriv --reuid=netwatch --regid=netwatch --clear-groups"
  # Without permission to change user (cap_drop: ALL), root needs to keep the files.
  if $as_netwatch true 2>/dev/null; then
    # -h changes a link itself, never the file it points to, which may be outside the data.
    find "$data/." ! -user netwatch -exec chown -h netwatch:netwatch {} + 2>/dev/null || true
    # Some network shares refuse a change of owner. Those installs worked as root, so they still do.
    # shellcheck disable=SC2086
    if $as_netwatch sh -c "$ready" sh "$data" 2>/dev/null; then
      export HOME="$data"
      exec $as_netwatch netwatch "$@"
    fi
  fi
  echo "Netwatch cannot run as the netwatch user with $data, so it keeps running as root." >&2
fi
if ! sh -c "$ready"' && [ -w . ]' sh "$data" 2>/dev/null; then
  echo "Netwatch cannot write to $data. If the container drops all capabilities," \
    "set user: \"10001:10001\" and give that folder to 10001." >&2
fi
exec netwatch "$@"
