#!/bin/sh
# Data from earlier versions belongs to root. Hand it over once, then run without root.
set -e
data="${NETWATCH_DATA_DIR:-/data}"

# Whether a command prefix can create files in the folder and write the ones that matter.
can_write() {
  # shellcheck disable=SC2016
  "$@" sh -c 'cd "$1" && [ -w . ] && for file in netwatch.db* .cookie_secret; do
      [ ! -e "$file" ] || [ -w "$file" ] || exit 1; done' sh "$data" 2>/dev/null
}

if [ "$(id -u)" = 0 ]; then
  mkdir -p "$data"
  as_netwatch="setpriv --reuid=netwatch --regid=netwatch --clear-groups"
  # Without permission to change user (cap_drop: ALL), root needs to keep the files.
  if $as_netwatch true 2>/dev/null; then
    # -h changes a link itself, never the file it points to, which may be outside the data.
    find "$data/." ! -user netwatch -exec chown -h netwatch:netwatch {} + 2>/dev/null || true
    # Some network shares refuse a change of owner. Those installs worked as root, so they still do.
    # shellcheck disable=SC2086
    if can_write $as_netwatch; then
      export HOME="$data"
      exec $as_netwatch netwatch "$@"
    fi
  fi
  echo "Netwatch cannot run as the netwatch user with $data, so it keeps running as root." >&2
fi
can_write env || echo "Netwatch cannot write to $data. If the container drops all capabilities," \
  "set user: \"10001:10001\" and give that folder to 10001." >&2
exec netwatch "$@"
