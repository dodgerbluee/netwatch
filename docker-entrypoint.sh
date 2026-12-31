#!/bin/sh
# Data from earlier versions belongs to root. Hand it over once, then run without root.
set -e
if [ "$(id -u)" = 0 ]; then
  data="${NETWATCH_DATA_DIR:-/data}"
  mkdir -p "$data"
  # -h changes a link itself, never the file it points to, which may be outside the data.
  find "$data/." ! -user netwatch -exec chown -h netwatch:netwatch {} + 2>/dev/null || true
  as_netwatch="setpriv --reuid=netwatch --regid=netwatch --clear-groups"
  # Some network shares refuse a change of owner. Those installs worked as root, so they still do.
  # shellcheck disable=SC2016
  if $as_netwatch sh -c 'cd "$1" && [ -w . ] && for file in netwatch.db* .cookie_secret; do
      [ ! -e "$file" ] || [ -w "$file" ] || exit 1; done' sh "$data"; then
    export HOME="$data"
    exec $as_netwatch netwatch "$@"
  fi
  echo "The netwatch user cannot write to $data, so Netwatch keeps running as root." >&2
fi
exec netwatch "$@"
