#!/bin/sh
set -eu

# Container healthcheck: validates WARP_PROXY_PORT and checks both an IPv4
# loopback socket listener on 127.0.0.1:<port> and Connected status via warp-cli.

for _sbin_dir in /usr/sbin /sbin; do
    case ":${PATH:-}:" in
        *:"$_sbin_dir":*) ;;
        *) PATH="${PATH:+$PATH:}$_sbin_dir" ;;
    esac
done
export PATH

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ -f /usr/local/lib/warp/warp-lib.sh ]; then
    LIB_PATH=/usr/local/lib/warp/warp-lib.sh
else
    LIB_PATH="$SCRIPT_DIR/warp-lib.sh"
fi

# shellcheck source=./warp-lib.sh
. "$LIB_PATH"

port=${WARP_PROXY_PORT-40000}
if ! validate_proxy_port "$port"; then
    printf '%s\n' "healthcheck: invalid WARP_PROXY_PORT='$port'" >&2
    exit 1
fi

if ! ss -tlnH "src 127.0.0.1 and sport = :$port" | \
     grep -Eq "(^|[[:space:]])127\\.0\\.0\\.1:${port}([[:space:]]|\$)"; then
    printf '%s\n' "healthcheck: no IPv4 loopback listener on 127.0.0.1:$port" >&2
    exit 1
fi

if ! status_json=$(warp-cli --accept-tos --json status); then
    printf '%s\n' "healthcheck: warp-cli --accept-tos --json status failed" >&2
    exit 1
fi

status=$(parse_warp_status "$status_json")
if [ "$status" != "Connected" ]; then
    printf '%s\n' "healthcheck: expected status Connected, got '$status'" >&2
    exit 1
fi

exit 0
