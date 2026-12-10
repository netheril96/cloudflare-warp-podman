#!/bin/sh
set -eu

# Container entrypoint: validates runtime environment variables, checks kernel
# route_localnet sysctl, loads idempotent nftables DNAT rules, prepares runtime
# directories, and drops all privileges before running warp-run.sh.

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
if [ -f /usr/local/lib/warp/warp-run.sh ]; then
    WARP_RUN_PATH=/usr/local/lib/warp/warp-run.sh
else
    WARP_RUN_PATH="$SCRIPT_DIR/warp-run.sh"
fi

# shellcheck source=./warp-lib.sh
. "$LIB_PATH"

port=${WARP_PROXY_PORT-40000}
ipc_timeout=${WARP_IPC_TIMEOUT_SECS-15}
connect_timeout=${WARP_CONNECT_TIMEOUT_SECS-30}

if ! validate_proxy_port "$port"; then
    printf '%s\n' "entrypoint: invalid WARP_PROXY_PORT='$port'" >&2
    exit 1
fi
validate_positive_int "WARP_IPC_TIMEOUT_SECS" "$ipc_timeout"
validate_positive_int "WARP_CONNECT_TIMEOUT_SECS" "$connect_timeout"

route_localnet=''
if [ -r /proc/sys/net/ipv4/conf/all/route_localnet ]; then
    IFS= read -r route_localnet </proc/sys/net/ipv4/conf/all/route_localnet || true
fi
if [ "$route_localnet" != "1" ]; then
    printf '%s\n' \
        "entrypoint: net.ipv4.conf.all.route_localnet must equal 1 (got '${route_localnet:-missing}'); run with --sysctl net.ipv4.conf.all.route_localnet=1" >&2
    exit 1
fi

nft_ruleset=$(build_nft_ruleset "$port")
if ! printf '%s\n' "$nft_ruleset" | nft -f -; then
    printf '%s\n' \
        "entrypoint: failed to apply nftables DNAT rules for port $port; run with --cap-add=NET_ADMIN" >&2
    exit 1
fi

mkdir -p /run/cloudflare-warp /var/lib/cloudflare-warp
rm -f /run/cloudflare-warp/warp_service

# Clear all capability sets while staying UID 0 and set NoNewPrivs=1 so warp-svc
# cannot regain CAP_NET_ADMIN via file capability xattrs across execve().
exec capsh --no-new-privs --caps="" --shell=/bin/sh -- "$WARP_RUN_PATH" "$port" "$ipc_timeout" "$connect_timeout"
