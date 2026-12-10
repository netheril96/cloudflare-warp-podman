#!/bin/sh
set -eu

# Unprivileged runtime manager (executed post-capsh drop): verifies capability drop
# invariants, launches /bin/warp-svc, performs guarded idempotent warp-cli setup,
# waits for initial convergence, and forwards TERM/INT with re-wait for clean flush.

if [ "$#" -ne 3 ]; then
    printf '%s\n' "warp-run: expected <port> <ipc_timeout_secs> <connect_timeout_secs>" >&2
    exit 1
fi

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

port=$1
ipc_timeout=$2
connect_timeout=$3

if ! validate_proxy_port "$port"; then
    printf '%s\n' "warp-run: invalid port '$port'" >&2
    exit 1
fi
validate_positive_int "WARP_IPC_TIMEOUT_SECS" "$ipc_timeout"
validate_positive_int "WARP_CONNECT_TIMEOUT_SECS" "$connect_timeout"

verify_dropped_privileges() {
    _vdp_tab=$(printf '\t')
    _vdp_nnp=''
    _vdp_eff=''
    _vdp_prm=''
    while IFS=": $_vdp_tab" read -r _vdp_key _vdp_val _; do
        case "$_vdp_key" in
            NoNewPrivs) _vdp_nnp=$_vdp_val ;;
            CapEff) _vdp_eff=$_vdp_val ;;
            CapPrm) _vdp_prm=$_vdp_val ;;
        esac
    done </proc/self/status

    if [ "$_vdp_nnp" != "1" ] || [ "$_vdp_eff" != "0000000000000000" ] || [ "$_vdp_prm" != "0000000000000000" ]; then
        printf '%s\n' \
            "warp-run: privilege drop invariant failed (NoNewPrivs=${_vdp_nnp:-missing}, CapEff=${_vdp_eff:-missing}, CapPrm=${_vdp_prm:-missing})" >&2
        exit 1
    fi
}

verify_dropped_privileges

SVC_PID=''
stopping=0

on_signal() {
    stopping=1
    if [ -n "$SVC_PID" ]; then
        kill -TERM "$SVC_PID" 2>/dev/null || true
    fi
}

# Re-wait after trapped signals interrupt `wait` so warp-svc finishes flushing warp.db.
wait_for_svc() {
    while :; do
        set +e
        wait "$SVC_PID"
        _wfs_rc=$?
        set -e
        if kill -0 "$SVC_PID" 2>/dev/null; then
            continue
        fi
        return "$_wfs_rc"
    done
}

shutdown_svc() {
    if [ -n "$SVC_PID" ] && kill -0 "$SVC_PID" 2>/dev/null; then
        kill -TERM "$SVC_PID" 2>/dev/null || true
    fi
    wait_for_svc || true
}

exit_if_stopping() {
    if [ "$stopping" -ne 0 ]; then
        set +e
        wait_for_svc
        _eis_rc=$?
        set -e
        exit "$_eis_rc"
    fi
}

abort_if_svc_dead() {
    if ! kill -0 "$SVC_PID" 2>/dev/null; then
        set +e
        wait "$SVC_PID"
        _aisd_rc=$?
        set -e
        printf '%s\n' "warp-run: warp-svc exited $1 (exit $_aisd_rc)" >&2
        exit 1
    fi
}

is_proxy_ready() {
    _ipr_port=$1
    if ! ss -tlnH "src 127.0.0.1 and sport = :$_ipr_port" 2>/dev/null | \
         grep -Eq "(^|[[:space:]])127\\.0\\.0\\.1:${_ipr_port}([[:space:]]|\$)"; then
        return 1
    fi
    set +e
    _ipr_json=$(warp-cli --accept-tos --json status 2>/dev/null)
    _ipr_rc=$?
    set -e
    [ "$_ipr_rc" -eq 0 ] || return 1
    [ "$(parse_warp_status "$_ipr_json")" = "Connected" ]
}

trap on_signal TERM INT
/bin/warp-svc &
SVC_PID=$!

if [ "$stopping" -ne 0 ]; then
    kill -TERM "$SVC_PID" 2>/dev/null || true
    exit_if_stopping
fi

max_ipc_ticks=$((ipc_timeout * 10))
ipc_tick=0
while ! test -S /run/cloudflare-warp/warp_service; do
    exit_if_stopping
    abort_if_svc_dead "prematurely before IPC socket became ready"
    if [ "$ipc_tick" -ge "$max_ipc_ticks" ]; then
        printf '%s\n' "warp-run: timed out after ${ipc_timeout}s waiting for /run/cloudflare-warp/warp_service" >&2
        shutdown_svc
        exit 1
    fi
    sleep 0.1 || true
    ipc_tick=$((ipc_tick + 1))
done

exit_if_stopping
set +e
status_json=$(warp-cli --accept-tos --json status)
status_rc=$?
set -e
exit_if_stopping
if [ "$status_rc" -ne 0 ] || ! kill -0 "$SVC_PID" 2>/dev/null; then
    printf '%s\n' "warp-run: warp-cli --accept-tos --json status failed (exit $status_rc)" >&2
    shutdown_svc
    exit 1
fi

parsed_status=$(parse_warp_status "$status_json")

set +e
reg_out=$(warp-cli --accept-tos registration show 2>&1)
reg_rc=$?
set -e
exit_if_stopping
if [ "$reg_rc" -eq 0 ]; then
    abort_if_svc_dead "during registration check"
    is_registered=true
else
    _reg_ipc_err=0
    case "$reg_out" in
        *"Unable to connect to the CloudflareWARP daemon"*) _reg_ipc_err=1 ;;
    esac
    if ! kill -0 "$SVC_PID" 2>/dev/null || [ "$parsed_status" != "Unable" ] || [ "$_reg_ipc_err" -ne 0 ]; then
        printf '%s\n' \
            "warp-run: registration show failed unexpectedly (exit $reg_rc, status '$parsed_status'): $reg_out" >&2
        shutdown_svc
        exit 1
    fi
    is_registered=false
fi

set +e
settings_out=$(warp-cli --accept-tos settings list)
settings_rc=$?
set -e
exit_if_stopping
if [ "$settings_rc" -ne 0 ] || ! kill -0 "$SVC_PID" 2>/dev/null; then
    printf '%s\n' "warp-run: warp-cli --accept-tos settings list failed (exit $settings_rc)" >&2
    shutdown_svc
    exit 1
fi

mode_port=$(parse_warp_mode_port "$settings_out")
actions=$(decide_setup_actions "$is_registered" "$mode_port" "$port" "$parsed_status")

if [ -n "$actions" ]; then
    for action in $actions; do
        exit_if_stopping
        case "$action" in
            register) set -- registration new ;;
            set-mode-proxy) set -- mode proxy ;;
            set-proxy-port) set -- proxy port "$port" ;;
            connect) set -- connect ;;
            *)
                printf '%s\n' "warp-run: unknown setup action '$action'" >&2
                shutdown_svc
                exit 1
                ;;
        esac
        set +e
        warp-cli --accept-tos "$@"
        act_rc=$?
        set -e
        exit_if_stopping
        if [ "$act_rc" -ne 0 ] || ! kill -0 "$SVC_PID" 2>/dev/null; then
            printf '%s\n' "warp-run: action '$action' failed (exit $act_rc)" >&2
            shutdown_svc
            exit 1
        fi
    done
fi

max_conn_ticks=$((connect_timeout * 2))
conn_tick=0
converged=0
while [ "$conn_tick" -le "$max_conn_ticks" ]; do
    exit_if_stopping
    abort_if_svc_dead "during initial connect"
    if is_proxy_ready "$port"; then
        converged=1
        break
    fi
    exit_if_stopping
    abort_if_svc_dead "during initial connect"
    if [ "$conn_tick" -eq "$max_conn_ticks" ]; then
        break
    fi
    sleep 0.5 || true
    conn_tick=$((conn_tick + 1))
done

if [ "$converged" -ne 1 ]; then
    printf '%s\n' \
        "warp-run: warning: proxy not yet Connected on 127.0.0.1:$port after ${connect_timeout}s; warp-svc continues retrying" >&2
fi

set +e
wait_for_svc
svc_rc=$?
set -e
exit "$svc_rc"
