#!/bin/sh
set -eu

# Tier 2 host Podman integration tests for cloudflare-warp-podman.
# Verifies fail-fast preconditions, default pasta + capsh capability drop,
# healthcheck, clean stop/start lifecycle, /var/lib/cloudflare-warp persistence,
# port override, and bridge-network peer prerouting DNAT.

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

C1_NAME="warp-it-c1-$$"
C2_NAME="warp-it-c2-$$"
BRIDGE_NET="warp-it-net-$$"
WORK_DIR=$(mktemp -d)
STATE_DIR=$(mktemp -d)

BUILD_IMAGE=1
if [ "$#" -ge 1 ]; then
    IMAGE_TAG=$1
    BUILD_IMAGE=0
    if ! podman image exists "$IMAGE_TAG"; then
        printf 'FAIL: image does not exist: %s\n' "$IMAGE_TAG" >&2
        exit 1
    fi
elif [ -n "${IMAGE_TAG:-}" ] && podman image exists "$IMAGE_TAG" && [ "${FORCE_BUILD:-0}" != "1" ]; then
    BUILD_IMAGE=0
else
    IMAGE_TAG=${IMAGE_TAG:-"localhost/cloudflare-warp-podman-test:$$"}
fi

cleanup() {
    podman rm -f "$C1_NAME" "$C2_NAME" >/dev/null 2>&1 || true
    podman network rm "$BRIDGE_NET" >/dev/null 2>&1 || true
    if [ "$BUILD_IMAGE" -eq 1 ]; then
        podman rmi -f "$IMAGE_TAG" >/dev/null 2>&1 || true
    fi
    podman unshare rm -rf "$STATE_DIR" >/dev/null 2>&1 || rm -rf "$STATE_DIR"
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'trap - EXIT; cleanup; trap - INT; kill -INT $$' INT
trap 'trap - EXIT; cleanup; trap - TERM; kill -TERM $$' TERM

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

assert_contains() {
    _ac_label=$1
    _ac_file=$2
    _ac_needle=$3
    if ! grep -Fq -- "$_ac_needle" "$_ac_file"; then
        fail "$_ac_label: expected '$_ac_needle' in: $(cat "$_ac_file")"
    fi
}

assert_expect_fail() {
    _aef_label=$1
    _aef_needle=$2
    _aef_needle2=$3
    shift 3
    set +e
    "$@" >"$WORK_DIR/out" 2>"$WORK_DIR/err"
    _aef_rc=$?
    set -e
    if [ "$_aef_rc" -eq 0 ]; then
        fail "$_aef_label: expected non-zero exit, got 0"
    fi
    assert_contains "$_aef_label" "$WORK_DIR/err" "$_aef_needle"
    if [ -n "$_aef_needle2" ]; then
        assert_contains "$_aef_label" "$WORK_DIR/err" "$_aef_needle2"
    fi
}

assert_proc_dropped_caps() {
    _apdc_label=$1
    _apdc_file=$2
    assert_contains "$_apdc_label Uid 0" "$_apdc_file" "Uid:	0	0	0	0"
    assert_contains "$_apdc_label CapInh 0" "$_apdc_file" "CapInh:	0000000000000000"
    assert_contains "$_apdc_label CapPrm 0" "$_apdc_file" "CapPrm:	0000000000000000"
    assert_contains "$_apdc_label CapEff 0" "$_apdc_file" "CapEff:	0000000000000000"
    assert_contains "$_apdc_label CapAmb 0" "$_apdc_file" "CapAmb:	0000000000000000"
    assert_contains "$_apdc_label NoNewPrivs 1" "$_apdc_file" "NoNewPrivs:	1"
}

wait_for_healthy() {
    _wfh_name=$1
    _wfh_timeout=${2:-60}
    _wfh_i=0
    while [ "$_wfh_i" -lt "$_wfh_timeout" ]; do
        _wfh_running=$(podman inspect --format '{{.State.Running}}' "$_wfh_name" 2>/dev/null || printf 'false')
        if [ "$_wfh_running" != "true" ]; then
            podman logs "$_wfh_name" >&2 || true
            fail "$_wfh_name exited prematurely before becoming healthy"
        fi
        if podman healthcheck run "$_wfh_name" >/dev/null 2>&1; then
            _wfh_hs=$(podman inspect --format '{{.State.Health.Status}}' "$_wfh_name" 2>/dev/null || true)
            if [ "$_wfh_hs" = "healthy" ]; then
                return 0
            fi
        fi
        sleep 1
        _wfh_i=$((_wfh_i + 1))
    done
    podman inspect --format '{{json .State.Health}}' "$_wfh_name" >&2 || true
    podman logs "$_wfh_name" >&2 || true
    fail "$_wfh_name did not become healthy within ${_wfh_timeout}s"
}

host_port_for() {
    _hpf_name=$1
    _hpf_cport=$2
    _hpf_mapped=$(podman port "$_hpf_name" "${_hpf_cport}/tcp" 2>/dev/null | head -n 1)
    _hpf_port=${_hpf_mapped##*:}
    case "$_hpf_port" in
        ''|*[!0123456789]*) fail "could not resolve host port for $_hpf_name:${_hpf_cport}/tcp (got '$_hpf_mapped')" ;;
    esac
    printf '%s\n' "$_hpf_port"
}

assert_warp_trace_on() {
    _awto_label=$1
    _awto_proxy=$2
    if ! _awto_trace=$(curl -fsS --max-time 20 --noproxy '' --proxy "$_awto_proxy" https://www.cloudflare.com/cdn-cgi/trace); then
        fail "$_awto_label: curl via $_awto_proxy failed"
    fi
    if ! printf '%s\n' "$_awto_trace" | grep -qx 'warp=on'; then
        fail "$_awto_label: expected warp=on in trace output: $_awto_trace"
    fi
}

get_registration_id() {
    _gri_name=$1
    _gri_out=$(podman exec "$_gri_name" warp-cli --accept-tos registration show)
    _gri_id=$(printf '%s\n' "$_gri_out" | awk -F': *' '$1 == "ID" { print $2; exit }')
    if [ -z "$_gri_id" ]; then
        fail "failed to parse registration ID from $_gri_name: $_gri_out"
    fi
    printf '%s\n' "$_gri_id"
}

if [ "$BUILD_IMAGE" -eq 1 ]; then
    printf '=== Building %s with podman build --format docker ===\n' "$IMAGE_TAG"
    podman build --format docker -t "$IMAGE_TAG" "$REPO_ROOT"
else
    printf '=== Using existing image %s ===\n' "$IMAGE_TAG"
fi

podman images --format '{{.Repository}}:{{.Tag}} {{.Size}}' "$IMAGE_TAG"

printf '=== Step 1: Fail-fast preconditions ===\n'
assert_expect_fail "missing route_localnet sysctl" "route_localnet" "--sysctl net.ipv4.conf.all.route_localnet=1" \
    podman run --rm --cap-drop=ALL --cap-add=NET_ADMIN --security-opt=no-new-privileges "$IMAGE_TAG"

assert_expect_fail "missing NET_ADMIN capability" "--cap-add=NET_ADMIN" "" \
    podman run --rm --cap-drop=ALL --security-opt=no-new-privileges \
    --sysctl net.ipv4.conf.all.route_localnet=1 "$IMAGE_TAG"

assert_expect_fail "invalid WARP_PROXY_PORT=80" "WARP_PROXY_PORT" "1024..=65535" \
    podman run --rm --cap-drop=ALL --cap-add=NET_ADMIN --security-opt=no-new-privileges \
    --sysctl net.ipv4.conf.all.route_localnet=1 -e WARP_PROXY_PORT=80 "$IMAGE_TAG"

printf '=== Step 2: Default pasta lifecycle, cap-drop, healthcheck, restart & host SOCKS5 ===\n'
hc_test=$(podman inspect "$IMAGE_TAG" | awk '
    /"Healthcheck"[ \t]*:[ \t]*\{/ { in_hc=1; next }
    in_hc && /"Test"[ \t]*:[ \t]*\[/ { in_test=1; print; next }
    in_test { print; if (/\]/) exit }
    in_hc && /^[ \t]*\}/ { in_hc=0 }
')
case "$hc_test" in
    *'"/usr/local/bin/healthcheck.sh"'*) ;;
    *) fail "image Healthcheck.Test missing healthcheck.sh (got '$hc_test'; ensure --format docker build)" ;;
esac

podman run -d --name "$C1_NAME" \
    --cap-drop=ALL --cap-add=NET_ADMIN --security-opt=no-new-privileges \
    --sysctl net.ipv4.conf.all.route_localnet=1 \
    -p 127.0.0.1::40000 \
    -v "$STATE_DIR:/var/lib/cloudflare-warp" \
    "$IMAGE_TAG" >/dev/null

wait_for_healthy "$C1_NAME" 60
host_port1=$(host_port_for "$C1_NAME" 40000)

# Verify PID 1 (warp-run.sh) and warp-svc both run as UID 0 with zero caps and NoNewPrivs=1.
podman exec "$C1_NAME" grep -E "^(Uid|CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):" /proc/1/status >"$WORK_DIR/pid1_status"
assert_proc_dropped_caps "pid1" "$WORK_DIR/pid1_status"

podman exec "$C1_NAME" sh -eu -c '
svc_pid=""
for p in /proc/[0-9]*/comm; do
    read -r comm <"$p" 2>/dev/null || continue
    if [ "$comm" = "warp-svc" ]; then
        p=${p%/comm}
        svc_pid=${p#/proc/}
        break
    fi
done
[ -n "$svc_pid" ] || { echo "warp-svc PID not found" >&2; exit 1; }
grep -E "^(Uid|CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):" "/proc/$svc_pid/status"
' >"$WORK_DIR/svc_status"
assert_proc_dropped_caps "warp-svc" "$WORK_DIR/svc_status"

# podman exec runs from the container OCI spec rather than PID 1's capsh tree, so use
# it to verify the active ip nat DNAT ruleset, then verify capsh drop denies nft.
podman exec "$C1_NAME" nft list ruleset >"$WORK_DIR/c1_nft"
assert_contains "C1 nft table ip nat" "$WORK_DIR/c1_nft" "table ip nat"
assert_contains "C1 nft prerouting rule" "$WORK_DIR/c1_nft" 'iifname != "lo" tcp dport 40000 dnat to 127.0.0.1:40000'
assert_contains "C1 nft output rule" "$WORK_DIR/c1_nft" 'fib daddr type local tcp dport 40000 dnat to 127.0.0.1:40000'

assert_expect_fail "capsh drop denies nft list ruleset" "Operation not permitted" "" \
    podman run --rm --cap-drop=ALL --cap-add=NET_ADMIN --security-opt=no-new-privileges \
    --entrypoint /usr/sbin/capsh "$IMAGE_TAG" \
    --no-new-privs --caps="" --shell=/bin/sh -- -c 'nft list ruleset'

assert_warp_trace_on "C1 host SOCKS5" "socks5h://127.0.0.1:${host_port1}"
reg1=$(get_registration_id "$C1_NAME")

t0=$(date +%s)
podman stop --time 10 "$C1_NAME" >/dev/null
t1=$(date +%s)
stop_secs=$((t1 - t0))
if [ "$stop_secs" -ge 10 ]; then
    fail "podman stop took ${stop_secs}s (expected clean shutdown < 10s)"
fi
c1_exit=$(podman inspect --format '{{.State.ExitCode}}' "$C1_NAME")
if [ "$c1_exit" != "0" ]; then
    podman logs "$C1_NAME" >&2 || true
    fail "C1 exited with $c1_exit on podman stop (expected 0)"
fi

podman start "$C1_NAME" >/dev/null
wait_for_healthy "$C1_NAME" 60
host_port1_restart=$(host_port_for "$C1_NAME" 40000)
assert_warp_trace_on "C1 restart host SOCKS5" "socks5h://127.0.0.1:${host_port1_restart}"

podman rm -f "$C1_NAME" >/dev/null

printf '=== Step 3: Bridge network persistence, port override & peer prerouting DNAT ===\n'
podman network create "$BRIDGE_NET" >/dev/null

podman run -d --name "$C2_NAME" \
    --network "$BRIDGE_NET" --network-alias warp \
    --cap-drop=ALL --cap-add=NET_ADMIN --security-opt=no-new-privileges \
    --sysctl net.ipv4.conf.all.route_localnet=1 \
    -p 127.0.0.1::40002 \
    -e WARP_PROXY_PORT=40002 \
    -v "$STATE_DIR:/var/lib/cloudflare-warp" \
    "$IMAGE_TAG" >/dev/null

wait_for_healthy "$C2_NAME" 60
reg2=$(get_registration_id "$C2_NAME")
if [ "$reg2" != "$reg1" ]; then
    fail "registration ID changed across persistent container recreation ($reg1 -> $reg2)"
fi

host_port2=$(host_port_for "$C2_NAME" 40002)
assert_warp_trace_on "C2 host SOCKS5 port 40002" "socks5h://127.0.0.1:${host_port2}"

if ! peer_trace=$(podman run --rm --network "$BRIDGE_NET" --entrypoint curl "$IMAGE_TAG" \
    -fsS --max-time 20 --noproxy '' --proxy socks5h://warp:40002 https://www.cloudflare.com/cdn-cgi/trace); then
    podman logs "$C2_NAME" >&2 || true
    fail "peer container curl via socks5h://warp:40002 failed"
fi
if ! printf '%s\n' "$peer_trace" | grep -qx 'warp=on'; then
    fail "peer container expected warp=on, got: $peer_trace"
fi

printf 'PASS: all Tier 2 integration tests passed (reg_id=%s, stop_secs=%ss)\n' "$reg1" "$stop_secs"
