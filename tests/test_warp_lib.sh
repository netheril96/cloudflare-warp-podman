#!/bin/sh
set -eu

# Tier 1 offline unit tests for scripts/warp-lib.sh.
# Exercises boundary cases, negative diagnostics, canonical nftables output,
# real warp-cli text/JSON fixtures, and the full decide_setup_actions matrix.

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
LIB_PATH="$REPO_ROOT/scripts/warp-lib.sh"

TMPDIR_TEST=$(mktemp -d)
cleanup_tmpdir() {
    rm -rf "$TMPDIR_TEST"
}
trap cleanup_tmpdir EXIT
trap 'trap - EXIT; cleanup_tmpdir; trap - INT; kill -INT $$' INT
trap 'trap - EXIT; cleanup_tmpdir; trap - TERM; kill -TERM $$' TERM

PASS_COUNT=0
FAIL_COUNT=0

# shellcheck source=../scripts/warp-lib.sh
. "$LIB_PATH"

pass_case() {
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail_case() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf 'FAIL: %s\n' "$1" >&2
}

# run_capture <label> <expected_exit> <cmd...>
# Captures stdout and stderr to $TMPDIR_TEST/out and $TMPDIR_TEST/err.
run_capture() {
    _rc_label=$1
    _rc_want=$2
    shift 2
    set +e
    "$@" >"$TMPDIR_TEST/out" 2>"$TMPDIR_TEST/err"
    _rc_got=$?
    set -e
    if [ "$_rc_got" -ne "$_rc_want" ]; then
        fail_case "$_rc_label (exit $_rc_got, expected $_rc_want; stderr: $(cat "$TMPDIR_TEST/err"))"
        return 1
    fi
    return 0
}

assert_empty_file() {
    _aef_label=$1
    _aef_path=$2
    _aef_kind=$3
    if [ -s "$_aef_path" ]; then
        fail_case "$_aef_label (expected empty $_aef_kind, got: $(cat "$_aef_path"))"
        return 1
    fi
    return 0
}

assert_contains() {
    _ac_label=$1
    _ac_path=$2
    _ac_needle=$3
    if ! grep -Fq -- "$_ac_needle" "$_ac_path"; then
        fail_case "$_ac_label (expected '$_ac_needle' in $(cat "$_ac_path"))"
        return 1
    fi
    return 0
}

assert_ok_silent() {
    _aos_label=$1
    shift
    run_capture "$_aos_label" 0 "$@" || return 0
    assert_empty_file "$_aos_label" "$TMPDIR_TEST/out" stdout || return 0
    assert_empty_file "$_aos_label" "$TMPDIR_TEST/err" stderr || return 0
    pass_case
}

assert_ok_stdout() {
    _aout_label=$1
    _aout_exp_file=$2
    shift 2
    run_capture "$_aout_label" 0 "$@" || return 0
    assert_empty_file "$_aout_label" "$TMPDIR_TEST/err" stderr || return 0
    if ! cmp -s "$_aout_exp_file" "$TMPDIR_TEST/out"; then
        fail_case "$_aout_label (stdout mismatch; expected [$(cat "$_aout_exp_file")] got [$(cat "$TMPDIR_TEST/out")])"
        return 0
    fi
    pass_case
}

assert_ok_line() {
    _aol_label=$1
    _aol_expected=$2
    shift 2
    printf '%s\n' "$_aol_expected" >"$TMPDIR_TEST/exp"
    assert_ok_stdout "$_aol_label" "$TMPDIR_TEST/exp" "$@"
}

assert_fail_stderr() {
    _afs_label=$1
    _afs_needle1=$2
    _afs_needle2=$3
    shift 3
    run_capture "$_afs_label" 1 "$@" || return 0
    assert_empty_file "$_afs_label" "$TMPDIR_TEST/out" stdout || return 0
    assert_contains "$_afs_label" "$TMPDIR_TEST/err" "$_afs_needle1" || return 0
    if [ -n "$_afs_needle2" ]; then
        assert_contains "$_afs_label" "$TMPDIR_TEST/err" "$_afs_needle2" || return 0
    fi
    pass_case
}

# --- 1. Sourcing hygiene ---
test_sourcing_hygiene() {
    assert_ok_silent "source warp-lib.sh silent" \
        sh -eu -c '_before=$IFS; . "$1"; [ "$IFS" = "$_before" ]' sh "$LIB_PATH"
}

# --- 2. validate_proxy_port ---
test_validate_proxy_port() {
    for _port in 1024 1025 40000 65534 65535; do
        assert_ok_silent "validate_proxy_port valid $_port" validate_proxy_port "$_port"
    done

    for _bad in 1023 80 1 0 65536 100000 999999999999999999999999 -1 "" "040000" "00" "40000 foo" "abc" "+40000"; do
        assert_fail_stderr "validate_proxy_port reject '$_bad'" "invalid proxy port" "1024..=65535" validate_proxy_port "$_bad"
    done

    assert_fail_stderr "validate_proxy_port 0 args" "expected 1 argument" "" validate_proxy_port
    assert_fail_stderr "validate_proxy_port 2 args" "expected 1 argument" "" validate_proxy_port 40000 40001
}

# --- 3. validate_positive_int ---
test_validate_positive_int() {
    for _val in 1 2 15 30 999999; do
        assert_ok_silent "validate_positive_int valid $_val" validate_positive_int "WARP_IPC_TIMEOUT_SECS" "$_val"
    done

    for _bad in 0 00 01 015 -5 "" "10s" "10 20" "abc"; do
        assert_fail_stderr "validate_positive_int reject '$_bad'" "invalid WARP_CONNECT_TIMEOUT_SECS" ">= 1" validate_positive_int "WARP_CONNECT_TIMEOUT_SECS" "$_bad"
    done

    assert_fail_stderr "validate_positive_int empty name" "expected non-empty <name>" "" validate_positive_int "" "10"
    assert_fail_stderr "validate_positive_int 1 arg" "expected non-empty <name>" "" validate_positive_int "WARP_IPC_TIMEOUT_SECS"
    assert_fail_stderr "validate_positive_int 3 args" "expected non-empty <name>" "" validate_positive_int "A" "1" "2"
}

# --- 4. build_nft_ruleset & nft -c -f - ---
write_expected_nft() {
    _wen_port=$1
    _wen_file=$2
    cat <<EOF >"$_wen_file"
add table ip nat
delete table ip nat
add table ip nat
add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }
add rule ip nat prerouting iifname != "lo" tcp dport $_wen_port dnat to 127.0.0.1:$_wen_port
add chain ip nat output { type nat hook output priority -100; policy accept; }
add rule ip nat output fib daddr type local tcp dport $_wen_port dnat to 127.0.0.1:$_wen_port
EOF
}

probe_nft_check_cmd() {
    if ! command -v nft >/dev/null 2>&1; then
        return 1
    fi
    if printf 'add table ip nat\n' | nft -c -f - >/dev/null 2>&1; then
        printf '%s\n' "direct"
        return 0
    fi
    if command -v unshare >/dev/null 2>&1 && printf 'add table ip nat\n' | unshare -Urn nft -c -f - >/dev/null 2>&1; then
        printf '%s\n' "unshare"
        return 0
    fi
    return 1
}

run_nft_syntax_check() {
    _rnsc_mode=$1
    if [ "$_rnsc_mode" = "direct" ]; then
        nft -c -f -
    else
        unshare -Urn nft -c -f -
    fi
}

run_gated_nft_checks() {
    _rgnc_require=$1
    if _nft_mode=$(probe_nft_check_cmd); then
        for _port in 1080 40000; do
            build_nft_ruleset "$_port" >"$TMPDIR_TEST/nft_script"
            if run_nft_syntax_check "$_nft_mode" <"$TMPDIR_TEST/nft_script" >"$TMPDIR_TEST/out" 2>"$TMPDIR_TEST/err"; then
                pass_case
            else
                fail_case "nft -c -f - failed for port $_port ($_nft_mode): $(cat "$TMPDIR_TEST/err")"
            fi
        done

        # Negative control: prove nft -c -f - actually rejects invalid nft syntax.
        if printf 'add table ip nat\ninvalid nft statement\n' | run_nft_syntax_check "$_nft_mode" >/dev/null 2>&1; then
            fail_case "nft -c -f - negative control unexpectedly succeeded"
        else
            pass_case
        fi
    elif [ "$_rgnc_require" = "1" ]; then
        fail_case "REQUIRE_NFT_CHECK=1 but neither direct nft -c -f - nor unshare -Urn nft -c -f - is permitted"
        return 1
    else
        printf 'SKIP: nft -c -f - check skipped (no CAP_NET_ADMIN or permitted unshare -Urn; set REQUIRE_NFT_CHECK=1 to require)\n'
    fi
    return 0
}

test_build_nft_ruleset() {
    for _port in 1024 1080 40000 65535; do
        write_expected_nft "$_port" "$TMPDIR_TEST/exp_nft"
        assert_ok_stdout "build_nft_ruleset canonical $_port" "$TMPDIR_TEST/exp_nft" build_nft_ruleset "$_port"
    done

    for _bad in 80 040000 "40000; evil" "" 65536; do
        assert_fail_stderr "build_nft_ruleset reject '$_bad'" "invalid proxy port" "1024..=65535" build_nft_ruleset "$_bad"
    done
    assert_fail_stderr "build_nft_ruleset 0 args" "expected 1 argument" "" build_nft_ruleset

    run_gated_nft_checks "${REQUIRE_NFT_CHECK:-0}" || true

    # Verify probe_nft_check_cmd and REQUIRE_NFT_CHECK gating via the same helper.
    if (
        nft() { return 1; }
        unshare() { return 1; }
        probe_nft_check_cmd >/dev/null 2>&1 && exit 1
        exit 0
    ); then
        pass_case
    else
        fail_case "probe_nft_check_cmd unexpectedly succeeded when nft is unavailable"
    fi

    if (
        nft() { return 1; }
        unshare() { return 1; }
        run_gated_nft_checks "1" >/dev/null 2>"$TMPDIR_TEST/gate_err"
    ); then
        fail_case "REQUIRE_NFT_CHECK=1 did not fail when nft is unavailable"
    elif assert_contains "REQUIRE_NFT_CHECK=1 diagnostic" "$TMPDIR_TEST/gate_err" "REQUIRE_NFT_CHECK=1"; then
        pass_case
    fi

    if (
        nft() { return 1; }
        unshare() { return 1; }
        run_gated_nft_checks "0" >"$TMPDIR_TEST/gate_out" 2>"$TMPDIR_TEST/gate_err"
    ); then
        if assert_contains "REQUIRE_NFT_CHECK=0 skip notice" "$TMPDIR_TEST/gate_out" "SKIP:" && \
           assert_empty_file "REQUIRE_NFT_CHECK=0 stderr" "$TMPDIR_TEST/gate_err" stderr; then
            pass_case
        fi
    else
        fail_case "REQUIRE_NFT_CHECK=0 unexpectedly failed when nft is unavailable"
    fi
}

# --- 5. parse_warp_mode_port ---
test_parse_warp_mode_port() {
    _real_settings=$(cat <<'EOF'
Merged configuration:
(not set)	Compliance Environment: Normal
(derived)	Always On: false
(override)	Switch Locked: false
(consumer overrides)	Mode: WarpProxy on port 40000
(network policy)	WARP tunnel protocol: MASQUE
(default)	Tunnel Provider: Daemon
(default)	Enforce Routes: false
(api defaults)	Exclude mode, with hosts/ips:
  10.0.0.0/8
(default)	Fallback domains:
  localhost
EOF
)
    assert_ok_line "parse_warp_mode_port real WarpProxy 40000" "WarpProxy:40000" parse_warp_mode_port "$_real_settings"

    _custom_settings=$(printf '(derived)\tAlways On: true\n(consumer overrides)\tMode: WarpProxy on port 40001\n')
    assert_ok_line "parse_warp_mode_port custom 40001" "WarpProxy:40001" parse_warp_mode_port "$_custom_settings"

    assert_ok_line "parse_warp_mode_port non-proxy WarpWithDnsOverHttps" "WarpWithDnsOverHttps:" \
        parse_warp_mode_port "$(printf '(default)\tMode: WarpWithDnsOverHttps\n')"
    assert_ok_line "parse_warp_mode_port non-proxy Warp" "Warp:" \
        parse_warp_mode_port "$(printf '(consumer overrides)\tMode: Warp\n')"
    assert_ok_line "parse_warp_mode_port non-proxy TunnelOnly" "TunnelOnly:" \
        parse_warp_mode_port "$(printf '(consumer overrides)\tMode: TunnelOnly\n')"

    assert_ok_line "parse_warp_mode_port leading/trailing spaces" "WarpProxy:40002" \
        parse_warp_mode_port "   Mode: WarpProxy on port 40002   "
    assert_ok_line "parse_warp_mode_port tabs and CRLF" "WarpWithDnsOverHttps:" \
        parse_warp_mode_port "$(printf '\t(default)\tMode:   WarpWithDnsOverHttps\t\r\n')"
    assert_ok_line "parse_warp_mode_port WarpProxy without port" "WarpProxy:" \
        parse_warp_mode_port "(consumer overrides)	Mode: WarpProxy"

    assert_ok_line "parse_warp_mode_port empty" "unknown:" parse_warp_mode_port ""
    assert_ok_line "parse_warp_mode_port missing Mode line" "unknown:" \
        parse_warp_mode_port "$(printf 'Merged configuration:\n(derived)\tAlways On: true\n')"
    assert_ok_line "parse_warp_mode_port suffix Families Mode trap" "unknown:" \
        parse_warp_mode_port "$(printf '(default)\tFamilies Mode: Off\n')"
    assert_ok_line "parse_warp_mode_port double paren tag rejected" "unknown:" \
        parse_warp_mode_port "(a) (b) Mode: WarpProxy on port 40000"
    assert_ok_line "parse_warp_mode_port not set" "unknown:" \
        parse_warp_mode_port "$(printf '(not set)\tMode: not set\n')"
    assert_ok_line "parse_warp_mode_port none" "unknown:" \
        parse_warp_mode_port "$(printf '(not set)\tMode: none\n')"
    assert_ok_line "parse_warp_mode_port unknown literal" "unknown:" \
        parse_warp_mode_port "$(printf '(not set)\tMode: unknown\n')"
    assert_ok_line "parse_warp_mode_port numeric mode rejected" "unknown:" \
        parse_warp_mode_port "Mode: 123"
    assert_ok_line "parse_warp_mode_port special chars rejected" "unknown:" \
        parse_warp_mode_port 'Mode: Bad$Mode'
    assert_ok_line "parse_warp_mode_port multi-word mode rejected" "unknown:" \
        parse_warp_mode_port "Mode: Foo Bar"
    assert_ok_line "parse_warp_mode_port first Mode line wins" "WarpProxy:40000" \
        parse_warp_mode_port "$(printf 'Mode: WarpProxy on port 40000\nMode: Warp')"
    assert_ok_line "parse_warp_mode_port blank value" "unknown:" \
        parse_warp_mode_port "$(printf '(consumer overrides)\tMode:   \n')"
    assert_ok_line "parse_warp_mode_port non-numeric port" "unknown:" \
        parse_warp_mode_port "$(printf '(consumer overrides)\tMode: WarpProxy on port abc\n')"

    assert_fail_stderr "parse_warp_mode_port 0 args" "expected 1 argument" "" parse_warp_mode_port
    assert_fail_stderr "parse_warp_mode_port 2 args" "expected 1 argument" "" parse_warp_mode_port "a" "b"
}

# --- 6. parse_warp_status ---
test_parse_warp_status() {
    _json_connected=$(cat <<'EOF'
{
  "status": "Connected",
  "reason": {
    "NetworkDegraded": {
      "loss_percent": 5.460862,
      "rtt_ms": 4
    }
  }
}
EOF
)
    _json_connecting=$(cat <<'EOF'
{
  "status": "Connecting",
  "reason": {
    "PerformingHappyEyeballs": [
      "162.159.198.2:443",
      "[2606:4700:103::2]:443"
    ]
  }
}
EOF
)
    _json_unable=$(cat <<'EOF'
{
  "status": "Unable",
  "reason": {
    "RegistrationMissing": "DaemonStartup"
  }
}
EOF
)
    _json_disconnected='{"status":"Disconnected","reason":"Manual"}'

    assert_ok_line "parse_warp_status pretty Connected" "Connected" parse_warp_status "$_json_connected"
    assert_ok_line "parse_warp_status pretty Connecting" "Connecting" parse_warp_status "$_json_connecting"
    assert_ok_line "parse_warp_status pretty Unable" "Unable" parse_warp_status "$_json_unable"
    assert_ok_line "parse_warp_status compact Disconnected" "Disconnected" parse_warp_status "$_json_disconnected"
    assert_ok_line "parse_warp_status compact Connected" "Connected" parse_warp_status '{"status":"Connected"}'

    assert_ok_line "parse_warp_status nested status before ignored" "Disconnected" \
        parse_warp_status '{"reason":{"status":"Connected"},"status":"Disconnected"}'
    assert_ok_line "parse_warp_status nested status after ignored" "Connected" \
        parse_warp_status '{"status":"Connected","reason":{"status":"Fake"}}'
    assert_ok_line "parse_warp_status nested array after status" "Connected" \
        parse_warp_status '{"status":"Connected","extra":[1,2]}'
    assert_ok_line "parse_warp_status escaped quotes ignored" "Unable" \
        parse_warp_status '{"msg":"quote \"status\":\"Connected\"","status":"Unable"}'
    assert_ok_line "parse_warp_status escaped backslash before quote" "Connected" \
        parse_warp_status '{"msg":"ok\\","status":"Connected"}'
    assert_ok_line "parse_warp_status surrounding whitespace" "Connected" \
        parse_warp_status "$(printf ' \t\n{"status": "Connected"}\r\n ')"

    assert_ok_line "parse_warp_status empty" "unknown" parse_warp_status ""
    assert_ok_line "parse_warp_status whitespace only" "unknown" parse_warp_status "   "
    assert_ok_line "parse_warp_status top-level array" "unknown" parse_warp_status '["Connected"]'
    assert_ok_line "parse_warp_status plain text" "unknown" parse_warp_status "Status update: Connected"
    assert_ok_line "parse_warp_status empty object" "unknown" parse_warp_status "{}"
    assert_ok_line "parse_warp_status non-string key" "unknown" parse_warp_status '{123:"Connected"}'
    assert_ok_line "parse_warp_status unterminated key" "unknown" parse_warp_status '{"status'
    assert_ok_line "parse_warp_status missing colon" "unknown" parse_warp_status '{"status" "Connected"}'
    assert_ok_line "parse_warp_status nested only" "unknown" parse_warp_status '{"reason":{"status":"Connected"}}'
    assert_ok_line "parse_warp_status null value" "unknown" parse_warp_status '{"status": null}'
    assert_ok_line "parse_warp_status bool value" "unknown" parse_warp_status '{"status": true}'
    assert_ok_line "parse_warp_status numeric value" "unknown" parse_warp_status '{"status": -42.5e+1}'
    assert_ok_line "parse_warp_status invalid bare value" "unknown" parse_warp_status '{"status": badbare}'
    assert_ok_line "parse_warp_status missing value" "unknown" parse_warp_status '{"status":}'
    assert_ok_line "parse_warp_status object value" "unknown" parse_warp_status '{"status": {"a":"b"}}'
    assert_ok_line "parse_warp_status array value" "unknown" parse_warp_status '{"status": ["Connected"]}'
    assert_ok_line "parse_warp_status empty status string" "unknown" parse_warp_status '{"status": ""}'
    assert_ok_line "parse_warp_status unclosed brace" "unknown" parse_warp_status '{"status": "Connected"'
    assert_ok_line "parse_warp_status unclosed value string" "unknown" parse_warp_status '{"status": "Connected'
    assert_ok_line "parse_warp_status trailing backslash" "unknown" parse_warp_status '{"status": "Connected\'
    assert_ok_line "parse_warp_status trailing junk" "unknown" parse_warp_status '{"status": "Connected"} extra'
    assert_ok_line "parse_warp_status trailing comma" "unknown" parse_warp_status '{"status": "Connected",}'
    assert_ok_line "parse_warp_status missing comma" "unknown" parse_warp_status '{"status": "Connected" "other": "x"}'
    assert_ok_line "parse_warp_status unclosed nested string" "unknown" parse_warp_status '{"status":"Connected","msg":"unterminated}'
    assert_ok_line "parse_warp_status mismatched brace in array" "unknown" parse_warp_status '{"a":[}],"status":"Connected"}'
    assert_ok_line "parse_warp_status mismatched bracket in object" "unknown" parse_warp_status '{"a":{]},"status":"Connected"}'
    assert_ok_line "parse_warp_status unclosed nested array" "unknown" parse_warp_status '{"status":"Connected","a":[1,2'
    assert_ok_line "parse_warp_status space in status" "unknown" parse_warp_status '{"status": "With Space"}'

    assert_fail_stderr "parse_warp_status 0 args" "expected 1 argument" "" parse_warp_status
    assert_fail_stderr "parse_warp_status 2 args" "expected 1 argument" "" parse_warp_status "{}" "{}"
}

# --- 7. decide_setup_actions ---
assert_actions() {
    _aa_label=$1
    _aa_reg=$2
    _aa_mp=$3
    _aa_target=$4
    _aa_status=$5
    _aa_expected=$6

    if [ -z "$_aa_expected" ]; then
        : >"$TMPDIR_TEST/exp_actions"
    else
        printf '%s\n' "$_aa_expected" >"$TMPDIR_TEST/exp_actions"
    fi
    assert_ok_stdout "decide_setup_actions $_aa_label" "$TMPDIR_TEST/exp_actions" \
        decide_setup_actions "$_aa_reg" "$_aa_mp" "$_aa_target" "$_aa_status"
}

test_decide_setup_actions() {
    _all_four=$(printf 'register\nset-mode-proxy\nset-proxy-port\nconnect')
    _mode_port_conn=$(printf 'set-mode-proxy\nset-proxy-port\nconnect')
    _port_conn=$(printf 'set-proxy-port\nconnect')

    # Fresh unregistered boots (default and custom port, plus stale/empty reg fields).
    assert_actions "fresh unregistered default 40000" "false" "unknown:" "40000" "Unable" "$_all_four"
    assert_actions "fresh unregistered custom 40001" "false" "unknown:" "40001" "Unable" "$_all_four"
    assert_actions "empty registration treated unregistered" "" "unknown:" "40000" "Unable" "$_all_four"
    assert_actions "unregistered overrides matching mode/status" "false" "WarpProxy:40000" "40000" "Connected" "$_all_four"

    # Persisted idempotent boots (Connected and transient always_on Connecting).
    assert_actions "idempotent Connected 40000" "true" "WarpProxy:40000" "40000" "Connected" ""
    assert_actions "idempotent always_on Connecting 40000" "true" "WarpProxy:40000" "40000" "Connecting" ""

    # Port changes (Connected and transient Connecting).
    assert_actions "port change while Connecting" "true" "WarpProxy:40000" "40001" "Connecting" "$_port_conn"
    assert_actions "port change while Connected" "true" "WarpProxy:40000" "40001" "Connected" "$_port_conn"
    assert_actions "WarpProxy missing port" "true" "WarpProxy:" "40000" "Connected" "$_port_conn"
    assert_actions "mode_port missing colon" "true" "WarpProxy" "40000" "Connected" "$_port_conn"

    # Non-proxy or unknown mode switching to default 40000 must still emit set-proxy-port.
    assert_actions "non-proxy WarpWithDnsOverHttps Connected->40000" "true" "WarpWithDnsOverHttps:" "40000" "Connected" "$_mode_port_conn"
    assert_actions "non-proxy WarpWithDnsOverHttps Disconnected->40000" "true" "WarpWithDnsOverHttps:" "40000" "Disconnected" "$_mode_port_conn"
    assert_actions "unknown mode->40000" "true" "unknown:" "40000" "Connected" "$_mode_port_conn"

    # Matching mode & port, non-active status -> connect only.
    assert_actions "persisted Disconnected" "true" "WarpProxy:40000" "40000" "Disconnected" "connect"
    assert_actions "persisted Unable" "true" "WarpProxy:40000" "40000" "Unable" "connect"
    assert_actions "persisted unknown status" "true" "WarpProxy:40000" "40000" "unknown" "connect"

    # Invalid inputs & arity.
    assert_fail_stderr "decide_setup_actions invalid target_port 80" "invalid proxy port" "1024..=65535" \
        decide_setup_actions "true" "WarpProxy:40000" "80" "Connected"
    assert_fail_stderr "decide_setup_actions leading zero target_port" "invalid proxy port" "1024..=65535" \
        decide_setup_actions "true" "WarpProxy:40000" "040000" "Connected"
    assert_fail_stderr "decide_setup_actions 0 args" "expected 4 arguments" "" \
        decide_setup_actions
    assert_fail_stderr "decide_setup_actions 3 args" "expected 4 arguments" "" \
        decide_setup_actions "true" "WarpProxy:40000" "40000"
    assert_fail_stderr "decide_setup_actions 5 args" "expected 4 arguments" "" \
        decide_setup_actions "true" "WarpProxy:40000" "40000" "Connected" "extra"
}

test_sourcing_hygiene
test_validate_proxy_port
test_validate_positive_int
test_build_nft_ruleset
test_parse_warp_mode_port
test_parse_warp_status
test_decide_setup_actions

printf 'PASS: %d check(s) passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[ "$FAIL_COUNT" -eq 0 ]
