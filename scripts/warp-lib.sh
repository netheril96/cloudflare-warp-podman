# shellcheck shell=sh
# Pure POSIX sh helper library for cloudflare-warp-podman.
# No top-level side effects, no global environment variable reads.

# Returns 0 iff $1 is a non-empty base-10 positive integer without leading zeros.
_warp_is_positive_int() {
    case "${1-}" in
        ''|0*|*[!0123456789]*) return 1 ;;
        *) return 0 ;;
    esac
}

# validate_positive_int <name> <value>
# Validates that <value> is a decimal integer >= 1 without leading zeros.
validate_positive_int() {
    if [ "$#" -ne 2 ] || [ -z "$1" ]; then
        printf '%s\n' "validate_positive_int: expected non-empty <name> and <value>" >&2
        return 1
    fi
    if ! _warp_is_positive_int "$2"; then
        printf '%s\n' "invalid $1 '$2': expected positive integer >= 1 without leading zeros" >&2
        return 1
    fi
    return 0
}

# validate_proxy_port <port>
# Validates that <port> is a decimal integer in 1024..=65535 without leading zeros.
validate_proxy_port() {
    if [ "$#" -ne 1 ]; then
        printf '%s\n' "validate_proxy_port: expected 1 argument, got $#" >&2
        return 1
    fi
    # Guard length <= 5 before numeric comparisons to avoid 64-bit integer overflow in sh.
    if ! _warp_is_positive_int "$1" || [ "${#1}" -gt 5 ] || [ "$1" -lt 1024 ] || [ "$1" -gt 65535 ]; then
        printf '%s\n' "invalid proxy port '$1': expected integer in 1024..=65535 without leading zeros" >&2
        return 1
    fi
    return 0
}

# build_nft_ruleset <port>
# Emits an idempotent nftables script redirecting container inbound and local-spliced
# proxy traffic on <port> to 127.0.0.1:<port>.
build_nft_ruleset() {
    validate_proxy_port "$@" || return 1
    # add+delete+add works both on fresh netns (where table ip nat does not exist yet)
    # and on container restarts (where table ip nat already exists).
    # output uses priority -100 (dstnat) with fib daddr type local so pasta local
    # socket splices are DNATed without hijacking outbound traffic to external <port>.
    printf '%s\n' \
        'add table ip nat' \
        'delete table ip nat' \
        'add table ip nat' \
        'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }' \
        "add rule ip nat prerouting iifname != \"lo\" tcp dport $1 dnat to 127.0.0.1:$1" \
        'add chain ip nat output { type nat hook output priority -100; policy accept; }' \
        "add rule ip nat output fib daddr type local tcp dport $1 dnat to 127.0.0.1:$1"
}

# parse_warp_mode_port <settings_text>
# Extracts "<mode>:<port>" (e.g. "WarpProxy:40000"), "<mode>:" for non-proxy modes
# (e.g. "WarpWithDnsOverHttps:"), or "unknown:" when missing/unparseable.
parse_warp_mode_port() {
    if [ "$#" -ne 1 ]; then
        printf '%s\n' "parse_warp_mode_port: expected 1 argument, got $#" >&2
        return 1
    fi
    printf '%s\n' "$1" | (
        cr=$(printf '\r')
        tab=$(printf '\t')
        result=''
        while IFS= read -r line; do
            if [ -n "$result" ]; then
                continue
            fi
            line=${line%"$cr"}
            # Trim leading whitespace and at most one optional "(source)\t" tag prefix.
            _stripped_tag=0
            while :; do
                case "$line" in
                    " "*|"$tab"*) line=${line#?} ;;
                    "("*")"*)
                        if [ "$_stripped_tag" -eq 0 ]; then
                            case "${line#*\)}" in
                                " "*|"$tab"*)
                                    line=${line#*\)}
                                    _stripped_tag=1
                                    continue
                                    ;;
                            esac
                        fi
                        break
                        ;;
                    *) break ;;
                esac
            done
            case "$line" in
                "Mode:"*)
                    val=${line#Mode:}
                    IFS=" $tab"
                    set -f
                    # Word-splitting intentionally collapses surrounding and inner whitespace.
                    # shellcheck disable=SC2086
                    set -- $val
                    set +f
                    if [ "$#" -eq 4 ] && [ "$1" = "WarpProxy" ] && [ "$2" = "on" ] && [ "$3" = "port" ]; then
                        case "$4" in
                            ''|*[!0123456789]*) result='unknown:' ;;
                            *) result="WarpProxy:$4" ;;
                        esac
                    elif [ "$#" -eq 1 ]; then
                        case "$1" in
                            none|unknown) result='unknown:' ;;
                            [A-Za-z]*)
                                case "$1" in
                                    *[!A-Za-z0-9_+-]*) result='unknown:' ;;
                                    *) result="$1:" ;;
                                esac
                                ;;
                            *) result='unknown:' ;;
                        esac
                    else
                        result='unknown:'
                    fi
                    ;;
            esac
        done
        if [ -n "$result" ]; then
            printf '%s\n' "$result"
        else
            printf '%s\n' 'unknown:'
        fi
    )
}

# parse_warp_status <json_status>
# Extracts the top-level "status" string from `warp-cli --accept-tos --json status`,
# returning "unknown" when missing or malformed.
parse_warp_status() {
    if [ "$#" -ne 1 ]; then
        printf '%s\n' "parse_warp_status: expected 1 argument, got $#" >&2
        return 1
    fi
    printf '%s\n' "$1" | LC_ALL=C awk '
        function skip_ws(s, p,    c) {
            while (p <= length(s)) {
                c = substr(s, p, 1)
                if (c == " " || c == "\t" || c == "\n" || c == "\r") {
                    p++
                } else {
                    break
                }
            }
            return p
        }
        function scan_str(s, p,    c) {
            p++
            while (p <= length(s)) {
                c = substr(s, p, 1)
                if (c == "\\") {
                    p += 2
                    continue
                }
                if (c == "\"") {
                    return p + 1
                }
                p++
            }
            return 0
        }
        function scan_bare_val(s, p,    c) {
            while (p <= length(s)) {
                c = substr(s, p, 1)
                if (c == "," || c == "}" || c == "]" || c == ":" || c == "\"" ||
                    c == "{" || c == "[" || c == " " || c == "\t" || c == "\n" || c == "\r") {
                    break
                }
                p++
            }
            return p
        }
        {
            s = (NR == 1 ? $0 : s "\n" $0)
        }
        END {
            n = length(s)
            p = skip_ws(s, 1)
            if (p > n || substr(s, p, 1) != "{") {
                print "unknown"
                exit 0
            }
            depth = 1
            stack[1] = "{"
            state = "k"
            first = 1
            last_key = ""
            status = ""
            p++
            while (p <= n) {
                p = skip_ws(s, p)
                if (p > n) {
                    status = ""
                    break
                }
                c = substr(s, p, 1)
                if (depth == 1) {
                    if (state == "k") {
                        if (c == "}" && first) {
                            depth = 0
                            p++
                            break
                        }
                        if (c != "\"") {
                            status = ""
                            break
                        }
                        q = scan_str(s, p)
                        if (q == 0) {
                            status = ""
                            break
                        }
                        last_key = substr(s, p + 1, q - p - 2)
                        first = 0
                        state = ":"
                        p = q
                    } else if (state == ":") {
                        if (c != ":") {
                            status = ""
                            break
                        }
                        state = "v"
                        p++
                    } else if (state == "v") {
                        if (c == "\"") {
                            q = scan_str(s, p)
                            if (q == 0) {
                                status = ""
                                break
                            }
                            if (last_key == "status") {
                                status = substr(s, p + 1, q - p - 2)
                            }
                            last_key = ""
                            state = ","
                            p = q
                        } else if (c == "{" || c == "[") {
                            if (last_key == "status") {
                                status = ""
                            }
                            last_key = ""
                            depth++
                            stack[depth] = c
                            p++
                        } else {
                            q = scan_bare_val(s, p)
                            if (q == p) {
                                status = ""
                                break
                            }
                            bare = substr(s, p, q - p)
                            if (bare !~ /^(true|false|null|-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?)$/) {
                                status = ""
                                break
                            }
                            if (last_key == "status") {
                                status = ""
                            }
                            last_key = ""
                            state = ","
                            p = q
                        }
                    } else if (state == ",") {
                        if (c == ",") {
                            state = "k"
                            p++
                        } else if (c == "}") {
                            depth = 0
                            p++
                            break
                        } else {
                            status = ""
                            break
                        }
                    }
                } else {
                    if (c == "\"") {
                        q = scan_str(s, p)
                        if (q == 0) {
                            status = ""
                            break
                        }
                        p = q
                    } else if (c == "{" || c == "[") {
                        depth++
                        stack[depth] = c
                        p++
                    } else if (c == "}" || c == "]") {
                        if (c == "}" && stack[depth] != "{") {
                            status = ""
                            break
                        }
                        if (c == "]" && stack[depth] != "[") {
                            status = ""
                            break
                        }
                        depth--
                        if (depth == 1) {
                            state = ","
                        }
                        p++
                    } else {
                        p++
                    }
                }
            }
            p = skip_ws(s, p)
            if (depth != 0 || p <= n || status !~ /^[A-Za-z][A-Za-z0-9_-]*$/) {
                print "unknown"
            } else {
                print status
            }
        }
    '
}

# decide_setup_actions <is_registered> <mode_port> <target_port> <status>
# Outputs ordered newline-delimited action tokens: register, set-mode-proxy,
# set-proxy-port, connect.
decide_setup_actions() {
    if [ "$#" -ne 4 ]; then
        printf '%s\n' "decide_setup_actions: expected 4 arguments, got $#" >&2
        return 1
    fi
    validate_proxy_port "$3" || return 1
    (
        is_registered=$1
        mode_port=$2
        target_port=$3
        status=$4

        case "$mode_port" in
            *:*)
                current_mode=${mode_port%%:*}
                current_port=${mode_port#*:}
                ;;
            *)
                current_mode=$mode_port
                current_port=''
                ;;
        esac

        need_mode=0
        need_port=0
        need_connect=0

        if [ "$is_registered" != "true" ]; then
            printf '%s\n' "register"
            need_mode=1
            need_port=1
        fi
        if [ "$need_mode" -eq 1 ] || [ "$current_mode" != "WarpProxy" ]; then
            printf '%s\n' "set-mode-proxy"
            need_mode=1
            need_port=1
        fi
        # Switching from non-proxy to WarpProxy on default 40000 must still run set-proxy-port
        # to overwrite any stale proxy_port persisted in settings.json.
        if [ "$need_port" -eq 1 ] || [ "$current_port" != "$target_port" ]; then
            printf '%s\n' "set-proxy-port"
            need_port=1
        fi
        if [ "$need_mode" -eq 1 ] || [ "$need_port" -eq 1 ]; then
            need_connect=1
        else
            case "$status" in
                Connected|Connecting) ;;
                *) need_connect=1 ;;
            esac
        fi
        if [ "$need_connect" -eq 1 ]; then
            printf '%s\n' "connect"
        fi
    )
}
