"""Pure domain types, validation, parsing, and planning logic for warp_proxy."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import json
import re
from typing import TypeAlias

DEFAULT_PROXY_PORT = "40000"
DEFAULT_IPC_TIMEOUT_SECS = "15"
DEFAULT_CONNECT_TIMEOUT_SECS = "30"

MIN_PROXY_PORT = 1024
MAX_PROXY_PORT = 65535
MIN_TCP_PORT = 1

_POSITIVE_INT_RE = re.compile(r"[1-9][0-9]*", re.ASCII)
_LOG_LEVEL_RE = re.compile(r"[A-Za-z]+", re.ASCII)
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]", re.ASCII)
_TRACING_HEADER_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z"
    r"[ \t]+(TRACE|DEBUG|INFO|WARN|ERROR)(?:[ \t]+(.*)|$)",
    re.ASCII,
)
_DBUS_LOG_RE = re.compile(
    r"(?:network_info::linux::power_notifier\b|(?<![a-z0-9])d-?bus(?![a-z0-9]))",
    re.IGNORECASE | re.ASCII,
)
_MODE_LINE_RE = re.compile(r"[ \t]*(?:\([^)]*\)[ \t]+)?Mode:(.*)", re.ASCII)
_MODE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*", re.ASCII)
_STATUS_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*", re.ASCII)


class ConfigError(ValueError):
    """Raised when configuration values or CLI arguments are invalid."""


class PreconditionError(RuntimeError):
    """Raised when container preconditions or runtime invariants fail."""


class LogLevel(StrEnum):
    """Supported minimum log levels for filtered warp-svc stdout output."""

    TRACE = "trace"
    DEBUG = "debug"
    INFO = "info"
    WARN = "warn"
    ERROR = "error"
    OFF = "off"


DEFAULT_LOG_LEVEL = LogLevel.WARN

_LOG_LEVEL_BY_NAME: dict[str, LogLevel] = {level.value: level for level in LogLevel}
_LOG_LEVEL_RANKS: dict[LogLevel, int] = {
    LogLevel.TRACE: 10,
    LogLevel.DEBUG: 20,
    LogLevel.INFO: 30,
    LogLevel.WARN: 40,
    LogLevel.ERROR: 50,
    LogLevel.OFF: 60,
}


class Action(StrEnum):
    """Ordered setup steps needed to converge warp-svc to WarpProxy."""

    REGISTER = "register"
    SET_MODE_PROXY = "set-mode-proxy"
    SET_PROXY_PORT = "set-proxy-port"
    CONNECT = "connect"


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    """Validated runtime configuration parsed from container environment."""

    proxy_port: int
    ipc_timeout_secs: int
    connect_timeout_secs: int
    log_level: LogLevel = DEFAULT_LOG_LEVEL


@dataclass(frozen=True, slots=True)
class WarpProxyMode:
    """WARP configured in WarpProxy mode with an optional parsed port."""

    port: int | None


@dataclass(frozen=True, slots=True)
class NonProxyMode:
    """WARP configured in a non-proxy operating mode."""

    name: str


@dataclass(frozen=True, slots=True)
class UnknownMode:
    """WARP mode is absent, unset, or unparseable."""


ModeState: TypeAlias = WarpProxyMode | NonProxyMode | UnknownMode


def _safe_repr(value: object) -> str:
    try:
        return repr(value)
    except ValueError:
        # CPython's sys.get_int_max_str_digits() (default 4300) raises ValueError on repr() of huge ints.
        return f"<{type(value).__name__} exceeding string digit limit>"


def _proxy_port_error(value: object) -> ConfigError:
    return ConfigError(
        f"invalid WARP_PROXY_PORT {_safe_repr(value)}: expected integer in "
        f"{MIN_PROXY_PORT}..={MAX_PROXY_PORT} without leading zeros"
    )


def _positive_int_error(name: str, value: object) -> ConfigError:
    return ConfigError(
        f"invalid {name} {_safe_repr(value)}: expected positive integer >= 1 without leading zeros"
    )


def _log_level_error(value: object) -> ConfigError:
    valid_names = ", ".join(level.value for level in LogLevel)
    return ConfigError(f"invalid WARP_LOG_LEVEL {_safe_repr(value)}: expected one of {valid_names}")


def validate_proxy_port(port: int) -> int:
    """Validate an integer proxy port in 1024..=65535 (rejecting bool and non-int)."""
    if isinstance(port, bool) or not isinstance(port, int) or not (MIN_PROXY_PORT <= port <= MAX_PROXY_PORT):
        raise _proxy_port_error(port)
    return port


def validate_positive_int(name: str, value: int) -> int:
    """Validate a positive integer >= 1 (rejecting bool and non-int)."""
    if not isinstance(name, str) or not name:
        raise ConfigError("expected non-empty configuration variable name")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise _positive_int_error(name, value)
    return value


def parse_proxy_port(raw: str) -> int:
    """Parse an unprivileged TCP proxy port string in 1024..=65535 without leading zeros."""
    if not isinstance(raw, str) or len(raw) > 5 or _POSITIVE_INT_RE.fullmatch(raw) is None:
        raise _proxy_port_error(raw)
    return validate_proxy_port(int(raw))


def parse_positive_int(name: str, raw: str) -> int:
    """Parse a positive base-10 integer >= 1 without leading zeros."""
    if not isinstance(name, str) or not name:
        raise ConfigError("expected non-empty configuration variable name")
    if not isinstance(raw, str) or _POSITIVE_INT_RE.fullmatch(raw) is None:
        raise _positive_int_error(name, raw)
    try:
        value = int(raw)
    except ValueError as exc:
        # CPython's sys.get_int_max_str_digits() (default 4300) raises ValueError on >4300-digit strings.
        raise _positive_int_error(name, raw) from exc
    return validate_positive_int(name, value)


def parse_log_level(raw: str) -> LogLevel:
    """Parse a case-insensitive ASCII WARP_LOG_LEVEL name."""
    if not isinstance(raw, str) or _LOG_LEVEL_RE.fullmatch(raw) is None:
        raise _log_level_error(raw)
    level = _LOG_LEVEL_BY_NAME.get(raw.lower())
    if level is None:
        raise _log_level_error(raw)
    return level


def validate_log_level(level: LogLevel | str) -> LogLevel:
    """Validate a LogLevel enum value or canonical ASCII log level string."""
    if isinstance(level, LogLevel):
        return level
    return parse_log_level(level)


def parse_config_from_env(env: Mapping[str, str]) -> RuntimeConfig:
    """Parse and validate RuntimeConfig from an environment mapping."""
    return RuntimeConfig(
        proxy_port=parse_proxy_port(env.get("WARP_PROXY_PORT", DEFAULT_PROXY_PORT)),
        ipc_timeout_secs=parse_positive_int(
            "WARP_IPC_TIMEOUT_SECS",
            env.get("WARP_IPC_TIMEOUT_SECS", DEFAULT_IPC_TIMEOUT_SECS),
        ),
        connect_timeout_secs=parse_positive_int(
            "WARP_CONNECT_TIMEOUT_SECS",
            env.get("WARP_CONNECT_TIMEOUT_SECS", DEFAULT_CONNECT_TIMEOUT_SECS),
        ),
        log_level=parse_log_level(env.get("WARP_LOG_LEVEL", DEFAULT_LOG_LEVEL.value)),
    )


def build_nft_ruleset(port: int) -> str:
    """Build the idempotent nftables DNAT ruleset for inbound and local-spliced traffic."""
    valid_port = validate_proxy_port(port)
    # add+delete+add works identically on fresh namespaces and container restarts;
    # output priority -100 with fib daddr type local handles pasta socket splices
    # without hijacking outbound traffic to external hosts on the same port.
    lines = (
        "add table ip nat",
        "delete table ip nat",
        "add table ip nat",
        "add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }",
        f'add rule ip nat prerouting iifname != "lo" tcp dport {valid_port} dnat to 127.0.0.1:{valid_port}',
        "add chain ip nat output { type nat hook output priority -100; policy accept; }",
        f"add rule ip nat output fib daddr type local tcp dport {valid_port} dnat to 127.0.0.1:{valid_port}",
    )
    return "\n".join(lines) + "\n"


def _parse_optional_tcp_port(raw: str) -> int | None:
    if len(raw) > 5 or _POSITIVE_INT_RE.fullmatch(raw) is None:
        return None
    port = int(raw)
    if MIN_TCP_PORT <= port <= MAX_PROXY_PORT:
        return port
    return None


def parse_warp_mode_port(settings_text: str) -> ModeState:
    """Parse the first Mode line from `warp-cli --accept-tos settings list` output."""
    for raw_line in settings_text.split("\n"):
        line = raw_line.rstrip("\r")
        matched = _MODE_LINE_RE.fullmatch(line)
        if matched is None:
            continue

        tokens = [tok for tok in re.split(r"[ \t]+", matched.group(1)) if tok]
        if not tokens:
            return UnknownMode()

        if tokens[0] == "WarpProxy":
            if len(tokens) == 1:
                return WarpProxyMode(port=None)
            if len(tokens) == 4 and tokens[1] == "on" and tokens[2] == "port":
                return WarpProxyMode(port=_parse_optional_tcp_port(tokens[3]))
            return UnknownMode()

        if len(tokens) == 1 and tokens[0] not in ("none", "unknown") and _MODE_NAME_RE.fullmatch(tokens[0]):
            return NonProxyMode(name=tokens[0])

        return UnknownMode()

    return UnknownMode()


def parse_warp_status(json_text: str) -> str:
    """Extract the validated top-level 'status' string from `warp-cli --json status`."""
    try:
        data = json.loads(json_text)
    except (ValueError, RecursionError):
        return "unknown"

    if not isinstance(data, dict):
        return "unknown"

    status = data.get("status")
    if isinstance(status, str) and _STATUS_RE.fullmatch(status) is not None:
        return status
    return "unknown"


def has_loopback_listener(ss_output: str, port: int) -> bool:
    """Return True if ss output contains an exact whitespace-delimited 127.0.0.1:<port> token."""
    valid_port = validate_proxy_port(port)
    target = f"127.0.0.1:{valid_port}"
    return target in ss_output.split()


def verify_dropped_privileges_text(status_text: str) -> None:
    """Verify NoNewPrivs=1 and zero CapEff/CapPrm in /proc/self/status text."""
    fields: dict[str, str] = {}
    for raw_line in status_text.split("\n"):
        line = raw_line.rstrip("\r")
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        fields[key.strip(" \t")] = val.strip(" \t")

    nnp = fields.get("NoNewPrivs") or "missing"
    cap_eff = fields.get("CapEff") or "missing"
    cap_prm = fields.get("CapPrm") or "missing"

    if nnp != "1" or cap_eff != "0000000000000000" or cap_prm != "0000000000000000":
        raise PreconditionError(
            f"privilege drop invariant failed (NoNewPrivs={nnp}, CapEff={cap_eff}, CapPrm={cap_prm})"
        )


def decide_setup_actions(
    is_registered: bool,
    mode_state: ModeState,
    target_port: int,
    status: str,
) -> tuple[Action, ...]:
    """Plan the ordered, idempotent setup actions required to reach connected WarpProxy."""
    valid_target = validate_proxy_port(target_port)

    match mode_state:
        case WarpProxyMode(port=current_port):
            is_proxy_mode = True
        case NonProxyMode() | UnknownMode():
            is_proxy_mode = False
            current_port = None
        case _:
            raise TypeError(f"unexpected mode_state: {mode_state!r}")

    actions: list[Action] = []
    need_mode = False
    need_port = False

    if not is_registered:
        actions.append(Action.REGISTER)
        need_mode = True
        need_port = True

    if need_mode or not is_proxy_mode:
        actions.append(Action.SET_MODE_PROXY)
        need_mode = True
        need_port = True

    # Switching from non-proxy to WarpProxy on default 40000 must still run set-proxy-port
    # to overwrite any stale proxy_port persisted in settings.json.
    if need_port or current_port != valid_target:
        actions.append(Action.SET_PROXY_PORT)
        need_port = True

    if need_mode or need_port or status not in ("Connected", "Connecting"):
        actions.append(Action.CONNECT)

    return tuple(actions)


def normalize_wait_returncode(rc: int) -> int:
    """Convert subprocess negative signal codes (-sig) into POSIX shell exit codes (128+sig)."""
    if isinstance(rc, bool) or not isinstance(rc, int):
        raise TypeError(f"expected int returncode, got {rc!r}")
    if rc < 0:
        return 128 + (-rc)
    return rc


def _strip_trailing_newline(line: str) -> str:
    if line.endswith("\r\n"):
        return line[:-2]
    if line.endswith("\n"):
        return line[:-1]
    return line


def _is_dbus_log(text: str) -> bool:
    """Return True if log text references D-Bus or Linux power_notifier."""
    return _DBUS_LOG_RE.search(text) is not None


class WarpSvcLogFilter:
    """Pure stateful multi-line filter suppressing D-Bus chatter and below-threshold logs."""

    def __init__(self, min_level: LogLevel = DEFAULT_LOG_LEVEL) -> None:
        self._min_level = validate_log_level(min_level)
        self._min_rank = _LOG_LEVEL_RANKS[self._min_level]
        self._emitting = self._min_level != LogLevel.OFF

    @property
    def min_level(self) -> LogLevel:
        """Configured minimum tracing level."""
        return self._min_level

    def should_emit_line(self, line: str) -> bool:
        """Return True when the given log line should be forwarded to container stdout."""
        if self._min_level == LogLevel.OFF:
            self._emitting = False
            return False

        stripped = _strip_trailing_newline(line)
        clean = _ANSI_CSI_RE.sub("", stripped)
        matched = _TRACING_HEADER_RE.fullmatch(clean)
        if matched is not None:
            level = _LOG_LEVEL_BY_NAME[matched.group(1).lower()]
            rest = matched.group(2) or ""
            self._emitting = (not _is_dbus_log(rest)) and (
                _LOG_LEVEL_RANKS[level] >= self._min_rank
            )
            return self._emitting

        return self._emitting and (not _is_dbus_log(clean))
