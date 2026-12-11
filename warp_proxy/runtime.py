"""Imperative runtime shell, role-segregated Protocols, and RealSystemOps."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, NoReturn, Protocol, TextIO, runtime_checkable

from warp_proxy.core import (
    DEFAULT_LOG_LEVEL,
    DEFAULT_PROXY_PORT,
    Action,
    LogLevel,
    ModeState,
    PreconditionError,
    UnknownMode,
    WarpSvcLogFilter,
    build_nft_ruleset,
    decide_setup_actions,
    has_loopback_listener,
    normalize_wait_returncode,
    parse_config_from_env,
    parse_proxy_port,
    parse_warp_mode_port,
    parse_warp_status,
    validate_log_level,
    validate_positive_int,
    validate_proxy_port,
    verify_dropped_privileges_text,
)

WARP_RUN_DIR = "/run/cloudflare-warp"
WARP_STATE_DIR = "/var/lib/cloudflare-warp"
WARP_IPC_SOCKET = "/run/cloudflare-warp/warp_service"
WARP_SVC_BIN = "/bin/warp-svc"
PROC_ROUTE_LOCALNET = "/proc/sys/net/ipv4/conf/all/route_localnet"
PROC_SELF_STATUS = "/proc/self/status"

IPC_POLL_INTERVAL_SECS = 0.1
CONNECT_POLL_INTERVAL_SECS = 0.5
_FORWARDER_JOIN_TIMEOUT_SECS = 2.0
# Guard monotonic deadlines against IEEE-754 float accumulation (e.g. 10 * 0.1 < 1.0) triggering an extra sleep.
_DEADLINE_EPSILON = 1e-6
_DAEMON_CONNECT_ERR = "Unable to connect to the CloudflareWARP daemon"


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured output and exit code from a subprocess invocation."""

    returncode: int
    stdout: str
    stderr: str


class _TextLineStream(Protocol):
    """Minimal text line stream interface matching subprocess.Popen.stdout and io.StringIO."""

    def readline(self) -> str: ...

    def close(self) -> None: ...


class ProcessHandle(Protocol):
    """Minimal child process interface needed for supervision and RAII cleanup."""

    @property
    def stdout(self) -> _TextLineStream | None: ...

    def poll(self) -> int | None: ...

    def wait(self) -> int: ...

    def terminate(self) -> None: ...


@runtime_checkable
class EntrypointOps(Protocol):
    """Privileged container initialization operations needed by run_entrypoint."""

    @property
    def executable(self) -> str: ...

    def read_text(self, path: str) -> str: ...

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult: ...

    def makedirs(self, path: str, *, exist_ok: bool = True) -> None: ...

    def unlink_if_exists(self, path: str) -> None: ...

    def execvp(self, file: str, argv: Sequence[str]) -> NoReturn: ...


@runtime_checkable
class SupervisorOps(Protocol):
    """Unprivileged runtime supervision operations needed by run_supervisor."""

    def read_text(self, path: str) -> str: ...

    def is_socket(self, path: str) -> bool: ...

    def popen_cmd(self, argv: Sequence[str], *, pipe_stdout: bool = False) -> ProcessHandle: ...

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult: ...

    def register_signal(self, signum: int, handler: Callable[[int, object], None]) -> Any: ...

    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...

    def write_stdout(self, text: str) -> None: ...

    def emit_stderr(self, message: str) -> None: ...


@runtime_checkable
class HealthcheckOps(Protocol):
    """Probe operations needed by run_healthcheck."""

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult: ...

    def emit_stderr(self, message: str) -> None: ...


class RealSystemOps:
    """Production OS collaborator implementing EntrypointOps, SupervisorOps, and HealthcheckOps."""

    def __init__(
        self,
        *,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        self._stdout = stdout
        self._stderr = stderr

    @property
    def executable(self) -> str:
        return sys.executable

    def read_text(self, path: str) -> str:
        return Path(path).read_text(encoding="utf-8", errors="replace")

    def is_socket(self, path: str) -> bool:
        return Path(path).is_socket()

    def popen_cmd(self, argv: Sequence[str], *, pipe_stdout: bool = False) -> ProcessHandle:
        if pipe_stdout:
            return subprocess.Popen(
                list(argv),
                stdout=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        return subprocess.Popen(
            list(argv),
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult:
        proc = subprocess.run(
            list(argv),
            input=input_text,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            check=False,
        )
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )

    def makedirs(self, path: str, *, exist_ok: bool = True) -> None:
        os.makedirs(path, exist_ok=exist_ok)

    def unlink_if_exists(self, path: str) -> None:
        Path(path).unlink(missing_ok=True)

    def execvp(self, file: str, argv: Sequence[str]) -> NoReturn:
        os.execvp(file, list(argv))

    def register_signal(self, signum: int, handler: Callable[[int, object], None]) -> Any:
        return signal.signal(signum, handler)

    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def write_stdout(self, text: str) -> None:
        stream = self._stdout if self._stdout is not None else sys.stdout
        stream.write(text)
        stream.flush()

    def emit_stderr(self, message: str) -> None:
        stream = self._stderr if self._stderr is not None else sys.stderr
        stream.write(f"{message}\n")
        stream.flush()


@dataclass(frozen=True, slots=True)
class _DaemonState:
    is_registered: bool
    mode_state: ModeState
    status: str


def _format_cmd_detail(result: CommandResult) -> str:
    detail = (result.stderr or result.stdout).strip()
    return f": {detail}" if detail else ""


def _terminate_and_wait(proc: ProcessHandle) -> int:
    if proc.poll() is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
    return proc.wait()


def _check_alive_or_stopping(
    proc: ProcessHandle,
    phase: str,
    exit_if_stopping: Callable[[], int | None],
) -> int | None:
    if (rc := exit_if_stopping()) is not None:
        return rc
    if (dead_rc := proc.poll()) is not None:
        raise PreconditionError(
            f"warp-svc exited {phase} (exit {normalize_wait_returncode(dead_rc)})"
        )
    return None


def _run_warp_cli(
    ops: SupervisorOps,
    args: Sequence[str],
    *,
    merge_stderr: bool,
) -> CommandResult:
    try:
        return ops.run_cmd(["warp-cli", "--accept-tos", *args], merge_stderr=merge_stderr)
    except OSError as exc:
        raise PreconditionError(f"failed to execute warp-cli {' '.join(args)}: {exc}") from exc


def _run_warp_cli_strict(
    ops: SupervisorOps,
    proc: ProcessHandle,
    args: Sequence[str],
    *,
    merge_stderr: bool,
    failure_label: str,
    exit_if_stopping: Callable[[], int | None],
) -> CommandResult | int:
    if (rc := exit_if_stopping()) is not None:
        return rc
    res = _run_warp_cli(ops, args, merge_stderr=merge_stderr)
    if (rc := exit_if_stopping()) is not None:
        return rc
    if res.returncode != 0 or proc.poll() is not None:
        raise PreconditionError(
            f"{failure_label} (exit {res.returncode}){_format_cmd_detail(res)}"
        )
    return res


def _action_cli_args(action: Action, port: int) -> list[str]:
    match action:
        case Action.REGISTER:
            return ["registration", "new"]
        case Action.SET_MODE_PROXY:
            return ["mode", "proxy"]
        case Action.SET_PROXY_PORT:
            return ["proxy", "port", str(port)]
        case Action.CONNECT:
            return ["connect"]


def _probe_proxy_readiness(ops: HealthcheckOps, port: int) -> tuple[bool, str]:
    try:
        ss_res = ops.run_cmd(
            ["ss", "-tlnH", f"src 127.0.0.1 and sport = :{port}"],
            merge_stderr=False,
        )
    except OSError as exc:
        return False, f"no IPv4 loopback listener on 127.0.0.1:{port} ({exc})"
    if ss_res.returncode != 0 or not has_loopback_listener(ss_res.stdout, port):
        return False, f"no IPv4 loopback listener on 127.0.0.1:{port}"

    try:
        status_res = ops.run_cmd(
            ["warp-cli", "--accept-tos", "--json", "status"],
            merge_stderr=False,
        )
    except OSError as exc:
        return False, f"warp-cli --accept-tos --json status failed ({exc})"
    if status_res.returncode != 0:
        return False, f"warp-cli --accept-tos --json status failed (exit {status_res.returncode})"

    status = parse_warp_status(status_res.stdout)
    if status != "Connected":
        return False, f"expected status Connected, got '{status}'"
    return True, ""


def _wait_for_ipc_socket(
    ops: SupervisorOps,
    proc: ProcessHandle,
    ipc_timeout: int,
    exit_if_stopping: Callable[[], int | None],
) -> int | None:
    ipc_deadline = ops.monotonic() + ipc_timeout
    while not ops.is_socket(WARP_IPC_SOCKET):
        if (
            rc := _check_alive_or_stopping(
                proc, "prematurely before IPC socket became ready", exit_if_stopping
            )
        ) is not None:
            return rc
        if ops.monotonic() >= ipc_deadline - _DEADLINE_EPSILON:
            raise PreconditionError(
                f"timed out after {ipc_timeout}s waiting for {WARP_IPC_SOCKET}"
            )
        ops.sleep(IPC_POLL_INTERVAL_SECS)
    return exit_if_stopping()


def _query_daemon_state(
    ops: SupervisorOps,
    proc: ProcessHandle,
    exit_if_stopping: Callable[[], int | None],
) -> _DaemonState | int:
    status_res = _run_warp_cli_strict(
        ops,
        proc,
        ["--json", "status"],
        merge_stderr=False,
        failure_label="warp-cli --accept-tos --json status failed",
        exit_if_stopping=exit_if_stopping,
    )
    if isinstance(status_res, int):
        return status_res
    parsed_status = parse_warp_status(status_res.stdout)

    if (rc := exit_if_stopping()) is not None:
        return rc
    # warp-cli prints daemon-connect errors to stderr; merge_stderr=True lets us distinguish IPC failure from unregistered state.
    reg_res = _run_warp_cli(ops, ["registration", "show"], merge_stderr=True)
    if (rc := exit_if_stopping()) is not None:
        return rc
    if reg_res.returncode == 0:
        if (dead_rc := proc.poll()) is not None:
            raise PreconditionError(
                f"warp-svc exited during registration check "
                f"(exit {normalize_wait_returncode(dead_rc)})"
            )
        is_registered = True
    else:
        combined_reg_out = f"{reg_res.stdout}{reg_res.stderr}".strip()
        ipc_connect_err = _DAEMON_CONNECT_ERR in combined_reg_out
        if proc.poll() is not None or parsed_status != "Unable" or ipc_connect_err:
            raise PreconditionError(
                f"registration show failed unexpectedly (exit {reg_res.returncode}, "
                f"status '{parsed_status}'): {combined_reg_out}"
            )
        is_registered = False

    if is_registered:
        settings_res = _run_warp_cli_strict(
            ops,
            proc,
            ["settings", "list"],
            merge_stderr=False,
            failure_label="warp-cli --accept-tos settings list failed",
            exit_if_stopping=exit_if_stopping,
        )
        if isinstance(settings_res, int):
            return settings_res
        mode_state: ModeState = parse_warp_mode_port(settings_res.stdout)
    else:
        mode_state = UnknownMode()

    return _DaemonState(
        is_registered=is_registered,
        mode_state=mode_state,
        status=parsed_status,
    )


def _execute_setup_actions(
    ops: SupervisorOps,
    proc: ProcessHandle,
    actions: Sequence[Action],
    port: int,
    exit_if_stopping: Callable[[], int | None],
) -> int | None:
    for action in actions:
        res = _run_warp_cli_strict(
            ops,
            proc,
            _action_cli_args(action, port),
            merge_stderr=False,
            failure_label=f"action '{action}' failed",
            exit_if_stopping=exit_if_stopping,
        )
        if isinstance(res, int):
            return res
    return None


def _wait_for_convergence(
    ops: SupervisorOps,
    proc: ProcessHandle,
    port: int,
    connect_timeout: int,
    exit_if_stopping: Callable[[], int | None],
) -> int | None:
    conn_deadline = ops.monotonic() + connect_timeout
    while True:
        if (rc := _check_alive_or_stopping(proc, "during initial connect", exit_if_stopping)) is not None:
            return rc
        ready, _ = _probe_proxy_readiness(ops, port)
        if ready:
            return exit_if_stopping()
        if (rc := _check_alive_or_stopping(proc, "during initial connect", exit_if_stopping)) is not None:
            return rc
        if ops.monotonic() >= conn_deadline - _DEADLINE_EPSILON:
            ops.emit_stderr(
                f"warp-run: warning: proxy not yet Connected on 127.0.0.1:{port} "
                f"after {connect_timeout}s; warp-svc continues retrying"
            )
            return exit_if_stopping()
        ops.sleep(CONNECT_POLL_INTERVAL_SECS)


def run_entrypoint(env: Mapping[str, str], ops: EntrypointOps, run_script_path: str) -> NoReturn:
    """Validate preconditions, apply nftables DNAT, drop privileges via capsh, and exec runner."""
    cfg = parse_config_from_env(env)

    try:
        route_localnet = ops.read_text(PROC_ROUTE_LOCALNET).strip()
    except OSError:
        route_localnet = ""
    if route_localnet != "1":
        got = route_localnet or "missing"
        raise PreconditionError(
            f"net.ipv4.conf.all.route_localnet must equal 1 (got '{got}'); "
            "run with --sysctl net.ipv4.conf.all.route_localnet=1"
        )

    ruleset = build_nft_ruleset(cfg.proxy_port)
    try:
        nft_res = ops.run_cmd(["nft", "-f", "-"], input_text=ruleset)
    except OSError as exc:
        raise PreconditionError(
            f"failed to apply nftables DNAT rules for port {cfg.proxy_port} ({exc}); "
            "run with --cap-add=NET_ADMIN"
        ) from exc
    if nft_res.returncode != 0:
        raise PreconditionError(
            f"failed to apply nftables DNAT rules for port {cfg.proxy_port}"
            f"{_format_cmd_detail(nft_res)}; run with --cap-add=NET_ADMIN"
        )

    try:
        ops.makedirs(WARP_RUN_DIR, exist_ok=True)
        ops.makedirs(WARP_STATE_DIR, exist_ok=True)
        ops.unlink_if_exists(WARP_IPC_SOCKET)
    except OSError as exc:
        raise PreconditionError(f"failed to prepare runtime/state directories: {exc}") from exc

    capsh_argv = [
        "capsh",
        "--no-new-privs",
        "--caps=",
        f"--shell={ops.executable}",
        "--",
        "-I",
        run_script_path,
        str(cfg.proxy_port),
        str(cfg.ipc_timeout_secs),
        str(cfg.connect_timeout_secs),
        str(cfg.log_level),
    ]
    try:
        ops.execvp("capsh", capsh_argv)
    except OSError as exc:
        raise PreconditionError(f"failed to execute capsh: {exc}") from exc


def _start_stdout_forwarder(
    stream: _TextLineStream,
    log_level: LogLevel,
    ops: SupervisorOps,
) -> threading.Thread:
    log_filter = WarpSvcLogFilter(log_level)

    def _forward_stdout() -> None:
        try:
            for line in iter(stream.readline, ""):
                if log_filter.should_emit_line(line):
                    ops.write_stdout(line)
        except (ValueError, OSError):
            # Stream was closed during abnormal teardown or pipe shutdown.
            pass

    thread = threading.Thread(
        target=_forward_stdout,
        name="warp-svc-stdout",
        daemon=True,
    )
    thread.start()
    return thread


def run_supervisor(
    port: int,
    ipc_timeout: int,
    connect_timeout: int,
    ops: SupervisorOps,
    *,
    log_level: LogLevel = DEFAULT_LOG_LEVEL,
) -> int:
    """Verify dropped privileges, run and configure warp-svc, and await clean termination."""
    validate_proxy_port(port)
    validate_positive_int("WARP_IPC_TIMEOUT_SECS", ipc_timeout)
    validate_positive_int("WARP_CONNECT_TIMEOUT_SECS", connect_timeout)
    valid_log_level = validate_log_level(log_level)

    try:
        status_text = ops.read_text(PROC_SELF_STATUS)
    except OSError as exc:
        raise PreconditionError(f"failed to read {PROC_SELF_STATUS}: {exc}") from exc
    verify_dropped_privileges_text(status_text)

    stopping = False
    proc: ProcessHandle | None = None

    def _on_signal(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass

    def _exit_if_stopping() -> int | None:
        if not stopping or proc is None:
            return None
        return normalize_wait_returncode(_terminate_and_wait(proc))

    prev_term = ops.register_signal(signal.SIGTERM, _on_signal)
    prev_int_registered = False
    prev_int: Any = None
    stdout_stream: _TextLineStream | None = None
    forwarder: threading.Thread | None = None
    try:
        prev_int = ops.register_signal(signal.SIGINT, _on_signal)
        prev_int_registered = True

        try:
            try:
                proc = ops.popen_cmd([WARP_SVC_BIN], pipe_stdout=True)
            except OSError as exc:
                raise PreconditionError(f"failed to start {WARP_SVC_BIN}: {exc}") from exc

            stdout_stream = proc.stdout
            if stdout_stream is not None:
                forwarder = _start_stdout_forwarder(stdout_stream, valid_log_level, ops)

            if (rc := _exit_if_stopping()) is not None:
                return rc

            if (rc := _wait_for_ipc_socket(ops, proc, ipc_timeout, _exit_if_stopping)) is not None:
                return rc

            state_or_rc = _query_daemon_state(ops, proc, _exit_if_stopping)
            if isinstance(state_or_rc, int):
                return state_or_rc

            actions = decide_setup_actions(
                state_or_rc.is_registered,
                state_or_rc.mode_state,
                port,
                state_or_rc.status,
            )
            if (rc := _execute_setup_actions(ops, proc, actions, port, _exit_if_stopping)) is not None:
                return rc

            if (rc := _wait_for_convergence(ops, proc, port, connect_timeout, _exit_if_stopping)) is not None:
                return rc

            return normalize_wait_returncode(proc.wait())
        finally:
            try:
                if proc is not None and proc.poll() is None:
                    _terminate_and_wait(proc)
            finally:
                if forwarder is not None:
                    forwarder.join(timeout=_FORWARDER_JOIN_TIMEOUT_SECS)
                # Skip close() if the timed-out forwarder thread is still alive in readline(),
                # avoiding CPython BufferedReader lock contention when a grandchild holds the pipe FD open.
                if stdout_stream is not None and (
                    forwarder is None or not forwarder.is_alive()
                ):
                    try:
                        stdout_stream.close()
                    except (ValueError, OSError):
                        pass
    finally:
        try:
            if prev_int_registered:
                ops.register_signal(signal.SIGINT, prev_int)
        finally:
            ops.register_signal(signal.SIGTERM, prev_term)


def run_healthcheck(env: Mapping[str, str], ops: HealthcheckOps) -> int:
    """Verify IPv4 loopback listener and Connected WARP status for the configured port."""
    port = parse_proxy_port(env.get("WARP_PROXY_PORT", DEFAULT_PROXY_PORT))
    ready, failure_reason = _probe_proxy_readiness(ops, port)
    if not ready:
        ops.emit_stderr(f"healthcheck: {failure_reason}")
        return 1
    return 0
