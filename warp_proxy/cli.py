"""CLI dispatcher, PATH hardening, and structured error formatting."""

from collections.abc import Mapping, MutableMapping, Sequence
import os
import sys
from typing import TextIO

from warp_proxy.core import (
    DEFAULT_LOG_LEVEL,
    ConfigError,
    PreconditionError,
    parse_log_level,
    parse_positive_int,
    parse_proxy_port,
)
from warp_proxy.runtime import (
    EntrypointOps,
    HealthcheckOps,
    RealSystemOps,
    SupervisorOps,
    run_entrypoint,
    run_healthcheck,
    run_supervisor,
)

DEFAULT_RUN_SCRIPT_PATH = "/usr/local/lib/warp/warp-run"
_REQUIRED_SBIN_DIRS = ("/usr/sbin", "/sbin")


def ensure_sbin_in_path(path_value: str | None) -> str:
    """Append /usr/sbin and /sbin if missing, avoiding duplicates and empty segments."""
    entries = [entry for entry in (path_value or "").split(":") if entry]
    for sbin_dir in _REQUIRED_SBIN_DIRS:
        if sbin_dir not in entries:
            entries.append(sbin_dir)
    return ":".join(entries)


def _write_error(stderr: TextIO, message: str) -> None:
    stderr.write(f"{message}\n")
    stderr.flush()


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    ops: EntrypointOps | SupervisorOps | HealthcheckOps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    path_env: MutableMapping[str, str] | None = None,
    run_script_path: str = DEFAULT_RUN_SCRIPT_PATH,
) -> int:
    """Dispatch warp-proxy subcommands with injectable environment and system ops."""
    args = list(sys.argv[1:] if argv is None else argv)
    effective_env: Mapping[str, str] = os.environ if env is None else env
    effective_stderr: TextIO = sys.stderr if stderr is None else stderr
    effective_ops: EntrypointOps | SupervisorOps | HealthcheckOps = (
        RealSystemOps(stdout=stdout, stderr=effective_stderr) if ops is None else ops
    )

    if not args:
        _write_error(
            effective_stderr,
            "warp-proxy: expected subcommand (entrypoint | run | healthcheck)",
        )
        return 1

    target_path_env = os.environ if (path_env is None and env is None) else path_env
    if target_path_env is not None:
        target_path_env["PATH"] = ensure_sbin_in_path(target_path_env.get("PATH"))

    subcommand, rest = args[0], args[1:]
    try:
        match subcommand:
            case "entrypoint":
                if rest:
                    _write_error(
                        effective_stderr,
                        f"entrypoint: expected 0 arguments, got {len(rest)}",
                    )
                    return 1
                if not isinstance(effective_ops, EntrypointOps):
                    raise TypeError(
                        f"entrypoint: incompatible ops collaborator {type(effective_ops).__name__}"
                    )
                run_entrypoint(effective_env, effective_ops, run_script_path)
            case "run":
                if len(rest) not in (3, 4):
                    _write_error(
                        effective_stderr,
                        "warp-run: expected <port> <ipc_timeout_secs> <connect_timeout_secs> [log_level]",
                    )
                    return 1
                if not isinstance(effective_ops, SupervisorOps):
                    raise TypeError(
                        f"warp-run: incompatible ops collaborator {type(effective_ops).__name__}"
                    )
                port = parse_proxy_port(rest[0])
                ipc_timeout = parse_positive_int("WARP_IPC_TIMEOUT_SECS", rest[1])
                connect_timeout = parse_positive_int("WARP_CONNECT_TIMEOUT_SECS", rest[2])
                log_level = parse_log_level(rest[3]) if len(rest) == 4 else DEFAULT_LOG_LEVEL
                return run_supervisor(
                    port,
                    ipc_timeout,
                    connect_timeout,
                    effective_ops,
                    log_level=log_level,
                )
            case "healthcheck":
                if rest:
                    _write_error(
                        effective_stderr,
                        f"healthcheck: expected 0 arguments, got {len(rest)}",
                    )
                    return 1
                if not isinstance(effective_ops, HealthcheckOps):
                    raise TypeError(
                        f"healthcheck: incompatible ops collaborator {type(effective_ops).__name__}"
                    )
                return run_healthcheck(effective_env, effective_ops)
            case _:
                _write_error(
                    effective_stderr,
                    f"warp-proxy: unknown subcommand {subcommand!r} "
                    "(expected entrypoint | run | healthcheck)",
                )
                return 1
    except (ConfigError, PreconditionError) as exc:
        label = "warp-run" if subcommand == "run" else subcommand
        _write_error(effective_stderr, f"{label}: {exc}")
        return 1
