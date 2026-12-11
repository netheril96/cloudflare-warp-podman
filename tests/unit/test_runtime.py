"""Tier 1 isolated unit tests for warp_proxy.runtime using role-minimal fakes."""

from collections.abc import Callable, Mapping, Sequence
import io
from pathlib import Path
import signal
import sys
import tempfile
import threading
import unittest
from typing import Any, NoReturn, cast
from unittest.mock import patch

from warp_proxy.core import ConfigError, LogLevel, PreconditionError
from warp_proxy.runtime import (
    PROC_ROUTE_LOCALNET,
    PROC_SELF_STATUS,
    WARP_IPC_SOCKET,
    WARP_RUN_DIR,
    WARP_STATE_DIR,
    WARP_SVC_BIN,
    CommandResult,
    RealSystemOps,
    _TextLineStream,
    run_entrypoint,
    run_healthcheck,
    run_supervisor,
)

DROPPED_PRIVS_STATUS = (
    "Name:\tpython3\n"
    "Uid:\t0\t0\t0\t0\n"
    "NoNewPrivs:\t1\n"
    "CapInh:\t0000000000000000\n"
    "CapPrm:\t0000000000000000\n"
    "CapEff:\t0000000000000000\n"
    "CapAmb:\t0000000000000000\n"
)


class ExecvpInvoked(BaseException):
    """Sentinel raised by FakeEntrypointOps.execvp to model process replacement."""


class FakeEntrypointOps:
    """Role-minimal fake implementing EntrypointOps."""

    def __init__(
        self,
        *,
        executable: str = "/usr/bin/python3",
        files: Mapping[str, str | OSError] | None = None,
        nft_result: CommandResult | OSError | None = None,
        mkdir_error: OSError | None = None,
        unlink_error: OSError | None = None,
        exec_error: OSError | None = None,
    ) -> None:
        self.executable = executable
        self.files: dict[str, str | OSError] = dict(files or {})
        self.nft_result = nft_result if nft_result is not None else CommandResult(0, "", "")
        self.mkdir_error = mkdir_error
        self.unlink_error = unlink_error
        self.exec_error = exec_error
        self.cmds: list[tuple[list[str], str | None, bool]] = []
        self.created_dirs: list[tuple[str, bool]] = []
        self.unlinked_paths: list[str] = []
        self.execvp_call: tuple[str, list[str]] | None = None

    def read_text(self, path: str) -> str:
        val = self.files.get(path)
        if val is None:
            raise FileNotFoundError(path)
        if isinstance(val, OSError):
            raise val
        return val

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult:
        self.cmds.append((list(argv), input_text, merge_stderr))
        if isinstance(self.nft_result, OSError):
            raise self.nft_result
        return self.nft_result

    def makedirs(self, path: str, *, exist_ok: bool = True) -> None:
        self.created_dirs.append((path, exist_ok))
        if self.mkdir_error is not None:
            raise self.mkdir_error

    def unlink_if_exists(self, path: str) -> None:
        self.unlinked_paths.append(path)
        if self.unlink_error is not None:
            raise self.unlink_error

    def execvp(self, file: str, argv: Sequence[str]) -> NoReturn:
        self.execvp_call = (file, list(argv))
        if self.exec_error is not None:
            raise self.exec_error
        raise ExecvpInvoked()


class FakeProcessHandle:
    """Fake child ProcessHandle supporting stdout streaming, premature exit, signals, and RAII checks."""

    def __init__(
        self,
        *,
        terminate_rc: int = -15,
        final_rc: int = 0,
        stdout_lines: Sequence[str] | None = (),
        stdout_stream: _TextLineStream | None = None,
        on_wait: Callable[["FakeProcessHandle"], None] | None = None,
        raise_on_terminate: OSError | None = None,
    ) -> None:
        self.returncode: int | None = None
        self.terminate_rc = terminate_rc
        self.final_rc = final_rc
        self.on_wait = on_wait
        self.raise_on_terminate = raise_on_terminate
        self.terminated = False
        self.wait_calls = 0
        self.string_io: io.StringIO | None = None
        if stdout_stream is not None:
            self._stdout: _TextLineStream | None = stdout_stream
        elif stdout_lines is not None:
            self.string_io = io.StringIO("".join(stdout_lines))
            self._stdout = self.string_io
        else:
            self._stdout = None

    @property
    def stdout(self) -> _TextLineStream | None:
        return self._stdout

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        if self.raise_on_terminate is not None:
            raise self.raise_on_terminate
        if self.returncode is None:
            self.returncode = self.terminate_rc

    def wait(self) -> int:
        self.wait_calls += 1
        if self.on_wait is not None:
            self.on_wait(self)
        if self.returncode is None:
            self.returncode = self.final_rc
        return self.returncode


class FakeSupervisorOps:
    """Role-minimal fake implementing SupervisorOps without touching real signals or OS."""

    def __init__(
        self,
        *,
        status_text: str | OSError = DROPPED_PRIVS_STATUS,
        proc: FakeProcessHandle | None = None,
        popen_error: OSError | None = None,
        socket_checks: Sequence[bool] = (True,),
        cmd_handler: Callable[[list[str], bool], CommandResult] | None = None,
        on_popen: Callable[["FakeSupervisorOps"], None] | None = None,
        on_socket_check: Callable[[int, "FakeSupervisorOps"], None] | None = None,
    ) -> None:
        self.status_text = status_text
        self.proc = proc if proc is not None else FakeProcessHandle()
        self.popen_error = popen_error
        self.socket_checks = list(socket_checks)
        self.cmd_handler = cmd_handler
        self.on_popen = on_popen
        self.on_socket_check = on_socket_check

        self.now = 0.0
        self.sleep_calls: list[float] = []
        self.popen_calls: list[tuple[list[str], bool]] = []
        self.cmd_calls: list[tuple[list[str], bool]] = []
        self.stdout_writes: list[str] = []
        self.stderr_messages: list[str] = []
        self._socket_idx = 0

        self.orig_term = object()
        self.orig_int = object()
        self.current_signals: dict[int, Any] = {
            signal.SIGTERM: self.orig_term,
            signal.SIGINT: self.orig_int,
        }
        self.signal_registrations: list[tuple[int, Any]] = []

    @property
    def stdout_output(self) -> str:
        return "".join(self.stdout_writes)

    def read_text(self, path: str) -> str:
        if path != PROC_SELF_STATUS:
            raise FileNotFoundError(path)
        if isinstance(self.status_text, OSError):
            raise self.status_text
        return self.status_text

    def is_socket(self, path: str) -> bool:
        assert path == WARP_IPC_SOCKET
        idx = self._socket_idx
        self._socket_idx += 1
        if self.on_socket_check is not None:
            self.on_socket_check(idx, self)
        if idx < len(self.socket_checks):
            return self.socket_checks[idx]
        return self.socket_checks[-1]

    def popen_cmd(self, argv: Sequence[str], *, pipe_stdout: bool = False) -> FakeProcessHandle:
        self.popen_calls.append((list(argv), pipe_stdout))
        if self.popen_error is not None:
            raise self.popen_error
        if self.on_popen is not None:
            self.on_popen(self)
        return self.proc

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult:
        cmd = list(argv)
        self.cmd_calls.append((cmd, merge_stderr))
        if self.cmd_handler is None:
            raise AssertionError(f"unexpected run_cmd: {cmd}")
        return self.cmd_handler(cmd, merge_stderr)

    def register_signal(self, signum: int, handler: Callable[[int, object], None]) -> Any:
        prev = self.current_signals.get(signum)
        self.current_signals[signum] = handler
        self.signal_registrations.append((signum, handler))
        return prev

    def send_signal(self, signum: int) -> None:
        handler = self.current_signals.get(signum)
        if callable(handler):
            handler(signum, None)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleep_calls.append(seconds)
        self.now += seconds

    def write_stdout(self, text: str) -> None:
        self.stdout_writes.append(text)

    def emit_stderr(self, message: str) -> None:
        self.stderr_messages.append(message)


class FakeHealthcheckOps:
    """Role-minimal fake implementing HealthcheckOps."""

    def __init__(self, cmd_handler: Callable[[list[str], bool], CommandResult]) -> None:
        self.cmd_handler = cmd_handler
        self.cmd_calls: list[tuple[list[str], bool]] = []
        self.stderr_messages: list[str] = []

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        merge_stderr: bool = False,
    ) -> CommandResult:
        cmd = list(argv)
        self.cmd_calls.append((cmd, merge_stderr))
        return self.cmd_handler(cmd, merge_stderr)

    def emit_stderr(self, message: str) -> None:
        self.stderr_messages.append(message)


class TestRunEntrypoint(unittest.TestCase):
    def test_happy_path_default_and_custom_env(self) -> None:
        ops = FakeEntrypointOps(
            executable="/usr/bin/python3.13",
            files={PROC_ROUTE_LOCALNET: "1\n"},
        )
        with self.assertRaises(ExecvpInvoked):
            run_entrypoint(
                {
                    "WARP_PROXY_PORT": "40002",
                    "WARP_IPC_TIMEOUT_SECS": "10",
                    "WARP_CONNECT_TIMEOUT_SECS": "45",
                },
                ops,
                "/usr/local/lib/warp/warp-run",
            )

        self.assertEqual(len(ops.cmds), 1)
        cmd, stdin_text, merge_stderr = ops.cmds[0]
        self.assertEqual(cmd, ["nft", "-f", "-"])
        self.assertIn("127.0.0.1:40002", stdin_text or "")
        self.assertFalse(merge_stderr)
        self.assertEqual(
            ops.created_dirs,
            [(WARP_RUN_DIR, True), (WARP_STATE_DIR, True)],
        )
        self.assertEqual(ops.unlinked_paths, [WARP_IPC_SOCKET])
        self.assertEqual(
            ops.execvp_call,
            (
                "capsh",
                [
                    "capsh",
                    "--no-new-privs",
                    "--caps=",
                    "--shell=/usr/bin/python3.13",
                    "--",
                    "-I",
                    "/usr/local/lib/warp/warp-run",
                    "40002",
                    "10",
                    "45",
                    "warn",
                ],
            ),
        )

        # Explicit WARP_LOG_LEVEL override propagates in normalized lowercase form.
        ops_debug = FakeEntrypointOps(
            executable="/usr/bin/python3.13",
            files={PROC_ROUTE_LOCALNET: "1\n"},
        )
        with self.assertRaises(ExecvpInvoked):
            run_entrypoint(
                {"WARP_LOG_LEVEL": "DEBUG"},
                ops_debug,
                "/usr/local/lib/warp/warp-run",
            )
        assert ops_debug.execvp_call is not None
        self.assertEqual(ops_debug.execvp_call[1][-4:], ["40000", "15", "30", "debug"])

    def test_fails_on_missing_or_zero_route_localnet(self) -> None:
        for files, expected_got in (
            ({}, "missing"),
            ({PROC_ROUTE_LOCALNET: "0\n"}, "0"),
            ({PROC_ROUTE_LOCALNET: PermissionError("denied")}, "missing"),
        ):
            with self.subTest(expected_got=expected_got):
                ops = FakeEntrypointOps(files=files)
                with self.assertRaises(PreconditionError) as ctx:
                    run_entrypoint({}, ops, "/usr/local/lib/warp/warp-run")
                msg = str(ctx.exception)
                self.assertIn(expected_got, msg)
                self.assertIn("--sysctl net.ipv4.conf.all.route_localnet=1", msg)
                self.assertEqual(ops.cmds, [])
                self.assertIsNone(ops.execvp_call)

    def test_fails_on_nft_eperm_or_oserror(self) -> None:
        for nft_result in (
            CommandResult(1, "", "Operation not permitted"),
            FileNotFoundError("nft"),
        ):
            with self.subTest(nft_result=nft_result):
                ops = FakeEntrypointOps(
                    files={PROC_ROUTE_LOCALNET: "1\n"},
                    nft_result=nft_result,
                )
                with self.assertRaises(PreconditionError) as ctx:
                    run_entrypoint({}, ops, "/usr/local/lib/warp/warp-run")
                self.assertIn("--cap-add=NET_ADMIN", str(ctx.exception))
                self.assertIsNone(ops.execvp_call)

    def test_fails_on_dir_prep_or_execvp_oserror(self) -> None:
        for label, ops in (
            (
                "makedirs",
                FakeEntrypointOps(
                    files={PROC_ROUTE_LOCALNET: "1\n"},
                    mkdir_error=PermissionError("read-only"),
                ),
            ),
            (
                "unlink",
                FakeEntrypointOps(
                    files={PROC_ROUTE_LOCALNET: "1\n"},
                    unlink_error=PermissionError("unlink denied"),
                ),
            ),
        ):
            with self.subTest(label=label):
                with self.assertRaises(PreconditionError) as ctx:
                    run_entrypoint({}, ops, "/usr/local/lib/warp/warp-run")
                self.assertIn("failed to prepare runtime/state directories", str(ctx.exception))
                self.assertIsNone(ops.execvp_call)

        ops_exec = FakeEntrypointOps(
            files={PROC_ROUTE_LOCALNET: "1\n"},
            exec_error=FileNotFoundError("capsh"),
        )
        with self.assertRaises(PreconditionError) as ctx_exec:
            run_entrypoint({}, ops_exec, "/usr/local/lib/warp/warp-run")
        self.assertIn("capsh", str(ctx_exec.exception))


class TestRunSupervisor(unittest.TestCase):
    def _assert_signals_restored(self, ops: FakeSupervisorOps) -> None:
        self.assertIs(ops.current_signals[signal.SIGTERM], ops.orig_term)
        self.assertIs(ops.current_signals[signal.SIGINT], ops.orig_int)

    def test_rejects_invalid_args_and_privilege_checks(self) -> None:
        ops = FakeSupervisorOps()
        for bad_args in (
            (80, 15, 30),
            (True, 15, 30),
            (40000, 0, 30),
            (40000, True, 30),
            (40000, 15, 0),
            (40000, 15, False),
        ):
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(ConfigError):
                    run_supervisor(*bad_args, ops)
                self.assertEqual(ops.popen_calls, [])

        for bad_level in ("verbose", "", 123):
            with self.subTest(bad_level=bad_level):
                with self.assertRaises(ConfigError) as ctx:
                    run_supervisor(40000, 15, 30, ops, log_level=cast(Any, bad_level))
                self.assertIn("WARP_LOG_LEVEL", str(ctx.exception))
                self.assertEqual(ops.popen_calls, [])

        bad_priv_ops = FakeSupervisorOps(status_text="NoNewPrivs:\t0\nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\n")
        with self.assertRaises(PreconditionError):
            run_supervisor(40000, 15, 30, bad_priv_ops)
        self.assertEqual(bad_priv_ops.popen_calls, [])

        missing_status_ops = FakeSupervisorOps(status_text=FileNotFoundError(PROC_SELF_STATUS))
        with self.assertRaises(PreconditionError):
            run_supervisor(40000, 15, 30, missing_status_ops)

    def test_unregistered_boot_happy_path_skips_settings_list(self) -> None:
        def handler(cmd: list[str], merge_stderr: bool) -> CommandResult:
            if cmd == ["warp-cli", "--accept-tos", "--json", "status"]:
                self.assertFalse(merge_stderr)
                # First status call before registration returns Unable; convergence poll returns Connected.
                status_calls = [c for c, _ in ops.cmd_calls if c[-2:] == ["--json", "status"]]
                if len(status_calls) == 1:
                    return CommandResult(0, '{"status":"Unable"}', "")
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd == ["warp-cli", "--accept-tos", "registration", "show"]:
                self.assertTrue(merge_stderr)
                return CommandResult(1, "Error: Missing registration", "")
            if cmd == ["warp-cli", "--accept-tos", "registration", "new"]:
                return CommandResult(0, "Success", "")
            if cmd == ["warp-cli", "--accept-tos", "mode", "proxy"]:
                return CommandResult(0, "Success", "")
            if cmd == ["warp-cli", "--accept-tos", "proxy", "port", "40000"]:
                return CommandResult(0, "Success", "")
            if cmd == ["warp-cli", "--accept-tos", "connect"]:
                return CommandResult(0, "Success", "")
            if cmd[:2] == ["ss", "-tlnH"]:
                self.assertFalse(merge_stderr)
                return CommandResult(0, "LISTEN 0 128 127.0.0.1:40000 0.0.0.0:*\n", "")
            raise AssertionError(f"unexpected command: {cmd}")

        proc = FakeProcessHandle(final_rc=0)
        ops = FakeSupervisorOps(
            proc=proc,
            socket_checks=(False, False, True),
            cmd_handler=handler,
        )
        rc = run_supervisor(40000, 15, 30, ops)

        self.assertEqual(rc, 0)
        self.assertEqual(ops.popen_calls, [([WARP_SVC_BIN], True)])
        self.assertEqual(ops.sleep_calls, [0.1, 0.1])
        self.assertEqual(
            [cmd for cmd, _ in ops.cmd_calls],
            [
                ["warp-cli", "--accept-tos", "--json", "status"],
                ["warp-cli", "--accept-tos", "registration", "show"],
                ["warp-cli", "--accept-tos", "registration", "new"],
                ["warp-cli", "--accept-tos", "mode", "proxy"],
                ["warp-cli", "--accept-tos", "proxy", "port", "40000"],
                ["warp-cli", "--accept-tos", "connect"],
                ["ss", "-tlnH", "src 127.0.0.1 and sport = :40000"],
                ["warp-cli", "--accept-tos", "--json", "status"],
            ],
        )
        self.assertEqual(ops.stderr_messages, [])
        self.assertEqual(proc.wait_calls, 1)
        self.assertFalse(proc.terminated)
        self._assert_signals_restored(ops)

    def test_persisted_idempotent_and_port_change(self) -> None:
        def idempotent_handler(cmd: list[str], merge_stderr: bool) -> CommandResult:
            if cmd == ["warp-cli", "--accept-tos", "--json", "status"]:
                self.assertFalse(merge_stderr)
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd == ["warp-cli", "--accept-tos", "registration", "show"]:
                self.assertTrue(merge_stderr)
                return CommandResult(0, "ID: 1234", "")
            if cmd == ["warp-cli", "--accept-tos", "settings", "list"]:
                self.assertFalse(merge_stderr)
                return CommandResult(0, "(consumer overrides)\tMode: WarpProxy on port 40000\n", "")
            if cmd[:2] == ["ss", "-tlnH"]:
                return CommandResult(0, "LISTEN 0 128 127.0.0.1:40000 0.0.0.0:*\n", "")
            raise AssertionError(f"unexpected command: {cmd}")

        ops = FakeSupervisorOps(cmd_handler=idempotent_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops), 0)
        self.assertEqual(
            [cmd for cmd, _ in ops.cmd_calls],
            [
                ["warp-cli", "--accept-tos", "--json", "status"],
                ["warp-cli", "--accept-tos", "registration", "show"],
                ["warp-cli", "--accept-tos", "settings", "list"],
                ["ss", "-tlnH", "src 127.0.0.1 and sport = :40000"],
                ["warp-cli", "--accept-tos", "--json", "status"],
            ],
        )
        self._assert_signals_restored(ops)

        # Port change 40000 -> 40002 runs set-proxy-port + connect.
        def port_change_handler(cmd: list[str], _merge: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1234", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "(consumer overrides)\tMode: WarpProxy on port 40000\n", "")
            if cmd[-3:] == ["proxy", "port", "40002"]:
                return CommandResult(0, "Success", "")
            if cmd[-1:] == ["connect"]:
                return CommandResult(0, "Success", "")
            if cmd[:2] == ["ss", "-tlnH"]:
                return CommandResult(0, "LISTEN 0 128 127.0.0.1:40002 0.0.0.0:*\n", "")
            raise AssertionError(f"unexpected command: {cmd}")

        ops2 = FakeSupervisorOps(cmd_handler=port_change_handler)
        self.assertEqual(run_supervisor(40002, 15, 30, ops2), 0)
        self.assertIn(["warp-cli", "--accept-tos", "proxy", "port", "40002"], [c for c, _ in ops2.cmd_calls])
        self.assertIn(["warp-cli", "--accept-tos", "connect"], [c for c, _ in ops2.cmd_calls])

    def test_ipc_timeout_premature_exit_and_popen_error_with_raii(self) -> None:
        # 1. popen error still restores signal handlers.
        popen_err_ops = FakeSupervisorOps(popen_error=FileNotFoundError(WARP_SVC_BIN))
        with self.assertRaises(PreconditionError):
            run_supervisor(40000, 15, 30, popen_err_ops)
        self._assert_signals_restored(popen_err_ops)

        # 2. IPC timeout triggers terminate() + wait() RAII cleanup and restores signals.
        proc_timeout = FakeProcessHandle()
        timeout_ops = FakeSupervisorOps(proc=proc_timeout, socket_checks=(False,))
        with self.assertRaises(PreconditionError) as ctx:
            run_supervisor(40000, 1, 30, timeout_ops)
        self.assertIn("timed out after 1s", str(ctx.exception))
        self.assertTrue(proc_timeout.terminated)
        self.assertEqual(proc_timeout.wait_calls, 1)
        self.assertEqual(len(timeout_ops.sleep_calls), 10)
        self._assert_signals_restored(timeout_ops)

        # 3. Premature daemon death during IPC wait.
        proc_dead = FakeProcessHandle()

        def kill_on_second_check(idx: int, _ops: FakeSupervisorOps) -> None:
            if idx == 1:
                proc_dead.returncode = 17

        dead_ops = FakeSupervisorOps(
            proc=proc_dead,
            socket_checks=(False, False),
            on_socket_check=kill_on_second_check,
        )
        with self.assertRaises(PreconditionError) as dead_ctx:
            run_supervisor(40000, 15, 30, dead_ops)
        self.assertIn("prematurely before IPC socket", str(dead_ctx.exception))
        self.assertIn("exit 17", str(dead_ctx.exception))
        self.assertFalse(proc_dead.terminated)
        self._assert_signals_restored(dead_ops)

    def test_warp_cli_failure_modes_and_guarded_registration(self) -> None:
        # 1. status command failure.
        proc1 = FakeProcessHandle()
        ops1 = FakeSupervisorOps(
            proc=proc1,
            cmd_handler=lambda _cmd, _m: CommandResult(2, "", "ipc error"),
        )
        with self.assertRaises(PreconditionError) as ctx1:
            run_supervisor(40000, 15, 30, ops1)
        self.assertIn("--json status failed", str(ctx1.exception))
        self.assertTrue(proc1.terminated)
        self._assert_signals_restored(ops1)

        # 2. registration show fails with daemon-connect error even when status is Unable -> PreconditionError.
        proc2 = FakeProcessHandle()

        def daemon_err_reg(cmd: list[str], merge_stderr: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Unable"}', "")
            self.assertTrue(merge_stderr)
            return CommandResult(1, "Unable to connect to the CloudflareWARP daemon. Maybe the daemon is not running?", "")

        ops2 = FakeSupervisorOps(proc=proc2, cmd_handler=daemon_err_reg)
        with self.assertRaises(PreconditionError) as ctx2:
            run_supervisor(40000, 15, 30, ops2)
        self.assertIn("registration show failed unexpectedly", str(ctx2.exception))
        self.assertTrue(proc2.terminated)
        self._assert_signals_restored(ops2)

        # 3. registration show fails when status is Disconnected (not Unable) -> PreconditionError.
        proc3 = FakeProcessHandle()
        ops3 = FakeSupervisorOps(
            proc=proc3,
            cmd_handler=lambda cmd, _m: (
                CommandResult(0, '{"status":"Disconnected"}', "")
                if cmd[-2:] == ["--json", "status"]
                else CommandResult(1, "some error", "")
            ),
        )
        with self.assertRaises(PreconditionError):
            run_supervisor(40000, 15, 30, ops3)
        self.assertTrue(proc3.terminated)

        # 4. registration show succeeds but daemon already exited.
        proc4 = FakeProcessHandle()

        def reg_then_die(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            proc4.returncode = -11
            return CommandResult(0, "ID: 1", "")

        ops4 = FakeSupervisorOps(proc=proc4, cmd_handler=reg_then_die)
        with self.assertRaises(PreconditionError) as ctx4:
            run_supervisor(40000, 15, 30, ops4)
        self.assertIn("exited during registration check (exit 139)", str(ctx4.exception))
        self._assert_signals_restored(ops4)

        # 5. settings list failure.
        proc5 = FakeProcessHandle()

        def settings_fail(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            return CommandResult(3, "", "settings error")

        ops5 = FakeSupervisorOps(proc=proc5, cmd_handler=settings_fail)
        with self.assertRaises(PreconditionError) as ctx5:
            run_supervisor(40000, 15, 30, ops5)
        self.assertIn("settings list failed", str(ctx5.exception))
        self.assertTrue(proc5.terminated)

        # 6. Action failure triggers RAII cleanup.
        proc6 = FakeProcessHandle()

        def action_fail(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Disconnected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            return CommandResult(1, "", "connect rejected")

        ops6 = FakeSupervisorOps(proc=proc6, cmd_handler=action_fail)
        with self.assertRaises(PreconditionError) as ctx6:
            run_supervisor(40000, 15, 30, ops6)
        self.assertIn("action 'connect' failed", str(ctx6.exception))
        self.assertTrue(proc6.terminated)
        self._assert_signals_restored(ops6)

        # 7. OSError running warp-cli triggers PreconditionError + RAII cleanup.
        proc7 = FakeProcessHandle()

        def oserror_cmd(_cmd: list[str], _m: bool) -> CommandResult:
            raise FileNotFoundError("warp-cli")

        ops7 = FakeSupervisorOps(proc=proc7, cmd_handler=oserror_cmd)
        with self.assertRaises(PreconditionError) as ctx7:
            run_supervisor(40000, 15, 30, ops7)
        self.assertIn("failed to execute warp-cli", str(ctx7.exception))
        self.assertTrue(proc7.terminated)
        self._assert_signals_restored(ops7)

    def test_convergence_warning_and_daemon_death_during_connect(self) -> None:
        # 1. Convergence timeout emits warning and still awaits daemon exit.
        def still_connecting(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connecting"}', "")
            if cmd[:2] == ["ss", "-tlnH"]:
                return CommandResult(0, "", "")
            raise AssertionError(f"unexpected command: {cmd}")

        proc = FakeProcessHandle(final_rc=0)
        ops = FakeSupervisorOps(proc=proc, cmd_handler=still_connecting)
        rc = run_supervisor(40000, 15, 1, ops)
        self.assertEqual(rc, 0)
        self.assertEqual(ops.sleep_calls, [0.5, 0.5])
        self.assertEqual(len(ops.stderr_messages), 1)
        self.assertIn("warning: proxy not yet Connected on 127.0.0.1:40000 after 1s", ops.stderr_messages[0])
        self._assert_signals_restored(ops)

        # 2. Daemon crashes during initial connect loop.
        proc_crash = FakeProcessHandle()

        def crash_during_connect(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connecting"}', "")
            if cmd[:2] == ["ss", "-tlnH"]:
                proc_crash.returncode = 2
                return CommandResult(0, "", "")
            raise AssertionError(f"unexpected command: {cmd}")

        ops_crash = FakeSupervisorOps(proc=proc_crash, cmd_handler=crash_during_connect)
        with self.assertRaises(PreconditionError) as crash_ctx:
            run_supervisor(40000, 15, 5, ops_crash)
        self.assertIn("exited during initial connect (exit 2)", str(crash_ctx.exception))
        self._assert_signals_restored(ops_crash)

    def test_sigterm_and_sigint_across_all_phases(self) -> None:
        # 1. Signal arrives in race window during popen_cmd before proc assigned.
        proc_race = FakeProcessHandle(terminate_rc=-15)
        ops_race = FakeSupervisorOps(
            proc=proc_race,
            on_popen=lambda o: o.send_signal(signal.SIGTERM),
        )
        self.assertEqual(run_supervisor(40000, 15, 30, ops_race), 143)
        self.assertTrue(proc_race.terminated)
        self.assertEqual(proc_race.wait_calls, 1)
        self.assertEqual(ops_race.cmd_calls, [])
        self._assert_signals_restored(ops_race)

        # 2. Signal arrives during IPC socket poll (also tests ProcessLookupError on terminate).
        proc_ipc = FakeProcessHandle(terminate_rc=0, raise_on_terminate=ProcessLookupError())
        ops_ipc = FakeSupervisorOps(
            proc=proc_ipc,
            socket_checks=(False, False),
            on_socket_check=lambda idx, o: o.send_signal(signal.SIGINT) if idx == 1 else None,
        )
        self.assertEqual(run_supervisor(40000, 15, 30, ops_ipc), 0)
        self.assertTrue(proc_ipc.terminated)
        self._assert_signals_restored(ops_ipc)

        # 3a. Signal arrives during warp-cli --json status.
        proc_st = FakeProcessHandle(terminate_rc=-15)

        def sig_on_status(_cmd: list[str], _m: bool) -> CommandResult:
            ops_st.send_signal(signal.SIGTERM)
            return CommandResult(0, '{"status":"Connected"}', "")

        ops_st = FakeSupervisorOps(proc=proc_st, cmd_handler=sig_on_status)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_st), 143)
        self.assertTrue(proc_st.terminated)
        self._assert_signals_restored(ops_st)

        # 3b. Signal arrives during registration show.
        proc_cli = FakeProcessHandle(terminate_rc=-15)

        def sig_on_reg(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            ops_cli.send_signal(signal.SIGTERM)
            return CommandResult(0, "ID: 1", "")

        ops_cli = FakeSupervisorOps(proc=proc_cli, cmd_handler=sig_on_reg)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_cli), 143)
        self.assertTrue(proc_cli.terminated)
        self._assert_signals_restored(ops_cli)

        # 3c. Signal arrives during settings list.
        proc_set = FakeProcessHandle(terminate_rc=-15)

        def sig_on_settings(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            ops_set.send_signal(signal.SIGTERM)
            return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")

        ops_set = FakeSupervisorOps(proc=proc_set, cmd_handler=sig_on_settings)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_set), 143)
        self.assertTrue(proc_set.terminated)
        self._assert_signals_restored(ops_set)

        # 3d. Signal arrives during setup action execution.
        proc_act = FakeProcessHandle(terminate_rc=-15)

        def sig_on_action(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Disconnected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            ops_act.send_signal(signal.SIGTERM)
            return CommandResult(0, "Success", "")

        ops_act = FakeSupervisorOps(proc=proc_act, cmd_handler=sig_on_action)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_act), 143)
        self.assertTrue(proc_act.terminated)
        self._assert_signals_restored(ops_act)

        # 4. Signal arrives during convergence poll (on ss and during sleep).
        proc_conv = FakeProcessHandle(terminate_rc=-15)

        def sig_on_ss(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            ops_conv.send_signal(signal.SIGTERM)
            return CommandResult(0, "", "")

        ops_conv = FakeSupervisorOps(proc=proc_conv, cmd_handler=sig_on_ss)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_conv), 143)
        self.assertTrue(proc_conv.terminated)
        self._assert_signals_restored(ops_conv)

        # Signal arrives during sleep between convergence ticks (caught at loop top).
        proc_sleep = FakeProcessHandle(terminate_rc=-15)

        def not_ready_handler(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connecting"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            return CommandResult(0, "", "")

        class _SignalOnSleepOps(FakeSupervisorOps):
            def sleep(self, seconds: float) -> None:
                super().sleep(seconds)
                self.send_signal(signal.SIGTERM)

        ops_sleep = _SignalOnSleepOps(proc=proc_sleep, cmd_handler=not_ready_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_sleep), 143)
        self.assertTrue(proc_sleep.terminated)
        self._assert_signals_restored(ops_sleep)

        # Signal registration failure on SIGINT still restores SIGTERM.
        class _FailSigintOps(FakeSupervisorOps):
            def register_signal(self, signum: int, handler: Callable[[int, object], None]) -> Any:
                if signum == signal.SIGINT and handler is not self.orig_int:
                    raise OSError("sigint denied")
                return super().register_signal(signum, handler)

        ops_sigfail = _FailSigintOps()
        with self.assertRaises(OSError):
            run_supervisor(40000, 15, 30, ops_sigfail)
        self.assertIs(ops_sigfail.current_signals[signal.SIGTERM], ops_sigfail.orig_term)

        # 5. Signal arrives during steady-state wait(), plus ProcessLookupError resilience.
        def trigger_sig_in_wait(p: FakeProcessHandle) -> None:
            ops_wait.send_signal(signal.SIGTERM)
            p.returncode = -15

        proc_wait = FakeProcessHandle(
            terminate_rc=-15,
            on_wait=trigger_sig_in_wait,
            raise_on_terminate=ProcessLookupError(),
        )

        def steady_handler(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            return CommandResult(0, "LISTEN 0 128 127.0.0.1:40000 0.0.0.0:*\n", "")

        ops_wait = FakeSupervisorOps(proc=proc_wait, cmd_handler=steady_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_wait), 143)
        self._assert_signals_restored(ops_wait)

    def test_stdout_filtering_levels_and_dbus_suppression(self) -> None:
        def healthy_handler(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            return CommandResult(0, "LISTEN 0 128 127.0.0.1:40000 0.0.0.0:*\n", "")

        sample_lines = (
            "Initializing dbus connection\n",
            "2026-04-10T01:02:03.100000Z  INFO warp::bus: Initializing actor bus\n",
            "2026-04-10T01:02:03.200000Z DEBUG route-change: Routes changed:\n",
            "NewNeighbour; Destination: fe80::1;\n",
            "2026-04-10T01:02:03.300000Z  WARN network_info::linux::power_notifier: init failed\n",
            "  Caused by: dbus socket missing\n",
            "2026-04-10T01:02:03.400000Z ERROR warp_svc: D-Bus error on /run/dbus/system_bus_socket\n",
            "2026-04-10T01:02:03.500000Z  WARN warp::tunnel: Degraded:\n",
            "  loss_percent=2.0\n",
            "2026-04-10T01:02:04Z ERROR warp::core: Fatal error\n",
        )

        # Default LogLevel.WARN keeps WARN/ERROR non-dbus lines and drops DEBUG/INFO/D-Bus.
        proc_warn = FakeProcessHandle(stdout_lines=sample_lines)
        ops_warn = FakeSupervisorOps(proc=proc_warn, cmd_handler=healthy_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_warn), 0)
        assert proc_warn.string_io is not None
        self.assertTrue(proc_warn.string_io.closed)
        self.assertEqual(
            ops_warn.stdout_output,
            (
                "2026-04-10T01:02:03.500000Z  WARN warp::tunnel: Degraded:\n"
                "  loss_percent=2.0\n"
                "2026-04-10T01:02:04Z ERROR warp::core: Fatal error\n"
            ),
        )

        # LogLevel.DEBUG emits INFO + DEBUG (including actor bus and route-change) while STILL dropping D-Bus.
        proc_dbg = FakeProcessHandle(stdout_lines=sample_lines)
        ops_dbg = FakeSupervisorOps(proc=proc_dbg, cmd_handler=healthy_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_dbg, log_level=LogLevel.DEBUG), 0)
        self.assertEqual(
            ops_dbg.stdout_output,
            (
                "2026-04-10T01:02:03.100000Z  INFO warp::bus: Initializing actor bus\n"
                "2026-04-10T01:02:03.200000Z DEBUG route-change: Routes changed:\n"
                "NewNeighbour; Destination: fe80::1;\n"
                "2026-04-10T01:02:03.500000Z  WARN warp::tunnel: Degraded:\n"
                "  loss_percent=2.0\n"
                "2026-04-10T01:02:04Z ERROR warp::core: Fatal error\n"
            ),
        )

        # LogLevel.OFF suppresses everything.
        proc_off = FakeProcessHandle(stdout_lines=sample_lines)
        ops_off = FakeSupervisorOps(proc=proc_off, cmd_handler=healthy_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_off, log_level=LogLevel.OFF), 0)
        self.assertEqual(ops_off.stdout_output, "")

        # proc.stdout is None is handled safely.
        proc_none = FakeProcessHandle(stdout_lines=None)
        ops_none = FakeSupervisorOps(proc=proc_none, cmd_handler=healthy_handler)
        self.assertEqual(run_supervisor(40000, 15, 30, ops_none), 0)
        self.assertEqual(ops_none.stdout_output, "")

    def test_stdout_flushed_on_error_sigterm_and_abnormal_stream_teardown(self) -> None:
        # 1. Premature PreconditionError (IPC timeout) still joins forwarder and flushes WARN line.
        proc_err = FakeProcessHandle(
            stdout_lines=(
                "2026-04-10T01:02:03Z DEBUG ignored\n",
                "2026-04-10T01:02:04Z  WARN warp::boot: early warning\n",
            )
        )
        ops_err = FakeSupervisorOps(proc=proc_err, socket_checks=(False,))
        with self.assertRaises(PreconditionError):
            run_supervisor(40000, 1, 30, ops_err)
        assert proc_err.string_io is not None
        self.assertTrue(proc_err.string_io.closed)
        self.assertEqual(ops_err.stdout_output, "2026-04-10T01:02:04Z  WARN warp::boot: early warning\n")
        self._assert_signals_restored(ops_err)

        # 2. SIGTERM path (_exit_if_stopping) flushes logs before returning exit code 143.
        proc_sig = FakeProcessHandle(
            terminate_rc=-15,
            stdout_lines=(
                "2026-04-10T01:02:03Z  INFO ignored\n",
                "2026-04-10T01:02:04Z ERROR warp::net: shutting down\n",
            ),
        )
        ops_sig = FakeSupervisorOps(
            proc=proc_sig,
            on_popen=lambda o: o.send_signal(signal.SIGTERM),
        )
        self.assertEqual(run_supervisor(40000, 15, 30, ops_sig), 143)
        assert proc_sig.string_io is not None
        self.assertTrue(proc_sig.string_io.closed)
        self.assertEqual(ops_sig.stdout_output, "2026-04-10T01:02:04Z ERROR warp::net: shutting down\n")
        self._assert_signals_restored(ops_sig)

        # 3. ValueError/OSError raised from stream.readline() during abnormal teardown is swallowed cleanly.
        def healthy_handler(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[-2:] == ["--json", "status"]:
                return CommandResult(0, '{"status":"Connected"}', "")
            if cmd[-2:] == ["registration", "show"]:
                return CommandResult(0, "ID: 1", "")
            if cmd[-2:] == ["settings", "list"]:
                return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
            return CommandResult(0, "LISTEN 0 128 127.0.0.1:40000 0.0.0.0:*\n", "")

        class _ClosedStream:
            def __init__(self) -> None:
                self.calls = 0
                self.closed = False

            def readline(self) -> str:
                self.calls += 1
                if self.calls == 1:
                    return "2026-04-10T01:02:04Z  WARN warp::boot: first\n"
                raise ValueError("I/O operation on closed file")

            def close(self) -> None:
                self.closed = True

        bad_stream = _ClosedStream()
        ops_closed = FakeSupervisorOps(
            proc=FakeProcessHandle(stdout_stream=bad_stream),
            cmd_handler=healthy_handler,
        )
        self.assertEqual(run_supervisor(40000, 15, 30, ops_closed), 0)
        self.assertTrue(bad_stream.closed)
        self.assertEqual(ops_closed.stdout_output, "2026-04-10T01:02:04Z  WARN warp::boot: first\n")

        # 3b. OSError raised by stream.close() during teardown is also swallowed cleanly.
        class _CloseErrorStream:
            def readline(self) -> str:
                return ""

            def close(self) -> None:
                raise OSError("EBADF")

        ops_close_err = FakeSupervisorOps(
            proc=FakeProcessHandle(stdout_stream=_CloseErrorStream()),
            cmd_handler=healthy_handler,
        )
        self.assertEqual(run_supervisor(40000, 15, 30, ops_close_err), 0)

        # 4. If forwarder thread stays alive past join timeout, close() is NOT called.
        release = threading.Event()
        entered = threading.Event()

        class _HungStream:
            def __init__(self) -> None:
                self.closed = False

            def readline(self) -> str:
                entered.set()
                release.wait(timeout=2.0)
                return ""

            def close(self) -> None:
                self.closed = True

        hung_stream = _HungStream()
        ops_hung = FakeSupervisorOps(
            proc=FakeProcessHandle(stdout_stream=hung_stream),
            cmd_handler=healthy_handler,
        )
        try:
            with patch("warp_proxy.runtime._FORWARDER_JOIN_TIMEOUT_SECS", 0.01):
                self.assertEqual(run_supervisor(40000, 15, 30, ops_hung), 0)
            self.assertTrue(entered.is_set())
            self.assertFalse(hung_stream.closed)
        finally:
            release.set()


class TestRunHealthcheck(unittest.TestCase):
    def test_healthy_default_and_custom_port(self) -> None:
        for env, port in (({}, 40000), ({"WARP_PROXY_PORT": "40002"}, 40002)):
            with self.subTest(port=port):
                def ok_handler(cmd: list[str], merge_stderr: bool, p: int = port) -> CommandResult:
                    self.assertFalse(merge_stderr)
                    if cmd[:2] == ["ss", "-tlnH"]:
                        self.assertEqual(cmd[2], f"src 127.0.0.1 and sport = :{p}")
                        return CommandResult(0, f"LISTEN 0 128 127.0.0.1:{p} 0.0.0.0:*\n", "")
                    if cmd == ["warp-cli", "--accept-tos", "--json", "status"]:
                        return CommandResult(0, '{"status":"Connected"}', "")
                    raise AssertionError(f"unexpected cmd: {cmd}")

                ops = FakeHealthcheckOps(ok_handler)
                self.assertEqual(run_healthcheck(env, ops), 0)
                self.assertEqual(ops.stderr_messages, [])

    def test_unhealthy_cases(self) -> None:
        # 1. Missing listener / wrong bind address / ss failure.
        for ss_res in (
            CommandResult(0, "", ""),
            CommandResult(0, "LISTEN 0 128 0.0.0.0:40000 0.0.0.0:*\n", ""),
            CommandResult(1, "", "ss failed"),
        ):
            with self.subTest(ss_res=ss_res):
                def ss_fail_handler(_cmd: list[str], _m: bool, res: CommandResult = ss_res) -> CommandResult:
                    return res

                ops = FakeHealthcheckOps(ss_fail_handler)
                self.assertEqual(run_healthcheck({}, ops), 1)
                self.assertEqual(len(ops.cmd_calls), 1)
                self.assertIn("no IPv4 loopback listener on 127.0.0.1:40000", ops.stderr_messages[0])

        # 2. ss OSError.
        def ss_oserror(_cmd: list[str], _m: bool) -> CommandResult:
            raise FileNotFoundError("ss")

        ops_ss_err = FakeHealthcheckOps(ss_oserror)
        self.assertEqual(run_healthcheck({}, ops_ss_err), 1)
        self.assertIn("no IPv4 loopback listener", ops_ss_err.stderr_messages[0])

        # 3. warp-cli status non-zero or OSError.
        def status_fail(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[:2] == ["ss", "-tlnH"]:
                return CommandResult(0, "127.0.0.1:40000\n", "")
            return CommandResult(1, "", "daemon down")

        ops_cli_fail = FakeHealthcheckOps(status_fail)
        self.assertEqual(run_healthcheck({}, ops_cli_fail), 1)
        self.assertIn("warp-cli --accept-tos --json status failed", ops_cli_fail.stderr_messages[0])

        def status_oserror(cmd: list[str], _m: bool) -> CommandResult:
            if cmd[:2] == ["ss", "-tlnH"]:
                return CommandResult(0, "127.0.0.1:40000\n", "")
            raise FileNotFoundError("warp-cli")

        ops_cli_oserr = FakeHealthcheckOps(status_oserror)
        self.assertEqual(run_healthcheck({}, ops_cli_oserr), 1)
        self.assertIn("warp-cli --accept-tos --json status failed", ops_cli_oserr.stderr_messages[0])

        # 4. Status not Connected.
        for non_connected in ("Connecting", "Disconnected", "Unable", "unknown"):
            with self.subTest(status=non_connected):
                def not_connected(cmd: list[str], _m: bool, st: str = non_connected) -> CommandResult:
                    if cmd[:2] == ["ss", "-tlnH"]:
                        return CommandResult(0, "127.0.0.1:40000\n", "")
                    return CommandResult(0, f'{{"status":"{st}"}}', "")

                ops_nc = FakeHealthcheckOps(not_connected)
                self.assertEqual(run_healthcheck({}, ops_nc), 1)
                self.assertIn(f"expected status Connected, got '{non_connected}'", ops_nc.stderr_messages[0])

    def test_invalid_port_raises_config_error(self) -> None:
        ops = FakeHealthcheckOps(lambda _c, _m: CommandResult(0, "", ""))
        with self.assertRaises(ConfigError):
            run_healthcheck({"WARP_PROXY_PORT": "80"}, ops)
        self.assertEqual(ops.cmd_calls, [])


class TestRealSystemOps(unittest.TestCase):
    def test_basic_system_collaborators(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        ops = RealSystemOps(stdout=stdout_buf, stderr=stderr_buf)
        self.assertEqual(ops.executable, sys.executable)

        ops.write_stdout("line1\n")
        ops.write_stdout("line2")
        self.assertEqual(stdout_buf.getvalue(), "line1\nline2")

        ops.emit_stderr("hello")
        self.assertEqual(stderr_buf.getvalue(), "hello\n")

        self.assertIsInstance(ops.monotonic(), float)
        ops.sleep(0.0)

        with tempfile.TemporaryDirectory() as tmp:
            nested = Path(tmp) / "a" / "b"
            ops.makedirs(str(nested), exist_ok=True)
            self.assertTrue(nested.is_dir())

            file_path = nested / "test.txt"
            file_path.write_text("1\n", encoding="utf-8")
            self.assertEqual(ops.read_text(str(file_path)), "1\n")
            self.assertFalse(ops.is_socket(str(file_path)))

            ops.unlink_if_exists(str(file_path))
            self.assertFalse(file_path.exists())
            ops.unlink_if_exists(str(file_path))

        res_split = ops.run_cmd(
            [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"],
            merge_stderr=False,
        )
        self.assertEqual(res_split.returncode, 0)
        self.assertEqual(res_split.stdout.strip(), "out")
        self.assertEqual(res_split.stderr.strip(), "err")

        res_merged = ops.run_cmd(
            [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"],
            merge_stderr=True,
        )
        self.assertEqual(res_merged.returncode, 0)
        self.assertIn("out", res_merged.stdout)
        self.assertIn("err", res_merged.stdout)
        self.assertEqual(res_merged.stderr, "")

        proc_unpiped = ops.popen_cmd([sys.executable, "-c", "import sys; sys.exit(0)"])
        self.assertIsNone(proc_unpiped.stdout)
        self.assertEqual(proc_unpiped.wait(), 0)

        proc_piped = ops.popen_cmd(
            [sys.executable, "-c", "import sys; print('piped-line'); sys.exit(0)"],
            pipe_stdout=True,
        )
        self.assertIsNotNone(proc_piped.stdout)
        assert proc_piped.stdout is not None
        self.assertEqual(proc_piped.stdout.readline(), "piped-line\n")
        self.assertEqual(proc_piped.stdout.readline(), "")
        proc_piped.stdout.close()
        self.assertEqual(proc_piped.wait(), 0)


if __name__ == "__main__":
    unittest.main()
