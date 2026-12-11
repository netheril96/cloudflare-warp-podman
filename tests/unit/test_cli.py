"""Tier 1 unit tests for warp_proxy.cli."""

import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

_UNIT_DIR = str(Path(__file__).resolve().parent)
if _UNIT_DIR not in sys.path:
    sys.path.insert(0, _UNIT_DIR)

from test_runtime import (  # noqa: E402
    DROPPED_PRIVS_STATUS,
    ExecvpInvoked,
    FakeEntrypointOps,
    FakeHealthcheckOps,
    FakeProcessHandle,
    FakeSupervisorOps,
)
from warp_proxy.cli import ensure_sbin_in_path, main
from warp_proxy.runtime import PROC_ROUTE_LOCALNET, CommandResult, RealSystemOps


def _healthy_supervisor_cmd(cmd: list[str], _merge: bool) -> CommandResult:
    if cmd[-2:] == ["--json", "status"]:
        return CommandResult(0, '{"status":"Connected"}', "")
    if cmd[-2:] == ["registration", "show"]:
        return CommandResult(0, "ID: 1", "")
    if cmd[-2:] == ["settings", "list"]:
        return CommandResult(0, "Mode: WarpProxy on port 40000\n", "")
    if cmd[:2] == ["ss", "-tlnH"]:
        return CommandResult(0, "LISTEN 0 128 127.0.0.1:40000 0.0.0.0:*\n", "")
    raise AssertionError(f"unexpected cmd: {cmd}")


def _healthcheck_cmd_factory(*, healthy: bool) -> FakeHealthcheckOps:
    def _handler(cmd: list[str], _merge: bool) -> CommandResult:
        if cmd[:2] == ["ss", "-tlnH"]:
            out = "127.0.0.1:40000\n" if healthy else ""
            return CommandResult(0, out, "")
        return CommandResult(0, '{"status":"Connected"}', "")

    return FakeHealthcheckOps(_handler)


class TestEnsureSbinInPath(unittest.TestCase):
    def test_appends_missing_sbin_without_duplicates_or_empty_corruption(self) -> None:
        cases = (
            (None, "/usr/sbin:/sbin"),
            ("", "/usr/sbin:/sbin"),
            ("/usr/local/bin:/usr/bin:/bin", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
            ("/usr/sbin:/usr/bin:/bin", "/usr/sbin:/usr/bin:/bin:/sbin"),
            ("/usr/bin:/sbin", "/usr/bin:/sbin:/usr/sbin"),
            ("/usr/sbin:/usr/bin:/sbin", "/usr/sbin:/usr/bin:/sbin"),
            ("/usr/local/sbin:/usr/bin", "/usr/local/sbin:/usr/bin:/usr/sbin:/sbin"),
            (":/usr/bin::/bin:", "/usr/bin:/bin:/usr/sbin:/sbin"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(ensure_sbin_in_path(raw), expected)


class TestMainDispatch(unittest.TestCase):
    def test_entrypoint_dispatch_and_errors(self) -> None:
        ops = FakeEntrypointOps(files={PROC_ROUTE_LOCALNET: "1\n"})
        path_env = {"PATH": "/usr/bin"}
        stderr = io.StringIO()
        os_env_before = dict(os.environ)

        with self.assertRaises(ExecvpInvoked):
            main(
                ["entrypoint"],
                env={"WARP_PROXY_PORT": "40002"},
                ops=ops,
                stderr=stderr,
                path_env=path_env,
                run_script_path="/opt/warp-run",
            )
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(path_env["PATH"], "/usr/bin:/usr/sbin:/sbin")
        self.assertEqual(dict(os.environ), os_env_before)
        self.assertIsNotNone(ops.execvp_call)
        assert ops.execvp_call is not None
        self.assertEqual(ops.execvp_call[0], "capsh")
        self.assertIn("/opt/warp-run", ops.execvp_call[1])
        self.assertEqual(ops.execvp_call[1][-4:], ["40002", "15", "30", "warn"])

        # Explicit WARP_LOG_LEVEL override propagates to capsh args.
        ops_dbg = FakeEntrypointOps(files={PROC_ROUTE_LOCALNET: "1\n"})
        with self.assertRaises(ExecvpInvoked):
            main(
                ["entrypoint"],
                env={"WARP_LOG_LEVEL": "DEBUG"},
                ops=ops_dbg,
                stderr=io.StringIO(),
                path_env={},
                run_script_path="/opt/warp-run",
            )
        assert ops_dbg.execvp_call is not None
        self.assertEqual(ops_dbg.execvp_call[1][-4:], ["40000", "15", "30", "debug"])

        # Extra args rejected.
        err_extra = io.StringIO()
        self.assertEqual(
            main(["entrypoint", "extra"], env={}, ops=ops, stderr=err_extra, path_env={}),
            1,
        )
        self.assertIn("expected 0 arguments", err_extra.getvalue())

        # ConfigError caught and formatted (port and log level).
        err_cfg = io.StringIO()
        self.assertEqual(
            main(
                ["entrypoint"],
                env={"WARP_PROXY_PORT": "80"},
                ops=ops,
                stderr=err_cfg,
                path_env={},
            ),
            1,
        )
        self.assertIn("entrypoint: invalid WARP_PROXY_PORT", err_cfg.getvalue())
        self.assertIn("1024..=65535", err_cfg.getvalue())

        err_log = io.StringIO()
        self.assertEqual(
            main(
                ["entrypoint"],
                env={"WARP_LOG_LEVEL": "verbose"},
                ops=ops,
                stderr=err_log,
                path_env={},
            ),
            1,
        )
        self.assertIn("entrypoint: invalid WARP_LOG_LEVEL", err_log.getvalue())

        # PreconditionError caught and formatted.
        err_pre = io.StringIO()
        self.assertEqual(
            main(
                ["entrypoint"],
                env={},
                ops=FakeEntrypointOps(files={PROC_ROUTE_LOCALNET: "0\n"}),
                stderr=err_pre,
                path_env={},
            ),
            1,
        )
        self.assertIn("entrypoint: net.ipv4.conf.all.route_localnet", err_pre.getvalue())

    def test_run_dispatch_validation_and_exit_propagation(self) -> None:
        path_env: dict[str, str] = {}
        stderr = io.StringIO()
        rc = main(
            ["run", "40000", "15", "30"],
            env={},
            ops=FakeSupervisorOps(
                status_text=DROPPED_PRIVS_STATUS,
                proc=FakeProcessHandle(final_rc=-15),
                cmd_handler=_healthy_supervisor_cmd,
            ),
            stderr=stderr,
            path_env=path_env,
        )
        self.assertEqual(rc, 143)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(path_env["PATH"], "/usr/sbin:/sbin")

        rc_42 = main(
            ["run", "40000", "15", "30"],
            env={},
            ops=FakeSupervisorOps(
                status_text=DROPPED_PRIVS_STATUS,
                proc=FakeProcessHandle(final_rc=42),
                cmd_handler=_healthy_supervisor_cmd,
            ),
            stderr=io.StringIO(),
            path_env={},
        )
        self.assertEqual(rc_42, 42)

        # 3-arg fallback uses default warn log filtering; 4-arg run uses explicit log_level.
        sample_logs = (
            "2026-04-10T01:02:03Z  INFO warp::bus: Initializing actor bus\n",
            "2026-04-10T01:02:03Z DEBUG route-change: detail\n",
            "2026-04-10T01:02:03Z  WARN network_info::linux::power_notifier: dbus missing\n",
            "2026-04-10T01:02:03Z  WARN warp::tunnel: degraded\n",
        )
        ops_default = FakeSupervisorOps(
            status_text=DROPPED_PRIVS_STATUS,
            proc=FakeProcessHandle(stdout_lines=sample_logs),
            cmd_handler=_healthy_supervisor_cmd,
        )
        self.assertEqual(
            main(["run", "40000", "15", "30"], env={}, ops=ops_default, stderr=io.StringIO(), path_env={}),
            0,
        )
        self.assertEqual(
            ops_default.stdout_output,
            "2026-04-10T01:02:03Z  WARN warp::tunnel: degraded\n",
        )

        ops_info = FakeSupervisorOps(
            status_text=DROPPED_PRIVS_STATUS,
            proc=FakeProcessHandle(stdout_lines=sample_logs),
            cmd_handler=_healthy_supervisor_cmd,
        )
        self.assertEqual(
            main(
                ["run", "40000", "15", "30", "INFO"],
                env={},
                ops=ops_info,
                stderr=io.StringIO(),
                path_env={},
            ),
            0,
        )
        self.assertEqual(
            ops_info.stdout_output,
            (
                "2026-04-10T01:02:03Z  INFO warp::bus: Initializing actor bus\n"
                "2026-04-10T01:02:03Z  WARN warp::tunnel: degraded\n"
            ),
        )

        ops_debug = FakeSupervisorOps(
            status_text=DROPPED_PRIVS_STATUS,
            proc=FakeProcessHandle(stdout_lines=sample_logs),
            cmd_handler=_healthy_supervisor_cmd,
        )
        self.assertEqual(
            main(
                ["run", "40000", "15", "30", "debug"],
                env={},
                ops=ops_debug,
                stderr=io.StringIO(),
                path_env={},
            ),
            0,
        )
        self.assertEqual(
            ops_debug.stdout_output,
            (
                "2026-04-10T01:02:03Z  INFO warp::bus: Initializing actor bus\n"
                "2026-04-10T01:02:03Z DEBUG route-change: detail\n"
                "2026-04-10T01:02:03Z  WARN warp::tunnel: degraded\n"
            ),
        )

        # Bad arity cases (0, 2, or 5 args).
        for bad_argv in (
            ["run"],
            ["run", "40000", "15"],
            ["run", "40000", "15", "30", "warn", "extra"],
        ):
            with self.subTest(bad_argv=bad_argv):
                err = io.StringIO()
                self.assertEqual(
                    main(
                        bad_argv,
                        env={},
                        ops=FakeSupervisorOps(cmd_handler=_healthy_supervisor_cmd),
                        stderr=err,
                        path_env={},
                    ),
                    1,
                )
                self.assertIn(
                    "warp-run: expected <port> <ipc_timeout_secs> <connect_timeout_secs> [log_level]",
                    err.getvalue(),
                )

        # Invalid numeric strings and invalid 4th log_level arg rejected at CLI ingress.
        for bad_argv in (
            ["run", "80", "15", "30"],
            ["run", "040000", "15", "30"],
            ["run", "40000", "0", "30"],
            ["run", "40000", "15", "abc"],
            ["run", "40000", "15", "30", "verbose"],
            ["run", "40000", "15", "30", ""],
        ):
            with self.subTest(bad_argv=bad_argv):
                err = io.StringIO()
                self.assertEqual(
                    main(
                        bad_argv,
                        env={},
                        ops=FakeSupervisorOps(cmd_handler=_healthy_supervisor_cmd),
                        stderr=err,
                        path_env={},
                    ),
                    1,
                )
                self.assertIn("warp-run: invalid ", err.getvalue())

        # Injectable stdout stream on main() wires into RealSystemOps.
        injected_out = io.StringIO()
        injected_err = io.StringIO()
        with patch("warp_proxy.cli.run_supervisor", return_value=0) as mock_sup:
            rc_out = main(
                ["run", "40000", "15", "30", "info"],
                env={},
                stdout=injected_out,
                stderr=injected_err,
                path_env={},
            )
        self.assertEqual(rc_out, 0)
        self.assertEqual(injected_err.getvalue(), "")
        real_ops = mock_sup.call_args.args[3]
        self.assertIsInstance(real_ops, RealSystemOps)
        real_ops.write_stdout("forwarded-line\n")
        self.assertEqual(injected_out.getvalue(), "forwarded-line\n")

        # PreconditionError caught and prefixed with warp-run:.
        err_priv = io.StringIO()
        self.assertEqual(
            main(
                ["run", "40000", "15", "30"],
                env={},
                ops=FakeSupervisorOps(
                    status_text="NoNewPrivs:\t0\nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\n",
                ),
                stderr=err_priv,
                path_env={},
            ),
            1,
        )
        self.assertIn("warp-run: privilege drop invariant failed", err_priv.getvalue())

    def test_healthcheck_dispatch_and_errors(self) -> None:
        err_ok = io.StringIO()
        os_env_before = dict(os.environ)
        self.assertEqual(
            main(["healthcheck"], env={}, ops=_healthcheck_cmd_factory(healthy=True), stderr=err_ok),
            0,
        )
        self.assertEqual(err_ok.getvalue(), "")
        self.assertEqual(dict(os.environ), os_env_before)

        self.assertEqual(
            main(
                ["healthcheck"],
                env={},
                ops=_healthcheck_cmd_factory(healthy=False),
                stderr=io.StringIO(),
                path_env={},
            ),
            1,
        )

        err_extra = io.StringIO()
        self.assertEqual(
            main(
                ["healthcheck", "extra"],
                env={},
                ops=_healthcheck_cmd_factory(healthy=True),
                stderr=err_extra,
                path_env={},
            ),
            1,
        )
        self.assertIn("healthcheck: expected 0 arguments", err_extra.getvalue())

        err_cfg = io.StringIO()
        self.assertEqual(
            main(
                ["healthcheck"],
                env={"WARP_PROXY_PORT": "80"},
                ops=_healthcheck_cmd_factory(healthy=True),
                stderr=err_cfg,
                path_env={},
            ),
            1,
        )
        self.assertIn("healthcheck: invalid WARP_PROXY_PORT", err_cfg.getvalue())

    def test_missing_unknown_or_incompatible_ops(self) -> None:
        err_empty = io.StringIO()
        self.assertEqual(
            main([], env={}, ops=_healthcheck_cmd_factory(healthy=True), stderr=err_empty, path_env={}),
            1,
        )
        self.assertIn("expected subcommand", err_empty.getvalue())

        err_unknown = io.StringIO()
        self.assertEqual(
            main(
                ["bogus"],
                env={},
                ops=_healthcheck_cmd_factory(healthy=True),
                stderr=err_unknown,
                path_env={},
            ),
            1,
        )
        self.assertIn("unknown subcommand 'bogus'", err_unknown.getvalue())

        for argv, bad_ops in (
            (["entrypoint"], _healthcheck_cmd_factory(healthy=True)),
            (["run", "40000", "15", "30"], _healthcheck_cmd_factory(healthy=True)),
            (["healthcheck"], FakeEntrypointOps()),
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(TypeError):
                    main(argv, env={}, ops=bad_ops, stderr=io.StringIO(), path_env={})


if __name__ == "__main__":
    unittest.main()
