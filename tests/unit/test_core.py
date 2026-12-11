"""Tier 1 offline unit tests for warp_proxy.core."""

from collections.abc import Callable
import os
import shutil
import subprocess
import unittest
from typing import Any, cast

from warp_proxy.core import (
    DEFAULT_LOG_LEVEL,
    Action,
    ConfigError,
    LogLevel,
    ModeState,
    NonProxyMode,
    PreconditionError,
    RuntimeConfig,
    UnknownMode,
    WarpProxyMode,
    WarpSvcLogFilter,
    _is_dbus_log,
    build_nft_ruleset,
    decide_setup_actions,
    has_loopback_listener,
    normalize_wait_returncode,
    parse_config_from_env,
    parse_log_level,
    parse_positive_int,
    parse_proxy_port,
    parse_warp_mode_port,
    parse_warp_status,
    validate_log_level,
    validate_positive_int,
    validate_proxy_port,
    verify_dropped_privileges_text,
)


def _expected_nft_ruleset(port: int) -> str:
    return (
        "add table ip nat\n"
        "delete table ip nat\n"
        "add table ip nat\n"
        "add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }\n"
        f'add rule ip nat prerouting iifname != "lo" tcp dport {port} dnat to 127.0.0.1:{port}\n'
        "add chain ip nat output { type nat hook output priority -100; policy accept; }\n"
        f"add rule ip nat output fib daddr type local tcp dport {port} dnat to 127.0.0.1:{port}\n"
    )


def _run_subprocess_nft(cmd: list[str], ruleset: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=ruleset,
        text=True,
        capture_output=True,
        check=False,
    )


def probe_nft_check_cmd(
    *,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[[list[str], str], subprocess.CompletedProcess[str]] = _run_subprocess_nft,
) -> list[str] | None:
    """Return the working `nft -c -f -` command prefix, preferring direct then `unshare -Urn`."""
    if which("nft") is None:
        return None
    probe_input = "add table ip nat\n"
    if runner(["nft", "-c", "-f", "-"], probe_input).returncode == 0:
        return ["nft", "-c", "-f", "-"]
    if which("unshare") is not None:
        unshare_cmd = ["unshare", "-Urn", "nft", "-c", "-f", "-"]
        if runner(unshare_cmd, probe_input).returncode == 0:
            return unshare_cmd
    return None


def run_gated_nft_checks(
    *,
    require_nft_check: bool,
    probe: Callable[[], list[str] | None] = probe_nft_check_cmd,
    runner: Callable[[list[str], str], subprocess.CompletedProcess[str]] = _run_subprocess_nft,
    on_skip: Callable[[str], None] | None = None,
) -> None:
    """Validate build_nft_ruleset against real nft syntax checking plus a negative control."""
    check_cmd = probe()
    if check_cmd is None:
        msg = (
            "REQUIRE_NFT_CHECK=1 but neither direct nft -c -f - "
            "nor unshare -Urn nft -c -f - is permitted"
        )
        if require_nft_check:
            raise AssertionError(msg)
        if on_skip is not None:
            on_skip(msg)
        return

    for port in (1080, 40000):
        res = runner(check_cmd, build_nft_ruleset(port))
        if res.returncode != 0:
            raise AssertionError(
                f"nft -c -f - failed for port {port} via {check_cmd}: {res.stderr}"
            )

    neg_res = runner(check_cmd, "add table ip nat\ninvalid nft statement\n")
    if neg_res.returncode == 0:
        raise AssertionError("nft -c -f - negative control unexpectedly succeeded")


class TestParseProxyPort(unittest.TestCase):
    def test_valid_boundary_ports(self) -> None:
        for raw, expected in (
            ("1024", 1024),
            ("1025", 1025),
            ("40000", 40000),
            ("65534", 65534),
            ("65535", 65535),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(parse_proxy_port(raw), expected)

    def test_rejects_invalid_ports(self) -> None:
        bad_values = (
            "1023",
            "80",
            "1",
            "0",
            "65536",
            "100000",
            "999999999999999999999999",
            "9" * 5000,
            "-1",
            "",
            "040000",
            "00",
            "40000\n",
            "40000\r\n",
            " 40000",
            "40000 ",
            "40000 foo",
            "abc",
            "+40000",
            "\u0664\u0660\u0660\u0660\u0660",
        )
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as ctx:
                    parse_proxy_port(bad)
                msg = str(ctx.exception)
                self.assertIn("WARP_PROXY_PORT", msg)
                self.assertIn("1024..=65535", msg)


class TestParsePositiveInt(unittest.TestCase):
    def test_valid_values(self) -> None:
        for raw, expected in (("1", 1), ("2", 2), ("15", 15), ("30", 30), ("999999", 999999)):
            with self.subTest(raw=raw):
                self.assertEqual(parse_positive_int("WARP_IPC_TIMEOUT_SECS", raw), expected)

    def test_rejects_invalid_values(self) -> None:
        bad_values = (
            "0",
            "00",
            "01",
            "015",
            "-5",
            "",
            "15\n",
            " 15",
            "15 ",
            "10s",
            "10 20",
            "abc",
            "+1",
            "\u0661\u0665",
            "9" * 5000,
        )
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as ctx:
                    parse_positive_int("WARP_CONNECT_TIMEOUT_SECS", bad)
                msg = str(ctx.exception)
                self.assertIn("WARP_CONNECT_TIMEOUT_SECS", msg)
                self.assertIn(">= 1", msg)

    def test_rejects_empty_name(self) -> None:
        with self.assertRaises(ConfigError):
            parse_positive_int("", "10")


class TestIntegerValidators(unittest.TestCase):
    def test_validate_proxy_port_direct(self) -> None:
        for valid in (1024, 40000, 65535):
            with self.subTest(valid=valid):
                self.assertEqual(validate_proxy_port(valid), valid)

        for bad in (1023, 80, 0, -1, 65536, True, False, 10**5000, -10**5000):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ConfigError) as ctx:
                    validate_proxy_port(bad)
                self.assertIn("WARP_PROXY_PORT", str(ctx.exception))
                self.assertIn("1024..=65535", str(ctx.exception))

        with self.assertRaises(ConfigError):
            validate_proxy_port(cast(Any, "40000"))

    def test_validate_positive_int_direct(self) -> None:
        for valid in (1, 15, 30, 10**5000):
            with self.subTest(valid=valid if valid < 100 else "huge"):
                self.assertEqual(validate_positive_int("WARP_IPC_TIMEOUT_SECS", valid), valid)

        for bad in (0, -1, True, False, -10**5000):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ConfigError) as ctx:
                    validate_positive_int("WARP_IPC_TIMEOUT_SECS", bad)
                self.assertIn("WARP_IPC_TIMEOUT_SECS", str(ctx.exception))
                self.assertIn(">= 1", str(ctx.exception))

        with self.assertRaises(ConfigError):
            validate_positive_int("", 10)
        with self.assertRaises(ConfigError):
            validate_positive_int("WARP_IPC_TIMEOUT_SECS", cast(Any, "15"))


class TestParseLogLevel(unittest.TestCase):
    def test_valid_levels_and_case_insensitivity(self) -> None:
        self.assertEqual(DEFAULT_LOG_LEVEL, LogLevel.WARN)
        cases = (
            ("trace", LogLevel.TRACE),
            ("TRACE", LogLevel.TRACE),
            ("TrAcE", LogLevel.TRACE),
            ("debug", LogLevel.DEBUG),
            ("Debug", LogLevel.DEBUG),
            ("info", LogLevel.INFO),
            ("INFO", LogLevel.INFO),
            ("warn", LogLevel.WARN),
            ("WARN", LogLevel.WARN),
            ("error", LogLevel.ERROR),
            ("Error", LogLevel.ERROR),
            ("off", LogLevel.OFF),
            ("OFF", LogLevel.OFF),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                parsed = parse_log_level(raw)
                self.assertEqual(parsed, expected)
                self.assertEqual(str(parsed), expected.value)

    def test_rejects_invalid_values(self) -> None:
        bad_values: tuple[object, ...] = (
            "",
            " ",
            " warn",
            "warn ",
            "warn\t",
            "warn foo",
            "warn\n",
            "warn\r\n",
            "verbose",
            "warning",
            "err",
            "fatal",
            "none",
            "0",
            "\u0130nfo",
            "wa\u0433n",
            "d\u0435bug",
            "war\u212a",
            "warn\u00a0",
            None,
            123,
        )
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as ctx:
                    parse_log_level(cast(Any, bad))
                msg = str(ctx.exception)
                self.assertIn("WARP_LOG_LEVEL", msg)
                for level in LogLevel:
                    self.assertIn(level.value, msg)

    def test_validate_log_level_direct(self) -> None:
        for level in LogLevel:
            with self.subTest(level=level):
                self.assertIs(validate_log_level(level), level)
        self.assertEqual(validate_log_level("DEBUG"), LogLevel.DEBUG)
        self.assertEqual(validate_log_level("warn"), LogLevel.WARN)

        for bad in ("verbose", "", "warn\n", cast(Any, None), cast(Any, 123), cast(Any, True)):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as ctx:
                    validate_log_level(bad)
                self.assertIn("WARP_LOG_LEVEL", str(ctx.exception))


class TestParseConfigFromEnv(unittest.TestCase):
    def test_defaults(self) -> None:
        cfg = parse_config_from_env({})
        self.assertEqual(
            cfg,
            RuntimeConfig(
                proxy_port=40000,
                ipc_timeout_secs=15,
                connect_timeout_secs=30,
                log_level=LogLevel.WARN,
            ),
        )
        # Existing 3-arg RuntimeConfig construction remains compatible via default log_level.
        self.assertEqual(cfg, RuntimeConfig(40000, 15, 30))

    def test_explicit_overrides(self) -> None:
        cfg = parse_config_from_env(
            {
                "WARP_PROXY_PORT": "40002",
                "WARP_IPC_TIMEOUT_SECS": "5",
                "WARP_CONNECT_TIMEOUT_SECS": "60",
                "WARP_LOG_LEVEL": "DEBUG",
            }
        )
        self.assertEqual(
            cfg,
            RuntimeConfig(
                proxy_port=40002,
                ipc_timeout_secs=5,
                connect_timeout_secs=60,
                log_level=LogLevel.DEBUG,
            ),
        )
        self.assertEqual(parse_config_from_env({"WARP_LOG_LEVEL": "off"}).log_level, LogLevel.OFF)

    def test_explicit_empty_strings_and_bad_log_level_fail(self) -> None:
        for key in (
            "WARP_PROXY_PORT",
            "WARP_IPC_TIMEOUT_SECS",
            "WARP_CONNECT_TIMEOUT_SECS",
            "WARP_LOG_LEVEL",
        ):
            with self.subTest(key=key):
                with self.assertRaises(ConfigError) as ctx:
                    parse_config_from_env({key: ""})
                self.assertIn(key, str(ctx.exception))

        with self.assertRaises(ConfigError) as ctx_bad:
            parse_config_from_env({"WARP_LOG_LEVEL": "verbose"})
        self.assertIn("WARP_LOG_LEVEL", str(ctx_bad.exception))


class TestBuildNftRuleset(unittest.TestCase):
    def test_canonical_rulesets(self) -> None:
        for port in (1024, 1080, 40000, 65535):
            with self.subTest(port=port):
                self.assertEqual(build_nft_ruleset(port), _expected_nft_ruleset(port))

    def test_rejects_invalid_ports(self) -> None:
        for bad in (80, 0, 1023, 65536, -1, True):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as ctx:
                    build_nft_ruleset(bad)
                self.assertIn("1024..=65535", str(ctx.exception))

    def test_real_nft_syntax_check(self) -> None:
        require = os.environ.get("REQUIRE_NFT_CHECK", "0") == "1"
        run_gated_nft_checks(
            require_nft_check=require,
            on_skip=self.skipTest,
        )

    def test_nft_probe_and_gating_logic(self) -> None:
        def ok(_cmd: list[str], _ruleset: str) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess([], 0, "", "")

        def fail(_cmd: list[str], _ruleset: str) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess([], 1, "", "perm denied")

        self.assertIsNone(probe_nft_check_cmd(which=lambda _: None, runner=ok))
        self.assertEqual(
            probe_nft_check_cmd(which=lambda name: f"/usr/bin/{name}", runner=ok),
            ["nft", "-c", "-f", "-"],
        )
        self.assertEqual(
            probe_nft_check_cmd(
                which=lambda name: f"/usr/bin/{name}",
                runner=lambda cmd, _: ok(cmd, _) if cmd[0] == "unshare" else fail(cmd, _),
            ),
            ["unshare", "-Urn", "nft", "-c", "-f", "-"],
        )
        self.assertIsNone(
            probe_nft_check_cmd(which=lambda name: "/usr/bin/nft" if name == "nft" else None, runner=fail)
        )

        with self.assertRaises(AssertionError) as req_ctx:
            run_gated_nft_checks(require_nft_check=True, probe=lambda: None)
        self.assertIn("REQUIRE_NFT_CHECK=1", str(req_ctx.exception))

        skipped: list[str] = []
        run_gated_nft_checks(require_nft_check=False, probe=lambda: None, on_skip=skipped.append)
        self.assertEqual(len(skipped), 1)
        self.assertIn("REQUIRE_NFT_CHECK=1", skipped[0])

        with self.assertRaises(AssertionError):
            run_gated_nft_checks(
                require_nft_check=True,
                probe=lambda: ["nft", "-c", "-f", "-"],
                runner=ok,  # negative control unexpectedly succeeds
            )

        with self.assertRaises(AssertionError):
            run_gated_nft_checks(
                require_nft_check=True,
                probe=lambda: ["nft", "-c", "-f", "-"],
                runner=fail,
            )


class TestParseWarpModePort(unittest.TestCase):
    def test_real_settings_fixture_and_variants(self) -> None:
        real_settings = (
            "Merged configuration:\n"
            "(not set)\tCompliance Environment: Normal\n"
            "(derived)\tAlways On: false\n"
            "(override)\tSwitch Locked: false\n"
            "(consumer overrides)\tMode: WarpProxy on port 40000\n"
            "(network policy)\tWARP tunnel protocol: MASQUE\n"
            "(default)\tTunnel Provider: Daemon\n"
            "(default)\tEnforce Routes: false\n"
            "(api defaults)\tExclude mode, with hosts/ips:\n"
            "  10.0.0.0/8\n"
            "(default)\tFallback domains:\n"
            "  localhost\n"
        )
        self.assertEqual(parse_warp_mode_port(real_settings), WarpProxyMode(40000))

        cases: list[tuple[str, ModeState]] = [
            (
                "(derived)\tAlways On: true\n(consumer overrides)\tMode: WarpProxy on port 40001\n",
                WarpProxyMode(40001),
            ),
            ("Mode: WarpProxy on port 1", WarpProxyMode(1)),
            ("Mode: WarpProxy on port 65535", WarpProxyMode(65535)),
            ("   Mode: WarpProxy on port 40002   ", WarpProxyMode(40002)),
            ("(consumer overrides)\tMode: WarpProxy", WarpProxyMode(None)),
            ("(consumer overrides)\tMode: WarpProxy on port abc\n", WarpProxyMode(None)),
            ("(consumer overrides)\tMode: WarpProxy on port 0\n", WarpProxyMode(None)),
            ("(consumer overrides)\tMode: WarpProxy on port 65536\n", WarpProxyMode(None)),
            ("(consumer overrides)\tMode: WarpProxy on port 040000\n", WarpProxyMode(None)),
            ("(default)\tMode: WarpWithDnsOverHttps\n", NonProxyMode("WarpWithDnsOverHttps")),
            ("(consumer overrides)\tMode: Warp\n", NonProxyMode("Warp")),
            ("(consumer overrides)\tMode: TunnelOnly\n", NonProxyMode("TunnelOnly")),
            ("\t(default)\tMode:   WarpWithDnsOverHttps\t\r\n", NonProxyMode("WarpWithDnsOverHttps")),
            ("", UnknownMode()),
            ("Merged configuration:\n(derived)\tAlways On: true\n", UnknownMode()),
            ("(default)\tFamilies Mode: Off\n", UnknownMode()),
            ("(a) (b) Mode: WarpProxy on port 40000", UnknownMode()),
            ("(a)Mode: Warp", UnknownMode()),
            ("(not set)\tMode: not set\n", UnknownMode()),
            ("(not set)\tMode: none\n", UnknownMode()),
            ("(not set)\tMode: unknown\n", UnknownMode()),
            ("Mode: 123", UnknownMode()),
            ("Mode: Bad$Mode", UnknownMode()),
            ("Mode: Foo Bar", UnknownMode()),
            ("Mode: WarpProxy extra", UnknownMode()),
            ("Mode: WarpProxy on port 40000 extra", UnknownMode()),
            ("Mode: WarpProxy off port 40000", UnknownMode()),
            ("(consumer overrides)\tMode:   \n", UnknownMode()),
            ("Mode: WarpProxy on port 40000\nMode: Warp", WarpProxyMode(40000)),
            ("Mode: unknown\nMode: WarpProxy on port 40000", UnknownMode()),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(parse_warp_mode_port(text), expected)


class TestParseWarpStatus(unittest.TestCase):
    def test_valid_json_fixtures(self) -> None:
        json_connected = (
            '{\n'
            '  "status": "Connected",\n'
            '  "reason": {\n'
            '    "NetworkDegraded": {\n'
            '      "loss_percent": 5.460862,\n'
            '      "rtt_ms": 4\n'
            '    }\n'
            '  }\n'
            '}\n'
        )
        json_connecting = (
            '{\n'
            '  "status": "Connecting",\n'
            '  "reason": {\n'
            '    "PerformingHappyEyeballs": [\n'
            '      "162.159.198.2:443",\n'
            '      "[2606:4700:103::2]:443"\n'
            '    ]\n'
            '  }\n'
            '}\n'
        )
        json_unable = (
            '{\n'
            '  "status": "Unable",\n'
            '  "reason": {\n'
            '    "RegistrationMissing": "DaemonStartup"\n'
            '  }\n'
            '}\n'
        )
        cases = (
            (json_connected, "Connected"),
            (json_connecting, "Connecting"),
            (json_unable, "Unable"),
            ('{"status":"Disconnected","reason":"Manual"}', "Disconnected"),
            ('{"status":"Connected"}', "Connected"),
            ('{"reason":{"status":"Connected"},"status":"Disconnected"}', "Disconnected"),
            ('{"status":"Connected","reason":{"status":"Fake"}}', "Connected"),
            ('{"status":"Connected","extra":[1,2]}', "Connected"),
            ('{"msg":"quote \\"status\\":\\"Connected\\"","status":"Unable"}', "Unable"),
            ('{"msg":"ok\\\\","status":"Connected"}', "Connected"),
            (' \t\n{"status": "Connected"}\r\n ', "Connected"),
        )
        for payload, expected in cases:
            with self.subTest(payload=payload):
                self.assertEqual(parse_warp_status(payload), expected)

    def test_malformed_or_invalid_json_returns_unknown(self) -> None:
        bad_payloads = (
            "",
            "   ",
            '["Connected"]',
            "Status update: Connected",
            "{}",
            '{123:"Connected"}',
            '{"status',
            '{"status" "Connected"}',
            '{"reason":{"status":"Connected"}}',
            '{"status": null}',
            '{"status": true}',
            '{"status": -42.5e+1}',
            '{"status": badbare}',
            '{"status":}',
            '{"status": {"a":"b"}}',
            '{"status": ["Connected"]}',
            '{"status": ""}',
            '{"status": "Connected"',
            '{"status": "Connected',
            '{"status": "Connected\\',
            '{"status": "Connected"} extra',
            '{"status": "Connected",}',
            '{"status": "Connected" "other": "x"}',
            '{"status":"Connected","msg":"unterminated}',
            '{"a":[}],"status":"Connected"}',
            '{"a":{]},"status":"Connected"}',
            '{"status":"Connected","a":[1,2',
            '{"status": "With Space"}',
            '{"status": "Connected\\n"}',
            '{"status": "\\u00c4bc"}',
        )
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                self.assertEqual(parse_warp_status(payload), "unknown")


class TestHasLoopbackListener(unittest.TestCase):
    def test_loopback_matching(self) -> None:
        self.assertTrue(
            has_loopback_listener("LISTEN 0      128        127.0.0.1:40000      0.0.0.0:*\n", 40000)
        )
        self.assertTrue(has_loopback_listener("127.0.0.1:40002\r\n", 40002))
        self.assertFalse(has_loopback_listener("LISTEN 0 128 0.0.0.0:40000 0.0.0.0:*", 40000))
        self.assertFalse(has_loopback_listener("LISTEN 0 128 127.0.0.1:400001 0.0.0.0:*", 40000))
        self.assertFalse(has_loopback_listener("LISTEN 0 128 [::1]:40000 [::]:*", 40000))
        self.assertFalse(has_loopback_listener("", 40000))

    def test_invalid_port_raises(self) -> None:
        for bad in (80, 65536, True):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    has_loopback_listener("127.0.0.1:80", bad)


class TestVerifyDroppedPrivilegesText(unittest.TestCase):
    def test_accepts_dropped_status(self) -> None:
        status_text = (
            "Name:\tpython3\n"
            "Uid:\t0\t0\t0\t0\n"
            "NoNewPrivs:\t1\n"
            "CapInh:\t0000000000000000\n"
            "CapPrm:\t0000000000000000\n"
            "CapEff:\t0000000000000000\n"
            "CapBnd:\t0000000000001000\n"
            "CapAmb:\t0000000000000000\n"
        )
        verify_dropped_privileges_text(status_text)

    def test_rejects_lingering_caps_or_missing_fields(self) -> None:
        cases = (
            (
                "NoNewPrivs:\t1\nCapEff:\t0000000000001000\nCapPrm:\t0000000000000000\n",
                "CapEff=0000000000001000",
            ),
            (
                "NoNewPrivs:\t1\nCapEff:\t0000000000000000\nCapPrm:\t0000000000001000\n",
                "CapPrm=0000000000001000",
            ),
            (
                "NoNewPrivs:\t0\nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\n",
                "NoNewPrivs=0",
            ),
            ("CapEff:\t0000000000000000\nCapPrm:\t0000000000000000\n", "NoNewPrivs=missing"),
            ("NoNewPrivs:\t1\nCapPrm:\t0000000000000000\n", "CapEff=missing"),
            ("NoNewPrivs:\t1\nCapEff:\t0000000000000000\n", "CapPrm=missing"),
            ("", "NoNewPrivs=missing"),
        )
        for text, expected_substr in cases:
            with self.subTest(expected_substr=expected_substr):
                with self.assertRaises(PreconditionError) as ctx:
                    verify_dropped_privileges_text(text)
                self.assertIn(expected_substr, str(ctx.exception))


class TestDecideSetupActions(unittest.TestCase):
    def test_transition_matrix(self) -> None:
        all_four = (
            Action.REGISTER,
            Action.SET_MODE_PROXY,
            Action.SET_PROXY_PORT,
            Action.CONNECT,
        )
        mode_port_conn = (Action.SET_MODE_PROXY, Action.SET_PROXY_PORT, Action.CONNECT)
        port_conn = (Action.SET_PROXY_PORT, Action.CONNECT)
        conn_only = (Action.CONNECT,)

        cases: list[tuple[bool, ModeState, int, str, tuple[Action, ...]]] = [
            (False, UnknownMode(), 40000, "Unable", all_four),
            (False, UnknownMode(), 40001, "Unable", all_four),
            (False, WarpProxyMode(40000), 40000, "Connected", all_four),
            (False, NonProxyMode("Warp"), 40000, "Disconnected", all_four),
            (True, WarpProxyMode(40000), 40000, "Connected", ()),
            (True, WarpProxyMode(40000), 40000, "Connecting", ()),
            (True, WarpProxyMode(40000), 40001, "Connecting", port_conn),
            (True, WarpProxyMode(40000), 40001, "Connected", port_conn),
            (True, WarpProxyMode(None), 40000, "Connected", port_conn),
            (True, NonProxyMode("WarpWithDnsOverHttps"), 40000, "Connected", mode_port_conn),
            (True, NonProxyMode("WarpWithDnsOverHttps"), 40000, "Disconnected", mode_port_conn),
            (True, UnknownMode(), 40000, "Connected", mode_port_conn),
            (True, WarpProxyMode(40000), 40000, "Disconnected", conn_only),
            (True, WarpProxyMode(40000), 40000, "Unable", conn_only),
            (True, WarpProxyMode(40000), 40000, "unknown", conn_only),
        ]
        for is_reg, mode_state, target_port, status, expected in cases:
            with self.subTest(
                is_reg=is_reg,
                mode_state=mode_state,
                target_port=target_port,
                status=status,
            ):
                self.assertEqual(
                    decide_setup_actions(is_reg, mode_state, target_port, status),
                    expected,
                )

    def test_invalid_inputs(self) -> None:
        with self.assertRaises(ConfigError):
            decide_setup_actions(True, WarpProxyMode(40000), 80, "Connected")
        with self.assertRaises(ConfigError):
            decide_setup_actions(True, WarpProxyMode(40000), 65536, "Connected")
        with self.assertRaises(TypeError):
            decide_setup_actions(True, cast(Any, "WarpProxy:40000"), 40000, "Connected")


class TestNormalizeWaitReturncode(unittest.TestCase):
    def test_returncodes(self) -> None:
        self.assertEqual(normalize_wait_returncode(0), 0)
        self.assertEqual(normalize_wait_returncode(1), 1)
        self.assertEqual(normalize_wait_returncode(143), 143)
        self.assertEqual(normalize_wait_returncode(-15), 143)
        self.assertEqual(normalize_wait_returncode(-2), 130)
        self.assertEqual(normalize_wait_returncode(-9), 137)

    def test_rejects_non_int(self) -> None:
        with self.assertRaises(TypeError):
            normalize_wait_returncode(True)
        with self.assertRaises(TypeError):
            normalize_wait_returncode(cast(Any, "0"))


class TestWarpSvcLogFilter(unittest.TestCase):
    def test_is_dbus_log_matching(self) -> None:
        positive_cases = (
            "Initializing dbus connection",
            "dbus connection failed: No such file or directory",
            "D-Bus error: org.freedesktop.DBus.Error.FileNotFound",
            "Failed to open /run/dbus/system_bus_socket",
            "network_info::linux::power_notifier: failed to subscribe",
            "network_info::linux::power_notifier",
            "systemd-dbus helper error",
            "DBUS_SYSTEM_BUS_ADDRESS unset",
        )
        for text in positive_cases:
            with self.subTest(positive=text):
                self.assertTrue(_is_dbus_log(text))

        negative_cases = (
            "warp::bus: Initializing actor bus",
            "actor bus started cleanly",
            "modbus timeout on tcp",
            "cloudbus ready",
            "dbus1 device",
            "adbus service",
            "network_info::linux::power_notifier_helper",
        )
        for text in negative_cases:
            with self.subTest(negative=text):
                self.assertFalse(_is_dbus_log(text))

    def test_level_threshold_matrix_and_constructor_validation(self) -> None:
        default_filter = WarpSvcLogFilter()
        self.assertEqual(default_filter.min_level, LogLevel.WARN)

        with self.assertRaises(ConfigError):
            WarpSvcLogFilter(cast(Any, "verbose"))

        ordered_levels = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR")
        thresholds = (
            (LogLevel.TRACE, 0),
            (LogLevel.DEBUG, 1),
            (LogLevel.INFO, 2),
            (LogLevel.WARN, 3),
            (LogLevel.ERROR, 4),
            (LogLevel.OFF, 99),
        )
        for min_level, min_idx in thresholds:
            log_filter = WarpSvcLogFilter(min_level)
            for idx, line_level in enumerate(ordered_levels):
                line = f"2026-04-10T12:00:00.123456Z  {line_level} warp::core: msg\n"
                with self.subTest(min_level=min_level, line_level=line_level):
                    self.assertEqual(log_filter.should_emit_line(line), idx >= min_idx)

    def test_real_multiline_route_change_and_actor_bus_fixtures(self) -> None:
        lines = [
            "2026-04-10T01:02:03.100000Z  INFO warp::bus: Initializing actor bus\n",
            "2026-04-10T01:02:03.200000Z DEBUG route-change: Routes changed:\n",
            "NewNeighbour; Destination: fe80::1;\n",
            "DeleteRoute; Destination: 10.0.0.0/8;\n",
            "2026-04-10T01:02:04.300000Z  WARN warp::tunnel: Network degraded:\n",
            "  loss_percent: 5.46\n",
            "2026-04-10T01:02:05Z ERROR warp::dns: Lookup failed\n",
        ]
        snapshot = list(lines)

        warn_filter = WarpSvcLogFilter(LogLevel.WARN)
        warn_kept = [line for line in lines if warn_filter.should_emit_line(line)]
        self.assertEqual(
            warn_kept,
            [
                "2026-04-10T01:02:04.300000Z  WARN warp::tunnel: Network degraded:\n",
                "  loss_percent: 5.46\n",
                "2026-04-10T01:02:05Z ERROR warp::dns: Lookup failed\n",
            ],
        )

        info_filter = WarpSvcLogFilter(LogLevel.INFO)
        info_kept = [line for line in lines if info_filter.should_emit_line(line)]
        self.assertEqual(
            info_kept,
            [
                "2026-04-10T01:02:03.100000Z  INFO warp::bus: Initializing actor bus\n",
                "2026-04-10T01:02:04.300000Z  WARN warp::tunnel: Network degraded:\n",
                "  loss_percent: 5.46\n",
                "2026-04-10T01:02:05Z ERROR warp::dns: Lookup failed\n",
            ],
        )

        debug_filter = WarpSvcLogFilter(LogLevel.DEBUG)
        debug_kept = [line for line in lines if debug_filter.should_emit_line(line)]
        self.assertEqual(debug_kept, lines)
        self.assertEqual(lines, snapshot)

    def test_dbus_suppressed_at_all_levels_including_multiline(self) -> None:
        dbus_lines = (
            "2026-04-10T01:02:03.123456Z TRACE warp::dbus: Initializing dbus connection\n",
            "2026-04-10T01:02:03.123456Z DEBUG warp_svc: dbus connection failed: ENOENT\n",
            "2026-04-10T01:02:03.123456Z  INFO warp_svc: D-Bus error occurred\n",
            "2026-04-10T01:02:03.123456Z  WARN warp_svc: Cannot open /run/dbus/system_bus_socket\n",
            "2026-04-10T01:02:03.123456Z ERROR network_info::linux::power_notifier: Failed to watch power events\n",
            "  Caused by: socket missing\n",
        )
        for level in LogLevel:
            with self.subTest(level=level):
                log_filter = WarpSvcLogFilter(level)
                kept = [line for line in dbus_lines if log_filter.should_emit_line(line)]
                self.assertEqual(kept, [])

    def test_kept_multiline_event_suppresses_dbus_continuations_only(self) -> None:
        lines = [
            "2026-04-10T01:02:03.123456Z  WARN warp::startup: Daemon initialized with warnings:\n",
            "  unrelated detail before\n",
            "  dbus connection failed: No such file or directory\n",
            "  D-Bus error: org.freedesktop.DBus.Error.FileNotFound\n",
            "  socket: /run/dbus/system_bus_socket\n",
            "  source: network_info::linux::power_notifier\n",
            "  warp::bus actor detail after\n",
            "2026-04-10T01:02:04.000000Z ERROR warp::net: Unrelated error:\n",
            "  keep this error detail\n",
        ]
        expected_kept = [
            "2026-04-10T01:02:03.123456Z  WARN warp::startup: Daemon initialized with warnings:\n",
            "  unrelated detail before\n",
            "  warp::bus actor detail after\n",
            "2026-04-10T01:02:04.000000Z ERROR warp::net: Unrelated error:\n",
            "  keep this error detail\n",
        ]
        for level in (LogLevel.TRACE, LogLevel.DEBUG, LogLevel.INFO, LogLevel.WARN):
            with self.subTest(level=level):
                log_filter = WarpSvcLogFilter(level)
                kept = [line for line in lines if log_filter.should_emit_line(line)]
                self.assertEqual(kept, expected_kept)

        # At OFF, nothing is emitted.
        off_filter = WarpSvcLogFilter(LogLevel.OFF)
        self.assertEqual([line for line in lines if off_filter.should_emit_line(line)], [])

    def test_pre_header_raw_lines_and_off_mode(self) -> None:
        # Before first tracing header, non-D-Bus lines pass while D-Bus lines are suppressed.
        for level in (LogLevel.TRACE, LogLevel.DEBUG, LogLevel.INFO, LogLevel.WARN, LogLevel.ERROR):
            with self.subTest(level=level):
                log_filter = WarpSvcLogFilter(level)
                self.assertFalse(log_filter.should_emit_line("Initializing dbus connection\n"))
                self.assertFalse(
                    log_filter.should_emit_line("network_info::linux::power_notifier: failed\n")
                )
                self.assertTrue(log_filter.should_emit_line("Starting warp-svc...\n"))
                # After an ERROR header, non-header lines inherit True.
                self.assertTrue(
                    log_filter.should_emit_line("2026-04-10T01:02:03Z ERROR warp::boot: failed:\n")
                )
                self.assertTrue(log_filter.should_emit_line("  raw detail line\n"))

        # LogLevel.OFF drops every line (raw, headers, continuations).
        off_filter = WarpSvcLogFilter(LogLevel.OFF)
        for line in (
            "Starting warp-svc...\n",
            "2026-04-10T01:02:03Z ERROR warp::boot: failed\n",
            "  detail\n",
        ):
            self.assertFalse(off_filter.should_emit_line(line))

    def test_ansi_csi_crlf_and_non_header_edge_cases(self) -> None:
        warn_filter = WarpSvcLogFilter(LogLevel.WARN)
        # ANSI color escapes wrapping timestamp/level + CRLF.
        self.assertTrue(
            warn_filter.should_emit_line(
                "\x1b[2m2026-04-10T01:02:03.123456Z\x1b[0m \x1b[33m WARN\x1b[0m warp::net: degraded\r\n"
            )
        )
        # ANSI wrapping dbus in ERROR header is still detected and suppressed.
        self.assertFalse(
            warn_filter.should_emit_line(
                "\x1b[2m2026-04-10T01:02:03Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[31mdbus\x1b[0m failed\r\n"
            )
        )
        # Header with no body and no trailing newline.
        self.assertTrue(warn_filter.should_emit_line("2026-04-10T01:02:03Z WARN"))
        self.assertTrue(warn_filter.should_emit_line("2026-04-10T01:02:03Z\tWARN\t"))

        # Non-header lines after a suppressed INFO header inherit False instead of parsing as headers.
        info_suppressed = WarpSvcLogFilter(LogLevel.WARN)
        self.assertFalse(info_suppressed.should_emit_line("2026-04-10T01:02:03Z INFO ok\n"))
        non_headers = (
            "  2026-04-10T01:02:03Z ERROR indented\n",
            "2026-04-10T01:02:03Z WARNING not-canonical\n",
            "2026-04-10T01:02:03Z ERRORnospace\n",
            "2026-04-10 01:02:03Z ERROR missing-T\n",
            "2026-04-10T01:02:03.Z ERROR empty-frac\n",
        )
        for line in non_headers:
            with self.subTest(non_header=line):
                self.assertFalse(info_suppressed.should_emit_line(line))


if __name__ == "__main__":
    unittest.main()
