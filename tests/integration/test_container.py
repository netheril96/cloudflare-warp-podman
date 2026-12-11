"""Tier 2 live host Podman integration tests for cloudflare-warp-podman."""

from collections.abc import Sequence
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, ClassVar
import unittest

_PROC_STATUS_PROBE = (
    "import json, pathlib\n"
    "def find_svc():\n"
    "    for p in pathlib.Path('/proc').glob('[0-9]*/comm'):\n"
    "        try:\n"
    "            if p.read_text(errors='ignore').strip() == 'warp-svc':\n"
    "                return p.parent / 'status'\n"
    "        except OSError:\n"
    "            pass\n"
    "    raise SystemExit('warp-svc PID not found')\n"
    "print(json.dumps({'pid1': pathlib.Path('/proc/1/status').read_text(), 'svc': find_svc().read_text()}))\n"
)

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]", re.ASCII)
_TRACING_HEADER_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z"
    r"[ \t]+(TRACE|DEBUG|INFO|WARN|ERROR)(?:[ \t]+|$)",
    re.ASCII,
)
_DBUS_LOG_RE = re.compile(
    r"(?:network_info::linux::power_notifier\b|(?<![a-z0-9])d-?bus(?![a-z0-9]))",
    re.IGNORECASE | re.ASCII,
)


def _run(
    cmd: Sequence[str],
    *,
    check: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        list(cmd),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed (exit {proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


def _run_ignore_error(cmd: Sequence[str]) -> None:
    subprocess.run(
        list(cmd),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def _cleanup_state_dir(state_dir: Path) -> None:
    _run_ignore_error(["podman", "unshare", "rm", "-rf", str(state_dir)])
    shutil.rmtree(state_dir, ignore_errors=True)


class TestContainerIntegration(unittest.TestCase):
    """End-to-end Tier 2 Podman suite preserving image and registration state across steps."""

    repo_root: ClassVar[Path]
    state_dir: ClassVar[Path]
    image_tag: ClassVar[str]
    built_image: ClassVar[bool]
    image_size_bytes: ClassVar[int]
    image_size_human: ClassVar[str]
    c1_name: ClassVar[str]
    c2_name: ClassVar[str]
    bridge_net: ClassVar[str]
    reg_id: ClassVar[str | None] = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.repo_root = Path(__file__).resolve().parents[2]
        pid = os.getpid()
        cls.c1_name = f"warp-it-c1-{pid}"
        cls.c2_name = f"warp-it-c2-{pid}"
        cls.bridge_net = f"warp-it-net-{pid}"
        cls.state_dir = Path(tempfile.mkdtemp(prefix="warp-it-state-"))
        cls.addClassCleanup(_cleanup_state_dir, cls.state_dir)

        env_tag = os.environ.get("IMAGE_TAG", "").strip()
        force_build = os.environ.get("FORCE_BUILD", "0") == "1"
        tag_exists = (
            bool(env_tag)
            and _run(["podman", "image", "exists", env_tag], check=False).returncode == 0
        )

        if env_tag and tag_exists and not force_build:
            cls.image_tag = env_tag
            cls.built_image = False
        else:
            cls.image_tag = env_tag or f"localhost/cloudflare-warp-podman-test:{pid}"
            cls.built_image = True
            cls.addClassCleanup(_run_ignore_error, ["podman", "rmi", "-f", cls.image_tag])

        cls.addClassCleanup(_run_ignore_error, ["podman", "network", "rm", cls.bridge_net])
        cls.addClassCleanup(_run_ignore_error, ["podman", "rm", "-f", cls.c1_name, cls.c2_name])

        if cls.built_image:
            _run(["podman", "build", "--format", "docker", "-t", cls.image_tag, str(cls.repo_root)])

        img_meta = cls._inspect_json(cls.image_tag, subcommand=("image", "inspect"))
        raw_size = img_meta.get("Size", 0)
        cls.image_size_bytes = int(raw_size) if isinstance(raw_size, int) else 0
        cls.image_size_human = _run(
            ["podman", "images", "--format", "{{.Repository}}:{{.Tag}} {{.Size}}", cls.image_tag]
        ).stdout.strip()

    @staticmethod
    def _inspect_json(target: str, *, subcommand: Sequence[str] = ("inspect",)) -> dict[str, Any]:
        res = _run(["podman", *subcommand, target])
        data = json.loads(res.stdout)
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise AssertionError(f"unexpected podman inspect JSON for {target}: {res.stdout}")
        return data[0]

    def _assert_proc_dropped_caps(self, status_text: str, label: str) -> None:
        expected_lines = (
            "Uid:\t0\t0\t0\t0",
            "CapInh:\t0000000000000000",
            "CapPrm:\t0000000000000000",
            "CapEff:\t0000000000000000",
            "CapAmb:\t0000000000000000",
            "NoNewPrivs:\t1",
        )
        lines = set(status_text.splitlines())
        for line in expected_lines:
            with self.subTest(label=label, line=line):
                self.assertIn(line, lines, msg=f"{label} status:\n{status_text}")

    def _wait_for_healthy(self, name: str, *, timeout: float = 60.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            info = self._inspect_json(name)
            state = info.get("State") or {}
            if not isinstance(state, dict) or state.get("Running") is not True:
                logs_proc = _run(["podman", "logs", name], check=False)
                self.fail(
                    f"{name} exited prematurely before becoming healthy:\n"
                    f"stdout={logs_proc.stdout}\nstderr={logs_proc.stderr}"
                )

            hc_run = _run(["podman", "healthcheck", "run", name], check=False)
            if hc_run.returncode == 0:
                refreshed = self._inspect_json(name)
                health = (refreshed.get("State") or {}).get("Health") or {}
                if isinstance(health, dict) and health.get("Status") == "healthy":
                    return
            time.sleep(1.0)

        info = self._inspect_json(name)
        logs_proc = _run(["podman", "logs", name], check=False)
        self.fail(
            f"{name} did not become healthy within {timeout}s\n"
            f"health={info.get('State', {}).get('Health')}\n"
            f"stdout={logs_proc.stdout}\nstderr={logs_proc.stderr}"
        )

    def _host_port_for(self, name: str, container_port: int) -> int:
        res = _run(["podman", "port", name, f"{container_port}/tcp"])
        first_line = res.stdout.splitlines()[0].strip() if res.stdout.splitlines() else ""
        port_str = first_line.rsplit(":", 1)[-1]
        self.assertTrue(
            port_str.isdigit(),
            msg=f"could not resolve host port for {name}:{container_port}/tcp (got {first_line!r})",
        )
        return int(port_str)

    def _assert_warp_trace_on(self, label: str, proxy_url: str) -> None:
        res = _run(
            [
                "curl",
                "-fsS",
                "--max-time",
                "20",
                "--noproxy",
                "",
                "--proxy",
                proxy_url,
                "https://www.cloudflare.com/cdn-cgi/trace",
            ]
        )
        self.assertIn("warp=on", res.stdout.splitlines(), msg=f"{label}: {res.stdout}")

    def _get_registration_id(self, name: str) -> str:
        res = _run(["podman", "exec", name, "warp-cli", "--accept-tos", "registration", "show"])
        for line in res.stdout.splitlines():
            if line.startswith("ID:"):
                reg_id = line.split(":", 1)[1].strip()
                if reg_id:
                    return reg_id
        self.fail(f"failed to parse registration ID from {name}: {res.stdout}")

    def _get_container_logs(self, name: str) -> str:
        res = _run(["podman", "logs", name])
        return f"{res.stdout}\n{res.stderr}"

    def _assert_no_dbus_logs(self, logs: str, label: str) -> None:
        dbus_hits = [
            line
            for line in logs.splitlines()
            if _DBUS_LOG_RE.search(_ANSI_CSI_RE.sub("", line)) is not None
        ]
        self.assertEqual(
            dbus_hits,
            [],
            msg=f"{label} unexpectedly emitted D-Bus / power_notifier logs:\n" + "\n".join(dbus_hits),
        )

    @staticmethod
    def _tracing_levels(logs: str) -> list[str]:
        levels: list[str] = []
        for line in logs.splitlines():
            clean = _ANSI_CSI_RE.sub("", line.rstrip("\r"))
            matched = _TRACING_HEADER_RE.match(clean)
            if matched is not None:
                levels.append(matched.group(1))
        return levels

    def test_01_preconditions_fail_fast(self) -> None:
        cases: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
            (
                "missing route_localnet sysctl",
                ("--cap-drop=ALL", "--cap-add=NET_ADMIN", "--security-opt=no-new-privileges"),
                ("route_localnet", "--sysctl net.ipv4.conf.all.route_localnet=1"),
            ),
            (
                "missing NET_ADMIN capability",
                (
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--sysctl",
                    "net.ipv4.conf.all.route_localnet=1",
                ),
                ("--cap-add=NET_ADMIN",),
            ),
            (
                "invalid WARP_PROXY_PORT=80",
                (
                    "--cap-drop=ALL",
                    "--cap-add=NET_ADMIN",
                    "--security-opt=no-new-privileges",
                    "--sysctl",
                    "net.ipv4.conf.all.route_localnet=1",
                    "-e",
                    "WARP_PROXY_PORT=80",
                ),
                ("WARP_PROXY_PORT", "1024..=65535"),
            ),
            (
                "invalid WARP_LOG_LEVEL=verbose",
                (
                    "--cap-drop=ALL",
                    "--cap-add=NET_ADMIN",
                    "--security-opt=no-new-privileges",
                    "--sysctl",
                    "net.ipv4.conf.all.route_localnet=1",
                    "-e",
                    "WARP_LOG_LEVEL=verbose",
                ),
                ("WARP_LOG_LEVEL", "warn"),
            ),
        )
        for label, flags, needles in cases:
            with self.subTest(label=label):
                res = _run(["podman", "run", "--rm", *flags, self.image_tag], check=False)
                self.assertNotEqual(res.returncode, 0, msg=f"{label} unexpectedly succeeded")
                for needle in needles:
                    self.assertIn(needle, res.stderr, msg=f"{label} stderr: {res.stderr}")

    def test_02_healthcheck_metadata_and_size(self) -> None:
        self.assertGreater(self.image_size_bytes, 0, msg=self.image_size_human)
        info = self._inspect_json(self.image_tag)
        hc = info.get("Healthcheck") or (info.get("Config") or {}).get("Healthcheck") or {}
        test_cmd = hc.get("Test", []) if isinstance(hc, dict) else []
        self.assertIn(
            "/usr/local/bin/warp-healthcheck",
            test_cmd,
            msg=f"Healthcheck.Test missing /usr/local/bin/warp-healthcheck: {test_cmd!r}",
        )

    def test_03_default_pasta_lifecycle(self) -> None:
        _run(
            [
                "podman",
                "run",
                "-d",
                "--name",
                self.c1_name,
                "--cap-drop=ALL",
                "--cap-add=NET_ADMIN",
                "--security-opt=no-new-privileges",
                "--sysctl",
                "net.ipv4.conf.all.route_localnet=1",
                "-p",
                "127.0.0.1::40000",
                "-v",
                f"{self.state_dir}:/var/lib/cloudflare-warp",
                self.image_tag,
            ]
        )
        self._wait_for_healthy(self.c1_name, timeout=60.0)
        host_port1 = self._host_port_for(self.c1_name, 40000)

        probe_res = _run(
            ["podman", "exec", self.c1_name, "python3", "-I", "-c", _PROC_STATUS_PROBE]
        )
        statuses = json.loads(probe_res.stdout)
        self._assert_proc_dropped_caps(statuses["pid1"], "pid1")
        self._assert_proc_dropped_caps(statuses["svc"], "warp-svc")

        nft_res = _run(["podman", "exec", self.c1_name, "nft", "list", "ruleset"])
        self.assertIn("table ip nat", nft_res.stdout)
        self.assertIn('iifname != "lo" tcp dport 40000 dnat to 127.0.0.1:40000', nft_res.stdout)
        self.assertIn("fib daddr type local tcp dport 40000 dnat to 127.0.0.1:40000", nft_res.stdout)

        capsh_res = _run(
            [
                "podman",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--cap-add=NET_ADMIN",
                "--security-opt=no-new-privileges",
                "--entrypoint",
                "/usr/sbin/capsh",
                self.image_tag,
                "--no-new-privs",
                "--caps=",
                "--shell=/bin/sh",
                "--",
                "-c",
                "nft list ruleset",
            ],
            check=False,
        )
        self.assertNotEqual(capsh_res.returncode, 0)
        self.assertIn("Operation not permitted", capsh_res.stderr)

        self._assert_warp_trace_on("C1 host SOCKS5", f"socks5h://127.0.0.1:{host_port1}")
        TestContainerIntegration.reg_id = self._get_registration_id(self.c1_name)

        t0 = time.monotonic()
        _run(["podman", "stop", "--time", "10", self.c1_name])
        stop_secs = time.monotonic() - t0
        self.assertLess(stop_secs, 10.0, msg=f"podman stop took {stop_secs:.2f}s")

        stopped_info = self._inspect_json(self.c1_name)
        exit_code = (stopped_info.get("State") or {}).get("ExitCode")
        self.assertEqual(exit_code, 0, msg=f"unexpected stop ExitCode: {stopped_info.get('State')}")

        _run(["podman", "start", self.c1_name])
        self._wait_for_healthy(self.c1_name, timeout=60.0)
        host_port1_restart = self._host_port_for(self.c1_name, 40000)
        self._assert_warp_trace_on(
            "C1 restart host SOCKS5", f"socks5h://127.0.0.1:{host_port1_restart}"
        )

        # Wait past initial Connected state so post-connect background chatter would surface if unfiltered.
        time.sleep(4.0)
        c1_logs = self._get_container_logs(self.c1_name)
        self._assert_no_dbus_logs(c1_logs, "C1 default warn")
        c1_low_levels = [lvl for lvl in self._tracing_levels(c1_logs) if lvl in ("TRACE", "DEBUG", "INFO")]
        self.assertEqual(
            c1_low_levels,
            [],
            msg=f"C1 default WARP_LOG_LEVEL=warn emitted lower-level tracing lines:\n{c1_logs}",
        )

        _run(["podman", "rm", "-f", self.c1_name])

    def test_04_bridge_persistence_and_peer_dnat(self) -> None:
        self.assertIsNotNone(self.reg_id, msg="expected test_03_default_pasta_lifecycle to set reg_id")
        _run(["podman", "network", "create", self.bridge_net])
        _run(
            [
                "podman",
                "run",
                "-d",
                "--name",
                self.c2_name,
                "--network",
                self.bridge_net,
                "--network-alias",
                "warp",
                "--cap-drop=ALL",
                "--cap-add=NET_ADMIN",
                "--security-opt=no-new-privileges",
                "--sysctl",
                "net.ipv4.conf.all.route_localnet=1",
                "-p",
                "127.0.0.1::40002",
                "-e",
                "WARP_PROXY_PORT=40002",
                "-e",
                "WARP_LOG_LEVEL=debug",
                "-v",
                f"{self.state_dir}:/var/lib/cloudflare-warp",
                self.image_tag,
            ]
        )
        self._wait_for_healthy(self.c2_name, timeout=60.0)

        reg2 = self._get_registration_id(self.c2_name)
        self.assertEqual(reg2, self.reg_id)

        host_port2 = self._host_port_for(self.c2_name, 40002)
        self._assert_warp_trace_on("C2 host SOCKS5 port 40002", f"socks5h://127.0.0.1:{host_port2}")

        peer_res = _run(
            [
                "podman",
                "run",
                "--rm",
                "--network",
                self.bridge_net,
                "--entrypoint",
                "curl",
                self.image_tag,
                "-fsS",
                "--max-time",
                "20",
                "--noproxy",
                "",
                "--proxy",
                "socks5h://warp:40002",
                "https://www.cloudflare.com/cdn-cgi/trace",
            ]
        )
        self.assertIn("warp=on", peer_res.stdout.splitlines(), msg=peer_res.stdout)

        c2_logs = self._get_container_logs(self.c2_name)
        self._assert_no_dbus_logs(c2_logs, "C2 WARP_LOG_LEVEL=debug")
        c2_levels = set(self._tracing_levels(c2_logs))
        self.assertIn("INFO", c2_levels, msg=f"C2 debug logs missing INFO lines:\n{c2_logs}")
        self.assertIn("DEBUG", c2_levels, msg=f"C2 debug logs missing DEBUG lines:\n{c2_logs}")


if __name__ == "__main__":
    unittest.main()
