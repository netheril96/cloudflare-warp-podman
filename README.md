# cloudflare-warp-podman

Headless, minimal-privilege Cloudflare WARP SOCKS5 proxy container built on `docker.io/library/debian:trixie-slim` using Cloudflare's official `cloudflare-mesh` package (`no systemd`, `no dbus-daemon`, `no /dev/net/tun`).

## Overview

- **Base OS & Package**: `docker.io/library/debian:trixie-slim` with `cloudflare-mesh` from `https://pkg.cloudflareclient.com/` (`MASQUE` over UDP in userspace SOCKS5 proxy mode).
- **Loopback Exposure**: Configures `nftables` DNAT (`prerouting` for bridge/peer traffic and `output fib daddr type local` for `pasta` port mappings) redirecting `WARP_PROXY_PORT` (default `40000`) to `127.0.0.1:<port>`.
- **Post-Init Privilege Drop**: Requires `--cap-drop=ALL --cap-add=NET_ADMIN` and `--sysctl net.ipv4.conf.all.route_localnet=1` only during entrypoint initialization, then runs `capsh --no-new-privs --caps=""` to clear `CapEff`/`CapPrm`/`CapInh`/`CapAmb` to `0` and lock `NoNewPrivs=1` before starting `warp-svc` and `warp-cli`.
- **State Persistence**: Mount `/var/lib/cloudflare-warp` to preserve consumer WARP registration (`reg.json`), proxy mode, port settings, and `always_on` state across container recreations.

## Quick Start (GHCR)

```sh
podman run -d \
  --name warp-proxy \
  --cap-drop=ALL \
  --cap-add=NET_ADMIN \
  --security-opt=no-new-privileges \
  --sysctl net.ipv4.conf.all.route_localnet=1 \
  -p 127.0.0.1:40000:40000 \
  -v warp-data:/var/lib/cloudflare-warp \
  ghcr.io/netheril96/cloudflare-warp-podman:latest
```

### Verify with `curl`

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:40000 https://www.cloudflare.com/cdn-cgi/trace
```

Expect `warp=on` in the response.

> **Important `curl` note**: Use `--noproxy ''` (empty string) to clear inherited `http_proxy`/`https_proxy`/`all_proxy` environment variables. Passing `--noproxy '*'` causes `curl` to bypass `--proxy` itself (`warp=off`).

## Local Build

Build with `--format docker` so Podman preserves the `Containerfile` `HEALTHCHECK` metadata:

```sh
podman build --format docker -t localhost/cloudflare-warp-podman:latest .
```

Podman's default `--format oci` strips `HEALTHCHECK` instructions from images. If you build in OCI format, pass the bundled healthcheck script explicitly at runtime:

```sh
podman run -d \
  --name warp-proxy \
  --cap-drop=ALL \
  --cap-add=NET_ADMIN \
  --security-opt=no-new-privileges \
  --sysctl net.ipv4.conf.all.route_localnet=1 \
  --health-cmd=/usr/local/bin/warp-healthcheck \
  --health-interval=30s \
  --health-timeout=5s \
  --health-start-period=15s \
  --health-retries=3 \
  -p 127.0.0.1:40000:40000 \
  -v warp-data:/var/lib/cloudflare-warp \
  localhost/cloudflare-warp-podman:latest
```

## Podman Quadlet Example

Save as `~/.config/containers/systemd/warp-proxy.container`:

```ini
[Unit]
Description=Cloudflare WARP SOCKS5 Proxy

[Container]
Image=ghcr.io/netheril96/cloudflare-warp-podman:latest
DropCapability=ALL
AddCapability=NET_ADMIN
NoNewPrivileges=true
Sysctl=net.ipv4.conf.all.route_localnet=1
PublishPort=127.0.0.1:40000:40000
Volume=warp-data:/var/lib/cloudflare-warp
HealthCmd=/usr/local/bin/warp-healthcheck
HealthInterval=30s
HealthTimeout=5s
HealthStartPeriod=15s
HealthRetries=3

[Service]
Restart=always

[Install]
WantedBy=default.target
```

Then enable and start:

```sh
systemctl --user daemon-reload
systemctl --user start warp-proxy.service
```

## Configuration

| Environment Variable | Default | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `WARP_PROXY_PORT` | `40000` | Integer `1024..=65535`, no leading zeros | Container SOCKS5 proxy port (`127.0.0.1:<port>` + `nft` DNAT) |
| `WARP_IPC_TIMEOUT_SECS` | `15` | Integer `>= 1`, no leading zeros | Max seconds to wait for `/run/cloudflare-warp/warp_service` |
| `WARP_CONNECT_TIMEOUT_SECS` | `30` | Integer `>= 1`, no leading zeros | Max seconds to wait for initial `Connected` status on startup |
| `WARP_LOG_LEVEL` | `warn` | `trace` \| `debug` \| `info` \| `warn` \| `error` \| `off` (case-insensitive) | Minimum `warp-svc` log level emitted to stdout; suppresses `DEBUG`/`INFO` chatter by default and suppresses D-Bus logs completely |

## Security Model

- **Loopback host binding**: `warp-svc` exposes an **unauthenticated** SOCKS5 proxy. Always publish to `127.0.0.1:<host_port>:<container_port>` (never `0.0.0.0:...`) unless access is intentionally restricted on an isolated internal Podman bridge network.
- **Minimal runtime capabilities**: `CAP_NET_ADMIN` is used strictly during `/usr/local/bin/warp-entrypoint` to load the `ip nat` `nftables` rules. `capsh --no-new-privs --caps=""` clears `CapPrm`, `CapEff`, `CapInh`, and `CapAmb` to `0` and sets `NoNewPrivs=1` before running `/usr/local/lib/warp/warp-run`, `warp-cli`, and `warp-svc`, preventing UID `0` from regaining `CAP_NET_ADMIN` even though `/bin/warp-svc` carries file capability xattrs.

## Manual GHCR Push

```sh
podman login ghcr.io -u <github-user>
podman tag localhost/cloudflare-warp-podman:latest ghcr.io/netheril96/cloudflare-warp-podman:latest
podman push ghcr.io/netheril96/cloudflare-warp-podman:latest
```

## Testing

### Tier 1 — Offline Unit Tests

```sh
python3 -B -c 'import pathlib; [compile(p.read_bytes(), str(p), "exec") for p in sorted([*pathlib.Path("warp_proxy").glob("*.py"), *pathlib.Path("scripts").glob("warp-*"), *pathlib.Path("tests").rglob("*.py")])]'
REQUIRE_NFT_CHECK=1 python3 -B -m unittest discover -s tests/unit -v
```

### Tier 2 — Live Host Podman Integration Tests

Requires rootless Podman, host `curl`, and outbound network connectivity to Cloudflare (`debian:trixie-slim` build + live WARP registration/tunnel):

```sh
python3 -B -m unittest discover -s tests/integration -v
```

Pass `IMAGE_TAG=<image>` to test an already-built tag without rebuilding (or add `FORCE_BUILD=1` to force a fresh build of `IMAGE_TAG`):

```sh
IMAGE_TAG=localhost/cloudflare-warp-podman:latest python3 -B -m unittest discover -s tests/integration -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
