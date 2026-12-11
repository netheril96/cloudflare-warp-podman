FROM docker.io/library/debian:trixie-slim

ARG DEBIAN_FRONTEND=noninteractive

LABEL org.opencontainers.image.source="https://github.com/netheril96/cloudflare-warp-podman" \
      org.opencontainers.image.description="Unprivileged-after-init Cloudflare WARP (cloudflare-mesh) SOCKS5 proxy on Debian trixie-slim" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg python3 && \
    . /etc/os-release && \
    install -d -m 0755 /usr/share/keyrings && \
    curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | \
        gpg --batch --yes --dearmor -o /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg && \
    chmod 0644 /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg && \
    printf 'Types: deb\nURIs: https://pkg.cloudflareclient.com/\nSuites: %s\nComponents: main\nSigned-By: /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg\n' \
        "$VERSION_CODENAME" > /etc/apt/sources.list.d/cloudflare-client.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends cloudflare-mesh && \
    rm -rf /var/lib/apt/lists/* /root/.gnupg

COPY --chmod=0644 warp_proxy/*.py /usr/local/lib/warp/warp_proxy/
COPY --chmod=0755 scripts/warp-run /usr/local/lib/warp/warp-run
COPY --chmod=0755 scripts/warp-entrypoint /usr/local/bin/warp-entrypoint
COPY --chmod=0755 scripts/warp-healthcheck /usr/local/bin/warp-healthcheck

ENV WARP_PROXY_PORT=40000 \
    WARP_LOG_LEVEL=warn

EXPOSE 40000/tcp

VOLUME ["/var/lib/cloudflare-warp"]

# `podman build --format docker` preserves HEALTHCHECK metadata; Podman's default
# `--format oci` drops HEALTHCHECK, so OCI users can pass /usr/local/bin/warp-healthcheck
# via `--health-cmd` or Quadlet `HealthCmd=`.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/warp-healthcheck"]

ENTRYPOINT ["/usr/local/bin/warp-entrypoint"]
