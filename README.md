<p align="center">
  <picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" alt="Resolix — Filter, rewrite and cache DNS for your tailnet" width="100%">
</picture>
</p>

<p align="center">
  <a href="https://github.com/arumes31/resolix/actions/workflows/go-checks.yml"><img alt="Go checks" src="https://img.shields.io/github/actions/workflow/status/arumes31/resolix/go-checks.yml?branch=main&label=checks&style=flat-square"></a>
  <a href="https://go.dev/"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/arumes31/resolix?filename=webgui%2Fgo.mod&style=flat-square"></a>
  <a href="https://github.com/arumes31/resolix/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/arumes31/resolix?style=flat-square"></a>
  <a href="https://github.com/arumes31/resolix/pkgs/container/resolix"><img alt="Container" src="https://img.shields.io/badge/GHCR-ghcr.io%2Farumes31%2Fresolix-2496ED?style=flat-square&logo=docker"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/arumes31/resolix?style=flat-square"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/operator-guide.md#architecture">Architecture</a> ·
  <a href="docs/operator-guide.md#security">Security</a> ·
  <a href="docs/operator-guide.md#web-interface">Web interface</a> ·
  <a href="docs/operator-guide.md#configuration-reference">Configuration</a> ·
  <a href="docs/operator-guide.md#troubleshooting">Troubleshooting</a> ·
  <a href="docs/operator-guide.md#development">Development</a>
</p>

# Resolix

Resolix is a self-hosted DNS resolver and control plane for Tailscale networks. Run one container per node: it answers DNS for your tailnet and LAN, blocks and rewrites what you tell it to, and gives you one dashboard and one configuration editor for every node in the cluster.

<p align="center">
  <img src="./assets/readme/dashboard.png" width="100%" alt="Resolix operations dashboard showing query volume, blocked-query rate, cache hit rate, query outcomes, and top blocked domains">
</p>

## What you get

**Resolve**

- Embedded UDP/TCP DNS server built with [`miekg/dns`](https://github.com/miekg/dns); no dnsmasq sidecar.
- UDP, TCP, DNS-over-TLS, and DNS-over-HTTPS upstreams with strict, parallel, and load-balanced selection.
- In-memory TTL-aware cache with negative/SERVFAIL caching, request coalescing, prefetch, optimistic stale refresh, targeted invalidation, and per-record-type metrics.

**Filter and rewrite**

- First-class DNS blocklists and allowlists using Adblock, hosts, plain-domain, and RE2 rules; URL subscriptions support ETag/Last-Modified and keep the last good copy.
- Source-aware A/AAAA/CNAME/PTR/MX/TXT/SRV and RCODE rewrites, safe search, private PTR, DNS64, DNSSEC passthrough, ACLs, and rate limiting.
- Per-client filtering, safe search, upstreams, and query-log/statistics exclusions.

**Operate**

- SQLite history with incremental hourly aggregates, keyset filtering, bounded asynchronous batching, live SSE updates, storage pressure metrics, and retention maintenance.
- A dedicated `/config` control plane for upstreams, routes, blocklists, allowlists, custom rules, rewrites, clients, and cache management.
- Controller/Agent clusters with content-addressed configuration snapshots and visible revision drift.
- Generated controller HTTPS with tailnet-restricted CA pinning, plus external reverse-proxy TLS and subpath support.

## Quick start

### Requirements

- Docker Engine with Compose v2
- A Tailscale auth key for first enrollment, or an existing persisted `./tailscale` state
- An `INGEST_SECRET`
- Both `WEB_USERNAME` and `WEB_PASSWORD` (with HTTPS), or an explicit `WEB_AUTH_DISABLED=true` for a trusted test setup

```bash
git clone https://github.com/arumes31/resolix.git
cd resolix
cp .env.example .env
```

Set at least these values in `.env`:

```dotenv
TS_AUTHKEY=tskey-auth-REPLACE_ME
INGEST_SECRET=replace-with-a-long-random-secret
NODE_NAME=resolix-1
IMAGE_VERSION=main
# Preview only: replace main with a verified release tag for production.
# Production: configure WEB_USERNAME and WEB_PASSWORD with HTTPS
# (WEB_TLS_MODE=auto or a reverse proxy). For a short trusted trial only:
# WEB_AUTH_DISABLED=true
```

The web server binds `0.0.0.0` inside the container, so it is reachable on the node's Tailscale IP regardless of the `127.0.0.1` host port mapping. Resolix therefore refuses to start without web credentials unless `WEB_LISTEN_ADDR` is a loopback address or `WEB_AUTH_DISABLED=true` is set explicitly. With authentication disabled, any client that can reach the web port can change upstreams, rewrites, and cluster configuration.

Then start the published image:

```bash
docker compose -f docker-compose.example.yaml up -d
curl --fail http://127.0.0.1:35353/readyz
```

The dashboard is available at `http://127.0.0.1:35353/`. Persistent data remains in `./history`, generated TLS trust state in `./tls`, and Tailscale state in `./tailscale`.

The [public GHCR package](https://github.com/arumes31/resolix/pkgs/container/resolix)
has a rolling `main` build for `linux/amd64` and `linux/arm64`. Use `main`
for a disposable preview, not as a stable release. For production, select an
existing version **from GHCR**, not just a GitHub release. The Compose file appends
`IMAGE_VERSION` after a colon, so use the registry's tag spelling. There is no
implicit fallback to `latest`.

```bash
docker compose -f docker-compose.example.yaml pull
docker compose -f docker-compose.example.yaml up -d
```

To build locally, use `docker compose up -d --build`.

<a name="technology-stack"></a>
<a name="architecture"></a>
<a name="configure-a-controller-and-agents"></a>
<a name="1-configure-the-controller"></a>
<a name="2-configure-each-agent"></a>
<a name="3-configure-dns-once-on-the-controller"></a>
<a name="reverse-proxy-certificate-instead-of-generated-tls"></a>
<a name="cluster-troubleshooting"></a>
<a name="dns-request-pipeline"></a>
<a name="web-interface"></a>
<a name="configuration-reference"></a>
<a name="node-web-and-cluster"></a>
<a name="dns-listeners-access-and-encrypted-dns"></a>
<a name="upstreams-routing-and-cache"></a>
<a name="filtering-rewrites-and-clients"></a>
<a name="storage-logging-and-synchronization"></a>
<a name="encrypted-dns"></a>
<a name="doh"></a>
<a name="dot"></a>
<a name="reverse-proxy-and-web-tls"></a>
<a name="direct-tailscale-https"></a>
<a name="external-reverse-proxy"></a>
<a name="nginx"></a>
<a name="caddy"></a>
<a name="security"></a>
<a name="data-backup-and-upgrades"></a>
<a name="deployment-paths"></a>
<a name="versions-and-releases"></a>
<a name="operations"></a>
<a name="client-aliases"></a>
<a name="optional-network-tuning"></a>
<a name="credential-and-certificate-rotation"></a>
<a name="troubleshooting"></a>
<a name="development"></a>
<a name="project-structure"></a>
<a name="workflow"></a>
<a name="coding-standards"></a>
<a name="testing"></a>

## Documentation

The [operator guide](docs/operator-guide.md) contains the full environment-variable
reference, DNS and TLS topology, controller and agent setup, backup and upgrade
steps, troubleshooting and developer checks.

## Contributing

Open an issue before a large behavior or architecture change. Keep pull requests focused, include tests for changed behavior, and run the checks above. Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).

## License

Resolix is available under the [MIT License](LICENSE).
