# Telegram MTProto Proxy + Admin Dashboard (Railway)

Self-hosted Telegram MTProto proxy, built from the official
[TelegramMessenger/MTProxy](https://github.com/TelegramMessenger/MTProxy) source
(same engine used by the `telegrammessenger/proxy` Railway template), extended
with a minimal, dependency-free admin dashboard for monitoring and sponsor TAG
management.

- **Proxy engine/performance:** unchanged — same official `mtproto-proxy` binary, TCP port `443`.
- **Dashboard:** single Python 3 standard-library file (no frameworks, no pip installs), served on Railway's HTTP `$PORT`.
- **Storage:** the existing `/data` Railway volume only. No database, no Redis, no external services.

## Architecture

| Component        | Protocol | Port                          |
|-------------------|----------|--------------------------------|
| MTProto Proxy      | TCP      | `443` (expose via Railway **TCP Proxy**) |
| Admin Dashboard    | HTTP     | Railway `$PORT` (public HTTP domain) |

Both run in the same container, supervised by `entrypoint.sh`. If the sponsor
TAG changes, only the `mtproto-proxy` process is restarted — the dashboard
stays online.

## Deploying on Railway

1. Push this repo to GitHub and create a new Railway service from it (Dockerfile is auto-detected).
2. Attach a **volume** mounted at `/data` (keeps the proxy secret, sponsor TAG and traffic counters persistent across redeploys).
3. Enable **Railway TCP Proxy** on the service, internal port `443`. This is your Telegram proxy endpoint.
4. Generate a public **HTTP domain** for the service (Railway's normal HTTP networking) — this serves the dashboard.
5. Set environment variables (see below), deploy.
6. Check the deploy logs once: if you didn't set `ADMIN_PASSWORD`, a random password is generated and printed **once** — copy it before it scrolls away, or just set `ADMIN_PASSWORD` yourself and redeploy.
7. Open the dashboard at your Railway HTTP domain and log in.

## Environment variables

| Variable         | Required | Description |
|------------------|----------|-------------|
| `SECRET`         | No       | MTProto proxy secret (32 hex chars). Auto-generated and persisted in `/data` if omitted. |
| `WORKERS`        | No       | Worker processes for the proxy (default `4`). |
| `ADMIN_PASSWORD` | Recommended | Password for the dashboard admin login. If unset, a random one is generated on first boot and persisted in `/data`, printed once in the logs. |
| `TAG`            | No       | **Legacy/optional.** Only used once, on first boot, to seed the sponsor TAG into persistent storage. After that, manage the TAG entirely from the dashboard — no Railway variable edits or redeploys needed. |

## Sponsor TAG management

Get a TAG from Telegram's official **@MTProxybot** (`/newproxy`, then provide
your TCP proxy host/port/secret). Paste it into the dashboard's "Sponsor TAG"
section:

- Saved to `/data/tag` (never logged, never returned in full by any API — only masked as `abcd...wxyz`).
- Applying it only restarts the `mtproto-proxy` process, not the dashboard.
- Removable at any time from the same panel.

## Dashboard features

- Persian (RTL) dark-themed UI, mobile responsive, no external CSS/JS/CDN dependencies.
- Session-cookie login (PBKDF2-hashed password, HttpOnly/Secure/SameSite cookies), logout, and basic brute-force lockout.
- Real metrics only (no simulated data): proxy up/down, proxy uptime, **active connections** (explicitly labeled as *not* equal to unique Telegram users), CPU %, RAM usage, current RX/TX speed, total RX/TX, and total traffic.

## Known limitation (by design, no database added)

Traffic totals are derived from `/proc/net/dev` and periodically checkpointed
to `/data/traffic.json` every 30 seconds. If the volume is ever deleted (not a
normal redeploy, an actual volume removal), historical traffic totals reset to
zero. Adding a database purely to avoid this edge case would go against the
"minimal dependencies" goal of this template.
