# MTGroup VPN Panel (test)

> **Note:** This is an experimental test project for personal learning. It is a prototype and not production-ready.

A small self-hosted VPN management panel: a FastAPI backend, a Next.js dashboard and an agent that runs on each VPN node.

## Quick Start

### Panel

```bash
git clone https://github.com/mtgroup11/mtgroup-vpn-test.git
cd mtgroup-vpn-test

# Generates .env with fresh secrets (admin password, JWT key, DB key, access token)
# and prints everything you need. Do NOT start from a copied .env.example:
# its placeholder values are public, and the panel refuses to boot with them.
sudo bash install.sh

docker compose up -d --build
```

Runtime state (SQLite DB, logs) lives in `./data`. The API listens on `:8443`
and only answers requests that carry the access token from `.env`.
Set `TLS_CERT_PATH`/`TLS_KEY_PATH` to serve it over HTTPS; without TLS the
tokens are readable on the wire.

### VPN nodes

Add the node in the panel, then fetch its install command (it contains the node's API key):

```bash
GET /api/nodes/<id>/agent-setup   # admin JWT + access token
```

and run it on the node:

```bash
sudo MTGROUP_NODE_API_KEY='...' bash agent/install_agent.sh
```

The installer prints the agent's TLS certificate. Paste it into the node's
`agent_cert_pem` so the panel pins it. With `NODE_USER_SYNC_ENABLED=true`
(default in new installs) the panel keeps the node's users in sync.

## Services

| Service | Role |
|---------|------|
| **vpn-backend** | FastAPI panel API, node management, subscriptions, SQLite. |
| **vpn-privileged-helper** | Root-owned allowlisted firewall helper (Unix socket). |
| **vpn-frontend** | Next.js dashboard, bound to `127.0.0.1:3000` (reach it via `ssh -L 3000:127.0.0.1:3000 <server>`). |

## Dashboard

The dashboard has no login of its own yet, so it is bound to the loopback interface only.
Some of its panels are still placeholders.

## Feature status

**Working:** JWT admin/reseller API, subscriptions (sing-box, Clash/mihomo, v2ray links, AmneziaWG),
node agent with pinned TLS, user provisioning, quota accounting (opt-in).

**Not implemented yet:** extended Telegram bot commands (the bot answers `/start` and `/status` only),
eBPF-based IP filtering, Hysteria2/TUIC server-side user provisioning.

## License

MIT
