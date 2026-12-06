> **Note:** This is an experimental test project for personal learning. Many features described below are prototypes or not implemented yet. Not production-ready.

<div align="center">
  <h1>🛡️ XDP-Spectre <br> <small>Singularity Edition</small></h1>
  <p><b>Evading State-Level Censorship with Kernel-Level Precision.</b></p>
  
  [![Docker](https://img.shields.io/badge/Docker-Swarm-blue.svg?logo=docker&logoColor=white)](https://docker.com)
  [![eBPF](https://img.shields.io/badge/eBPF-XDP--DROP-black.svg?logo=linux&logoColor=white)](https://ebpf.io/)
  [![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg?logo=python&logoColor=white)](https://python.org)
  [![FastAPI](https://img.shields.io/badge/FastAPI-Stealth-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
  [![Next.js](https://img.shields.io/badge/Next.js-Zero--UI-black.svg?logo=next.js&logoColor=white)](https://nextjs.org)
  [![License](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
</div>

<br>

> **XDP-Spectre** is not just a VPN panel; it is an autonomous cyber defense fortress. Engineered to bypass the world's most aggressive DPI (Deep Packet Inspection) firewalls (e.g., GFW, Melli Net), it seamlessly blends kernel-space network filtering (eBPF) with an intelligent Python-native AI detection engine.

---

## 🔥 Architectural Marvels (God-Tier Features)

XDP-Spectre deploys military-grade strategies to secure your infrastructure against active probes and state-actor surveillance.

### ☢️ Lethal Honey-Tokens (Zero-Tolerance)
Why block when you can decimate? XDP-Spectre runs an asynchronous TLS Honeypot simulating a vulnerable Nginx server. 
- **The Trap:** We seed fake paths like `/.env` or `/admin/backup.sql.zip`.
- **The Execution:** When an Active Prober or censorship bot requests these sensitive paths, it is instantly tagged as a `LETHAL_PROBE`. The orchestrator permanently blacklists the IP directly into the eBPF kernel maps. Zero tolerance. Zero CPU overhead.

### 🧠 Neural Telegram C2 (Command & Control)
Manage your entire global network without ever opening a port to the public web.
- **AI Push Notifications:** Our lightweight, dependency-free Recurrent Neural Network (RNN) analyzes traffic deltas. If the anomaly score exceeds `0.85`, you receive a high-priority push notification directly to your phone via Telegram.
- **Remote God Mode:** Execute commands via Telegram Inline Keyboards:
  - 🔴 **KILL SWITCH:** Instantly drop all non-VPN traffic at the kernel level.
  - 🔄 **FORCE HOP:** Command all active nodes to instantly migrate to new secure ports.

### 🌍 Kernel-Level Geo-Fencing (eBPF CIDR Drop)
Traditional iptables are slow. We use `BPF_LPM_TRIE` (Longest Prefix Match) data structures injected directly into the Linux Kernel network stack.
- **Nanosecond Annihilation:** Before a packet even reaches the operating system or AI engine, its source IP is verified against our Geo-Fencing map. Malicious ASNs or restricted CIDR blocks (e.g., state-level scanners) hit an immediate `XDP_DROP` in hardware/driver space. 

---

## ⚡ Quick Start

### Panel (master)

```bash
git clone https://github.com/mtgroup11/mtgroup-vpn.git
cd mtgroup-vpn

# Generates .env with fresh secrets (admin password, JWT key, DB key,
# stealth token), sets up the anti-lockout watchdog and AmneziaWG, and
# prints everything you need. Do NOT start from a copied .env.example:
# its placeholder values are public, and the panel refuses to boot with them.
sudo bash install.sh

docker compose up -d --build
```

Runtime state (SQLite DB, logs) lives in `./data`. The API listens on `:8443`
and answers only requests carrying the `X-Stealth-Token` from `.env`;
everything else gets a stock nginx 404. Set `TLS_CERT_PATH`/`TLS_KEY_PATH`
to serve it over HTTPS — without TLS the stealth token and admin tokens are
readable on the wire.

### VPN nodes

Add the node in the panel, then fetch its install command (it contains the
node's API key):

```bash
GET /api/nodes/<id>/agent-setup        # admin JWT + X-Stealth-Token
```

and run it on the node:

```bash
sudo MTGROUP_NODE_API_KEY='...' bash agent/install_agent.sh
```

The installer prints the agent's TLS certificate — paste it into the node's
`agent_cert_pem` so the panel pins it. With `NODE_USER_SYNC_ENABLED=true`
(default in new installs) the panel then keeps the node's Xray users in sync:
new users work within seconds; expired, over-quota and deleted users stop
working on the node.

| Service | Role |
|---------|------|
| **vpn-backend** | FastAPI panel API, node orchestration, subscriptions, SQLite. |
| **vpn-privileged-helper** | Root-owned allowlisted firewall helper (Unix socket). |
| **vpn-frontend** | Next.js dashboard, bound to `127.0.0.1:3000` (reach it via `ssh -L 3000:127.0.0.1:3000 <server>`). |

---

## 🕶️ Next.js Dashboard

The dashboard has **no login of its own yet** and is therefore bound to the
loopback interface only. It talks to the API server-side, so the stealth
token never reaches the browser; the dashboard endpoint additionally requires
an admin JWT. Several of its panels (Config Time Machine, Preset Advisor, DPI
toggles) are still visual placeholders.

---

## 🚧 Feature status

Implemented and tested: stealth gate, JWT admin/reseller API, subscriptions
(sing-box 1.12–1.14, Clash/mihomo, v2ray links, AmneziaWG), node agent with
pinned TLS, VLESS-Reality user provisioning, quota accounting (opt-in),
honeypot, SNI multiplexer (opt-in), Auto-CDN probing (opt-in).

Not implemented yet, despite older descriptions above: Telegram inline
"kill switch / force hop" commands (the shipped bot answers `/start` and
`/status` only), eBPF LPM-trie geo-fencing, and Hysteria2/TUIC server-side
user provisioning.

<br>

<div align="center">
  <i>"They can't censor what they can't see."</i>
</div>
