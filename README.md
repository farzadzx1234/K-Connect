<div align="center">

# K-Connect

**Free, Open-Source, Self-Hosted Remote Desktop with Hybrid Post-Quantum Encryption**

[English](README.md) · [فارسی](README.fa.md) · [Server Setup Guide](deploy/SELF_HOSTING.md) · [راهنمای نصب سرور](deploy/SELF_HOSTING.fa.md) · [Disclaimer](DISCLAIMER.md)

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20Desktop%20%7C%20Linux%20Server-85CED1)
![Crypto](https://img.shields.io/badge/crypto-Hybrid%20PQC%20(ML--KEM--768%20%2B%20ML--DSA--65)-2ea44f)
![Relay](https://img.shields.io/badge/relay-Zero--Knowledge%20%2F%20Self--Hosted-143639)

</div>

> **Legal Notice / Disclaimer:** K-Connect is an independent open-source software project released **"AS IS"** without warranty or liability of any kind. It ships with **no default public server**. Operators and users are solely responsible for hosting their own servers and complying with all applicable laws. Read [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE) before use.

---

## Screenshots

| Home — English (Dark) | Home — Persian RTL (Dark) |
| :---: | :---: |
| ![K-Connect Home English Dark](docs/screenshots/home-en-dark.png) | ![K-Connect Home Persian Dark](docs/screenshots/home-fa-dark.png) |

| Home — Persian RTL (Light) | Settings & Auto-Firewall |
| :---: | :---: |
| ![K-Connect Home Persian Light](docs/screenshots/home-fa-light.png) | ![K-Connect Settings](docs/screenshots/settings-fa-dark.png) |

| File Transfer (Dual-Pane) | LAN Discovery |
| :---: | :---: |
| ![K-Connect File Transfer](docs/screenshots/files-fa-dark.png) | ![K-Connect LAN Discovery](docs/screenshots/lan-fa-dark.png) |

---

## Why K-Connect?

- **100% Self-Hosted & Zero Central Servers:** No hardcoded third-party servers, no accounts, no telemetry. Run `kconnect-server` on your own VPS and share your pinned `kconnect://` invite link or QR code.
- **Hybrid Post-Quantum Security (Defense-in-Depth):**
  - **Layer 1 (Server Transport):** PQ-TLS 1.3 (`X25519MLKEM768` where supported) with 32-byte pinned SPKI hash (`BLAKE3(SPKI_DER)`).
  - **Layer 2 (End-to-End Peer Session):** `X25519 + ML-KEM-768` key exchange, `Ed25519 + ML-DSA-65` dual identity signatures, `ChaCha20-Poly1305` / `AES-256-GCM` AEAD, 30-digit Safety Number (SAS), and TOFU key-change blocking.
  - **Zero-Knowledge Blind Relay:** When direct P2P cannot punch through NAT, the relay forwards encrypted frames without ever holding session keys.
- **Smart Transport Priority:**
  1. **LAN Direct TCP** (`7446`) with signed UDP discovery beacons (`7444`) — works offline with zero server.
  2. **WAN Direct P2P QUIC** (BBR congestion control, UDP STUN-lite hole punching).
  3. **Blind Relay Fallback** (`7443/tcp` over PQ-TLS).
- **High-Performance Media Engine:**
  - **GPU Hardware H.264** via Windows Media Foundation (`AMD AMF` / `NVIDIA NVENC` / `Intel QuickSync`) with automatic multi-adapter probing and transparent fallback to multi-slice **OpenH264**.
  - **DXGI Desktop Duplication** with high-resolution waitable timer (60 FPS pacing), zero-alloc buffer pool, and automatic **GDI `BitBlt`** fallback for dual-GPU laptops.
  - **Low-Latency Opus Audio** (`48 kHz` stereo, pure-Rust `rusty-opus` at `64 kbps`, ~24× smaller than raw PCM).
- **Full Remote Productivity Suite:**
  - Host-authoritative live permissions popover (view-only, mouse/keyboard, audio, clipboard, file transfer, full drive access, privacy curtain, TCP tunnel).
  - Controller-side OS keyboard hook (`WH_KEYBOARD_LL`) with safe escape chord **`Ctrl+Alt+Shift+Esc`**.
  - Resumable, BLAKE3-verified dual-pane **File Transfer** (strictly sandboxed to `shared_files` by default; optional host-controlled **Full Drive Access** with system-directory write protection).
  - Clipboard sync, encrypted chat, live whiteboard annotations, local MP4 session recording, TCP port tunneling (with SSRF blocking), Wake-on-LAN, Windows Firewall 1-click setup, and optional Windows SYSTEM elevation service.
- **Bilingual UI:** Pure **Persian (`fa`, RTL)** with bundled `Vazirmatn` font and **English (`en`, LTR)**, plus **Light / Dark** themes with Pantone Aqua Splash (`#85CED1`) accents.

---

## Architecture

```mermaid
flowchart LR
    A["Controller Desktop (Windows)"] -- "1. LAN Direct TCP :7446" --> B["Host Desktop (Windows)"]
    A -- "2. WAN P2P QUIC (BBR)" --> B
    A -. "PQ-TLS :7443 (Signaling / Blind Relay)" .-> S["Self-Hosted kconnect-server"]
    B -. "PQ-TLS :7443 (Signaling / Blind Relay)" .-> S
    A -. "UDP STUN-lite :3478" .-> S
    B -. "UDP STUN-lite :3478" .-> S
```

### Workspace Layout

| Path | Description |
| :--- | :--- |
| `crates/kconnect-proto` | Binary wire framing, invite URIs, permissions, path & SSRF validators |
| `crates/kconnect-crypto` | Hybrid PQC handshake (`X25519+ML-KEM-768`, `Ed25519+ML-DSA-65`), AEAD, DPAPI |
| `crates/kconnect-server` | Self-hosted PQ-TLS signaling server, STUN-lite UDP responder, blind relay CLI |
| `crates/kconnect-core` | Session engine, transports (`LAN`, `QUIC P2P`, `Relay`), file transfer, tunnels |
| `crates/kconnect-win-media` | DXGI/GDI capture, MF HW H.264 + OpenH264, WASAPI/Opus audio, `WH_KEYBOARD_LL` |
| `crates/kconnect-win-service` | Optional Windows SYSTEM service for UAC/secure-desktop support |
| `apps/desktop` | Tauri v2 + React/TypeScript desktop client |
| `deploy/` | `Dockerfile`, `docker-compose.yml`, `systemd` unit, EN/FA hosting guides |
| `docs/` | Protocol & security specs (`PROTOCOL.md`, `SECURITY.md`) and screenshots |

---

## Complete Self-Hosted Server Setup

> Detailed guides: [deploy/SELF_HOSTING.md](deploy/SELF_HOSTING.md) (EN) · [deploy/SELF_HOSTING.fa.md](deploy/SELF_HOSTING.fa.md) (FA)

### 1. Open Firewall Ports on Your VPS

| Port | Protocol | Purpose | Exposure |
| :--- | :--- | :--- | :--- |
| `7443` | TCP | PQ-TLS signaling & zero-knowledge blind relay | Public |
| `3478` | UDP | Stateless UDP STUN-lite reflexive address probe | Public |
| `7445` | TCP | HTTP `/healthz` metrics endpoint | `127.0.0.1` only |

```bash
sudo ufw allow 7443/tcp
sudo ufw allow 3478/udp
```

### 2. Option A — Docker Compose (Recommended)

```bash
git clone https://github.com/farzadzx1234/K-Connect.git
cd K-Connect
docker compose -f deploy/docker-compose.yml up -d --build
```

Print your `kconnect://` invite link and terminal QR code (replace `relay.example.com` with your domain or public IP):

```bash
docker compose -f deploy/docker-compose.yml exec kconnect-server \
  kconnect-server invite --host relay.example.com --name "My Relay"
```

### 3. Option B — Bare-Metal Linux + `systemd`

```bash
cargo build --release --locked -p kconnect-server
sudo install -m 0755 target/release/kconnect-server /usr/local/bin/kconnect-server

sudo useradd --system --home-dir /var/lib/kconnect --shell /usr/sbin/nologin kconnect
sudo mkdir -p /var/lib/kconnect /etc/kconnect
sudo chown kconnect:kconnect /var/lib/kconnect
sudo chmod 0700 /var/lib/kconnect

sudo cp deploy/kconnect-server.service /etc/systemd/system/kconnect-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now kconnect-server

sudo -u kconnect kconnect-server invite --host relay.example.com --name "My Relay"
```

### 4. Add the Server to the Windows Client

1. Open **K-Connect** → **Servers** tab.
2. Paste your generated `kconnect://...` invite URI (or scan the QR code / fill host, port, `spk`, and token manually).
3. Click **Import Server** → **Test Connection** → **Set Active**.

### 5. Useful Server Commands

```bash
# Rotate the private access token without dropping active peer sessions
kconnect-server rotate-token --host relay.example.com

# Switch access mode ("private" default or "open")
kconnect-server serve --mode open

# Check local health endpoint
curl -s http://127.0.0.1:7445/healthz
```

> **Back up `/var/lib/kconnect`** (`cert.pem`, `key.pem`, `token.hash`, `invite.token`). Losing `key.pem`/`cert.pem` changes the pinned `spk` hash and requires re-inviting clients.

---

## Building the Windows Desktop Client from Source

**Prerequisites:** Windows 10/11, Rust (`>= 1.89.0`, MSVC toolchain), Node.js (`>= 20`), WebView2 Runtime.

```powershell
# 1. Build frontend
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build

# 2. Build standalone release EXE
cargo build --release -p kconnect-desktop
# Output: target\release\kconnect-desktop.exe
```

### Running Tests

```powershell
cargo test --workspace --lib
cargo test -p kconnect-proto --test adversarial_wire
```

---

## License & Legal

Licensed under the **[Apache License, Version 2.0](LICENSE)**.  
Please read **[DISCLAIMER.md](DISCLAIMER.md)**, **[SECURITY.md](SECURITY.md)**, **[CONTRIBUTING.md](CONTRIBUTING.md)**, and **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)**.

**Use only on devices and networks you own or have explicit permission to access. No warranty or liability is assumed by the authors.**
