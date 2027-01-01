<div align="center">

<img src="docs/screenshots/hero-banner.jpg" alt="K-Connect Liquid Glass Hero Banner" width="100%" />

# K-Connect

**A free, open-source remote desktop app (like AnyDesk) — powered by your own server.**

[English](README.md) · [فارسی](README.fa.md) · [Server Setup Guide](deploy/SELF_HOSTING.md) · [راهنمای نصب سرور](deploy/SELF_HOSTING.fa.md) · [Disclaimer](DISCLAIMER.md)

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20Desktop%20%7C%20Linux%20Server-85CED1)
![Self-Hosted](https://img.shields.io/badge/server-Self--Hosted%20%2F%20No%20Central%20Server-2ea44f)

</div>

> **Legal Notice:** K-Connect is an independent open-source project released **"AS IS"** without warranty or liability. There is **no built-in public server** — you run your own server and are solely responsible for how you use it. Read [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE).

---

## What is K-Connect? (Simple Explanation)

**K-Connect** lets you see and control another Windows computer from afar — just like AnyDesk or TeamViewer — **for free, without ads, time limits, or accounts.**

The big difference is **privacy and ownership**:
- **On the same Wi-Fi / LAN?** It connects directly between your two computers — **no server needed at all.**
- **Over the internet?** Instead of relying on a company's server, you install the tiny K-Connect server on your own VPS, paste its invite link into the app, and connect directly.
- **Nobody can spy on you:** Even your own relay server only passes scrambled data back and forth — it cannot see your screen, keys, chats, or files.
- **You stay in charge:** The person being connected to decides live whether the guest can only watch, control mouse/keyboard, hear audio, copy/paste, transfer files, or browse full drives.

### How It Works in 3 Steps

1. **Open K-Connect** on both Windows PCs — each gets a 9-digit address.
2. *(Optional for internet)* **Run the server on your VPS** and paste its `kconnect://` invite link in the **Servers** tab.
3. **Enter the other PC's 9-digit address**, click **Connect**, and have them click **Accept**.

### What You Can Do With It

- **Smooth remote screen & control** (up to 60 FPS, adaptive up to native 1440p/4K on LAN) with mouse, keyboard, and system audio.
- **Two selectable UI templates:** Choose between **Floating Island** and **Porcelain Studio** in Settings, featuring 2-layer Liquid Glass session chrome and native Windows controls.
- **Instant reconnect on VPN or Wi-Fi switch:** Authenticated device takeover automatically replaces stale connections in under a second without "Device ID already active" lockouts.
- **Send and receive files** (resume interrupted transfers; full drive access is OFF by default and only enabled by the host).
- **Copy & paste clipboard**, **text chat**, **on-screen drawing (whiteboard)**, and **record sessions to MP4**.
- **Privacy screen** (blank the host monitor during unattended access) and **Wake-on-LAN**.
- **Bilingual & offline typography:** English (`Gsans` LTR) and Persian (`Vazirmatn` RTL) bundled offline with Light & Dark themes.

---

## Screenshots

| Template 1: Floating Island — EN (Dark) | Template 1: Floating Island — FA RTL (Dark) |
| :---: | :---: |
| ![Floating Island English Dark](docs/screenshots/floating-island-en-dark.png) | ![Floating Island Persian Dark](docs/screenshots/floating-island-fa-dark.png) |

| Template 1: Floating Island — EN (Light) | Template 1: Floating Island — FA RTL (Light) |
| :---: | :---: |
| ![Floating Island English Light](docs/screenshots/floating-island-en-light.png) | ![Floating Island Persian Light](docs/screenshots/floating-island-fa-light.png) |

| Template 2: Porcelain Studio — EN (Light) | Template 2: Porcelain Studio — FA RTL (Light) |
| :---: | :---: |
| ![Porcelain Studio English Light](docs/screenshots/porcelain-studio-en-light.png) | ![Porcelain Studio Persian Light](docs/screenshots/porcelain-studio-fa-light.png) |

| Template 2: Porcelain Studio — EN (Dark) | Liquid Glass Incoming Connection Modal |
| :---: | :---: |
| ![Porcelain Studio English Dark](docs/screenshots/porcelain-studio-en-dark.png) | ![Incoming Connection Modal](docs/screenshots/incoming-modal-en-dark.png) |

| Active Session Floating Pill Toolbar | Settings & Template Switcher (FA Dark) |
| :---: | :---: |
| ![Active Session Toolbar](docs/screenshots/session-toolbar-en-dark.png) | ![Settings and Template Switcher](docs/screenshots/settings-fa-dark.png) |

| LAN Discovery & Auto-Firewall | File Transfer (Dual-Pane) |
| :---: | :---: |
| ![K-Connect LAN Discovery](docs/screenshots/lan-fa-dark.png) | ![K-Connect File Transfer](docs/screenshots/files-fa-dark.png) |

---

## Self-Hosted Server Setup (Easy Guide)

> Full step-by-step guides: [deploy/SELF_HOSTING.md](deploy/SELF_HOSTING.md) (EN) · [deploy/SELF_HOSTING.fa.md](deploy/SELF_HOSTING.fa.md) (FA)

### 1. Open Ports on Your VPS

| Port | Protocol | Purpose | Exposure |
| :--- | :--- | :--- | :--- |
| `7443` | TCP | Signaling & encrypted blind relay | Public |
| `3478` | UDP | Helps both PCs connect directly over the internet (STUN-lite) | Public |
| `7445` | TCP | Local health check (`/healthz`) | `127.0.0.1` only |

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

Print your `kconnect://` invite link and QR code (replace `relay.example.com` with your domain or public IP):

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

### 4. Add the Server to K-Connect

1. Open **K-Connect** → **Servers** tab.
2. Paste your `kconnect://...` invite link (or scan the QR code / enter fields manually).
3. Click **Import Server** → **Test Connection** → **Set Active**.

### 5. Useful Server Commands

```bash
# Rotate the private access token if an invite link leaks (active sessions stay up)
kconnect-server rotate-token --host relay.example.com

# Switch access mode ("private" default or "open")
kconnect-server serve --mode open

# Check local health endpoint
curl -s http://127.0.0.1:7445/healthz
```

> **Important:** Back up `/var/lib/kconnect` (`cert.pem`, `key.pem`, `token.hash`, `invite.token`). Losing `cert.pem`/`key.pem` changes the server pin and requires sending a new invite link to clients.

---

## Building the Windows App from Source

**Requirements:** Windows 10/11, Rust (`>= 1.89.0`, MSVC), Node.js (`>= 20`), WebView2 Runtime.

```powershell
# 1. Build UI
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build

# 2. Build Windows EXE
cargo build --release -p kconnect-desktop
# Output: target\release\kconnect-desktop.exe
```

### Running Tests

```powershell
cargo test --workspace --lib
cargo test -p kconnect-proto --test adversarial_wire
```

---

## Technical Architecture & Security Details

> Full protocol and security specifications: [docs/PROTOCOL.md](docs/PROTOCOL.md) · [docs/SECURITY.md](docs/SECURITY.md)

### Defense-in-Depth Cryptography

- **Layer 1 (Client ↔ Server):** Post-Quantum TLS 1.3 (`X25519MLKEM768` where supported) with a 32-byte pinned SPKI hash (`BLAKE3(SPKI_DER)`).
- **Layer 2 (End-to-End Peer Session):**
  - Hybrid key exchange: `X25519 + ML-KEM-768`
  - Dual identity signatures: `Ed25519 + ML-DSA-65`
  - AEAD encryption: `ChaCha20-Poly1305` / `AES-256-GCM`
  - 30-digit out-of-band Safety Number (SAS) & TOFU key-change blocking
- **Zero-Knowledge Blind Relay:** Relays opaque Layer-2 ciphertext frames; the server never holds session keys.

### Transport Priority & Media Pipeline

1. **LAN Direct TCP (`7446`)** with signed UDP discovery beacons (`7444`, `Ed25519 + ML-DSA-65`).
2. **WAN Direct P2P QUIC** (`quinn` with BBR congestion control, 8 MiB / 16 MiB windows, UDP STUN-lite hole punching).
3. **Blind Relay Fallback (`7443/tcp`)** over PQ-TLS.

- **Capture:** DXGI Desktop Duplication with a latest-frame swap slot (`<= 1` frame capture-to-encode depth), `HighResTimer` waitable timing (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`), 3-buffer recycle pool, cached-DC/bitmap **GDI `BitBlt`** fallback for dual-GPU Optimus laptops, and instant static-desktop IDR re-encode on `RequestKeyframe`.
- **Video Pipeline & Color Fidelity:** Windows Media Foundation async GPU H.264 (`AMD AMF` / `NVIDIA NVENC` / `Intel QuickSync`) paced with `HighResTimer` (no 15.6 ms sleep quantization) + **OpenH264** (`ScreenContentRealTime`, `QpRange` tuned for crisp UI text), unified **ITU-R BT.601 limited-range** YUV signaling end-to-end, WebCodecs `VideoDecoder` (`prefer-hardware` → `no-preference` → `prefer-software`) with zero-copy WebGL2 `"KCYV"` fallback, AIMD bitrate/FPS/width adaptation (up to `2560` / `3840` on fast LAN/P2P, stepping down smoothly on constrained relay), single-sender QUIC queue pressure detection, and bounded `<= 16`-packet relay flushing.
- **Instant Authenticated VPN/Network Reconnect:** `CAP_AUTH_TAKEOVER` (`0x80`) Ed25519 challenge-response (`kconnect-takeover-v1`) eviction of stale connections for the same device identity, server TCP keepalives (`15s` idle / `5s` interval) + `45s` idle timeout, client `8s` Ping / `4s` Pong watchdog, `4s`/`5s` connect/TLS timeouts, and a `1.5s` IPv4 interface-change watcher.
- **Desktop UI & Accessibility:** Two persisted templates (**Floating Island** & **Porcelain Studio**), 2-layer Liquid Glass session chrome (Incoming Request Sheet + single-row Active Session Floating Pill Toolbar + `Ctrl+Alt+Shift+Esc` capture toast), native Windows window chrome, `prefers-reduced-transparency` / `prefers-reduced-motion` fallbacks, and offline-bundled `Gsans` + `Vazirmatn` `.woff2` fonts.
- **Audio:** Pure-Rust low-delay **Opus** (`rusty-opus`, `48 kHz` stereo, `64 kbps`) with backward-compatible PCM fallback.
- **Input Isolation:** Controller `WH_KEYBOARD_LL` hook on a dedicated `GetMessageW`/`WM_QUIT` pump thread with `Ctrl+Alt+Shift+Esc` safe escape chord.
- **File Transfer & Tunnels:** Channel 5 chunked transfers with per-chunk and full-file `BLAKE3` verification, `.part` resume, symlink/reparse rejection, reserved device name blocking, protected Windows system-path write blocking, and Channel 8 TCP tunneling with SSRF protection.

### Architecture Diagram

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

## License & Legal

Licensed under the **[Apache License, Version 2.0](LICENSE)**.  
Read **[DISCLAIMER.md](DISCLAIMER.md)**, **[SECURITY.md](SECURITY.md)**, **[CONTRIBUTING.md](CONTRIBUTING.md)**, and **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)**.

**Use only on devices and networks you own or have explicit permission to access. No warranty or liability is assumed by the authors.**
