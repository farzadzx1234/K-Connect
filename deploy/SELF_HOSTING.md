# Self-Hosting `kconnect-server`

`kconnect-server` is a lightweight, zero-knowledge signaling, UDP STUN-lite, and encrypted blind relay server for K-Connect. It **never** holds Layer-2 session E2EE keys and **never** logs or inspects relayed ciphertext.

---

## 1. Network & Firewall Requirements

| Port | Protocol | Purpose | Exposure |
| :--- | :--- | :--- | :--- |
| `7443` | TCP | Post-Quantum TLS 1.3 (`X25519MLKEM768`) signaling & blind relay | Public |
| `3478` | UDP | Stateless UDP STUN-lite reflexive IP/port probe | Public |
| `7445` | TCP | Loopback HTTP `/healthz` metrics endpoint (`127.0.0.1` only) | Localhost only |

Configure `ufw` (or your cloud firewall):

```bash
sudo ufw allow 7443/tcp
sudo ufw allow 3478/udp
```

---

## 2. Option A: Docker Compose (Recommended)

From the repository root:

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

On first boot, `kconnect-server` automatically generates and persists inside the `kconnect_data` Docker volume (`/var/lib/kconnect`):
- `cert.pem` and `key.pem` (`0600` permissions) — TLS identity used to derive the 32-byte `spk` pin (`BLAKE3(SPKI_DER)`).
- `token.hash` and `invite.token` (`0600` permissions) — generated automatically when running in `private` mode (the default).

Print your `kconnect://` invite URI and terminal QR code (replace `relay.example.com` with your server's DNS name or public IP):

```bash
docker compose -f deploy/docker-compose.yml exec kconnect-server \
  kconnect-server invite --host relay.example.com --name "My Relay"
```

View logs / health:

```bash
docker compose -f deploy/docker-compose.yml logs -f
docker compose -f deploy/docker-compose.yml ps
```

---

## 3. Option B: Bare-Metal Linux + `systemd`

1. Build the release binary (requires Rust `>= 1.89.0`, `cmake`, and `pkg-config`):
   ```bash
   cargo build --release --locked -p kconnect-server
   sudo install -m 0755 target/release/kconnect-server /usr/local/bin/kconnect-server
   ```

2. Create the dedicated non-root service user and directories:
   ```bash
   sudo useradd --system --home-dir /var/lib/kconnect --shell /usr/sbin/nologin kconnect
   sudo mkdir -p /var/lib/kconnect /etc/kconnect
   sudo chown kconnect:kconnect /var/lib/kconnect
   sudo chmod 0700 /var/lib/kconnect
   ```

3. (Optional) Create `/etc/kconnect/server.toml`:
   ```toml
   listen_addr = "0.0.0.0:7443"
   udp_stun_addr = "0.0.0.0:3478"
   health_addr = "127.0.0.1:7445"
   data_dir = "/var/lib/kconnect"
   access_mode = "private" # or "open"
   public_host = "relay.example.com"
   server_name = "My Relay"
   max_conns_per_ip = 8
   ```

4. Install and start the hardened `systemd` service:
   ```bash
   sudo cp deploy/kconnect-server.service /etc/systemd/system/kconnect-server.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now kconnect-server
   sudo systemctl status kconnect-server
   ```

5. Generate the invite URI & QR code as the `kconnect` user:
   ```bash
   sudo -u kconnect kconnect-server invite --host relay.example.com
   ```

6. Verify local health endpoint:
   ```bash
   curl -s http://127.0.0.1:7445/healthz
   ```

---

## 4. Access Modes: `Private` vs `Open`

- **`private` (Default):** Clients must present the server's access token during `Register`. Recommended for personal, family, and team deployments.
- **`open`:** Any client knowing the `kconnect://` URI (`spk` pin) can register and use signaling/relay without an access token. Rate limits, per-IP connection limits, and PoP `DeviceId` anti-hijack protections remain active.

To switch modes:
- **TOML:** `access_mode = "open"` in `/etc/kconnect/server.toml`
- **Env:** `KCONNECT_ACCESS_MODE=open`
- **CLI:** `kconnect-server serve --mode open`

---

## 5. Rotating the Access Token

If an invite URI is leaked in `private` mode, rotate the access token immediately:

- **Docker:**
  ```bash
  docker compose -f deploy/docker-compose.yml exec kconnect-server \
    kconnect-server rotate-token --host relay.example.com
  ```
- **systemd:**
  ```bash
  sudo -u kconnect kconnect-server rotate-token --host relay.example.com
  ```

Running `serve` instances automatically reload `token.hash` within a few seconds without dropping active peer sessions.

---

## 6. Backups & Key Pin Continuity

Clients pin your server's SPKI hash (`spk = BLAKE3(SPKI_DER)`). If `cert.pem` / `key.pem` are lost and regenerated, existing clients will reject the new certificate as a potential MITM until re-invited.

Back up `/var/lib/kconnect` (or the `kconnect_data` Docker volume) securely:
- `cert.pem`
- `key.pem` (keep `0600` secret)
- `token.hash`
- `invite.token`
