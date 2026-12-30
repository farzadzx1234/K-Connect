# K-Connect Security Architecture & Threat Model (`SECURITY.md`)

---

## 1. Security Objectives & Trust Boundaries

K-Connect provides self-hosted remote desktop and productivity tunneling under a **zero-knowledge relay** trust model:

| Component | Trust Assumption | Secret Access |
| :--- | :--- | :--- |
| **Controller & Host Endpoints** | Trusted by their respective local operators; mutually authenticated via Hybrid PQC + TOFU/SAS | Hold own `DeviceIdentity` private keys (`Ed25519` + `ML-DSA-65`), ephemeral `X25519`/`ML-KEM-768` secrets, and Layer-2 `SessionCipher` keys |
| **Signaling & Relay Server (`kconnect-server`)** | **Untrusted for session confidentiality & integrity**; trusted only for availability, access-token gating, and `DeviceId` PoP registration | Holds ONLY its own TLS server private key (`spk` pin) and access token hash; **never** holds Layer-2 E2EE keys |
| **Network Path (WAN / LAN)** | Hostile active adversary (Dolev-Yao + harvest-now-decrypt-later quantum adversary) | Sees only PQ-TLS ciphertext (to server), QUIC/relay encrypted `SessionEncrypted` frames, or signed `LanDiscovery` beacons |

---

## 2. Cryptographic Primitives & Hybrid PQC Rationale

K-Connect uses **zero custom cryptography** and pairs every pre-1.0 post-quantum crate (`ml-kem 0.3.8`, `ml-dsa 0.1.3`) with a mature classical primitive so security holds as long as **either** primitive remains unbroken:

| Function | Hybrid / Classical Primitives | Crates |
| :--- | :--- | :--- |
| **Layer-1 Transport** | TLS 1.3 (`X25519MLKEM768` + SPKI `BLAKE3` pinning + TLS handshake sig verification) | `rustls 0.23.49` + `aws-lc-rs 1.20.0` |
| **Layer-2 Key Exchange** | `X25519` (all-zero non-contributory check) + `ML-KEM-768` | `x25519-dalek 3.0.0`, `ml-kem 0.3.8` |
| **Identity Signatures** | `Ed25519` + `ML-DSA-65` (both verified; rejection on either failure) | `ed25519-dalek 3.0.0`, `ml-dsa 0.1.3` |
| **KDF & Transcript Hashing** | `BLAKE3` transcript/fingerprint + `HKDF-SHA-384` (48-byte PRK rekey chain) | `blake3 1.8.9`, `hkdf 0.13.0`, `sha2` |
| **Session AEAD** | `AES-256-GCM` or `ChaCha20-Poly1305` with `[epoch \|\| counter]` nonce & AAD binding | `aes-gcm 0.11.1`, `chacha20poly1305 0.11.0` |
| **Unattended Password KDF** | `Argon2id` (`m=65536 KiB`, `t=3`, `p=1`) + keyed `BLAKE3` challenge-response | `argon2 0.6.0`, `blake3 1.8.9`, `subtle 2.6` |
| **Memory & RNG Hygiene** | `ZeroizeOnDrop` on all secret structs; OS CSPRNG via `getrandom::SysRng` | `zeroize 1.9.2`, `rand_core 0.10.1`, `getrandom 0.4` |

---

## 3. Anti-MITM Model: SPK Pinning, TOFU & Safety Number (SAS)

### 3.1 Layer-1 Server Pinning (`spk`)
1. Every server URI (`kconnect://`) embeds `spk = BLAKE3(SPKI_DER)` (32 bytes).
2. The client's custom `ServerCertVerifier` checks **both**:
   - Constant-time equality of `BLAKE3(end_entity_spki_der)` against `spk` (without trusting system CA roots).
   - Valid TLS 1.2/1.3 handshake signature over the transcript via `aws-lc-rs`, proving possession of the private key matching `spk`.

### 3.2 Layer-2 Peer Trust: TOFU + Key-Change Hard Block + SAS
1. A 9-digit `DeviceId` (`XXX XXX XXX`) is only a human-readable lookup key (~30 bits); cryptographic identity is the full 32-byte `identity_fp` = `BLAKE3("kconnect-devid-v1" || ed25519_pk || mldsa65_pk)`.
2. On first connection (`TofuStatus::FirstSeen`), users verify the **6-group 5-digit Safety Number (`SAS`)** bound via `HKDF-SHA-384` to the handshake `prk` and both `identity_fp` values.
3. For saved/trusted peers, if `identity_fp` ever changes (`TofuStatus::KeyChanged`), the client **hard-blocks** automatic trust and unattended access and displays a MITM Key-Change Alert modal requiring explicit out-of-band re-verification.

---

## 4. Unattended Access & Brute-Force Resistance

- **Zero Plaintext Password on Wire or Disk:**
  - Host stores `(salt[16], argon2id_derived_key[32])` inside an OS-protected keystore (`DpapiKeyStore` with `LocalMachine` scope for the SYSTEM service / `CurrentUser` for interactive profile, or `EncryptedFileKeyStore` on non-Windows).
  - During handshake, Host sends `(salt, challenge[32])` in `ServerHello`; Controller returns `BLAKE3::keyed_hash(&argon2id_derived_key, &(challenge || transcript_hash))` in `SessionFinish`.
  - Host compares proofs in constant time (`subtle::ConstantTimeEq`).
- **Dual-Key Exponential Lockout (`AuthRateLimiter`):**
  - Failed attempts are tracked per `identity_fp` **and** per peer `IpAddr` (with bounded table capacity of 4096 entries to prevent memory exhaustion).
  - After 5 failed attempts, lockout engages at 60 seconds and doubles per failure up to 15 minutes (900 seconds).

---

## 5. Channel & Protocol Hardening

1. **Pre-Allocation Wire Limits:** `ServerSignaling` / `LanDiscovery` <= 64 KiB, `SessionHandshake` <= 256 KiB, `RelayEnvelope` / `SessionEncrypted` <= 8 MiB. Lengths are validated against both the hard cap and remaining buffer bytes prior to allocation.
2. **Replay & Forgery Protection:** `SessionCipher` checks `ReplayWindow` (`Option<u64>` + 64-bit sliding bitmap, accepting `seq == 0`), verifies the AEAD tag **before** mutating replay state (preventing forged-packet bitmap poisoning), and enforces a bounded grace window (`<= 256 frames` / `<= 5s`) on `epoch - 1` before zeroizing superseded keys.
3. **File Transfer Confinement (`Channel 5`):** `validate_confined_relative_path` rejects `..`, null bytes, `:` (drive letters & Windows Alternate Data Streams), absolute paths, trailing dots/spaces, control bytes, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), plus host symlink/junction escape checks and per-chunk + full-file `BLAKE3` verification.
4. **TCP Tunnel SSRF Protection (`Channel 8`):** `is_blocked_tunnel_target` blocks loopback (`127.0.0.0/8`, `::1`, `localhost`), link-local (`169.254.0.0/16`, `fe80::/10`), private RFC1918/ULA ranges, CGNAT, unspecified/multicast, IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) by default.
5. **Registration Anti-Hijack:** `kconnect-server` enforces dual `Ed25519 + ML-DSA-65` PoP signatures bound to `server_spk` + `timestamp_ms` (`<= 300s` skew) and a first-owner lock on active `DeviceId`s.

---

## 6. Residual Risks & Operational Guidance

1. **Pre-1.0 PQC Crates (`ml-kem 0.3.8`, `ml-dsa 0.1.3`):** Mitigated by mandatory hybrid composition with `X25519` and `Ed25519`; side-channel hardening of lattice arithmetic depends on upstream RustCrypto crates and should be re-audited upon 1.0 releases.
2. **Endpoint Compromise / Local Malware:** If an attacker already has SYSTEM/Administrator privileges on a host endpoint, they can access memory or DPAPI `LocalMachine` secrets directly. Keep OS patched and restrict administrative accounts.
3. **Unattended Password Strength:** While Argon2id (`64 MiB, t=3`) + exponential lockout raise online/offline brute-force costs, weak passwords remain guessable if an attacker extracts DPAPI blobs offline. Enforce high-entropy unattended passphrases.
4. **Server Metadata Visibility:** Even under zero-knowledge blind relay, `kconnect-server` necessarily observes peer IP addresses, `DeviceId`s, connection timings, and ciphertext byte volumes during relayed sessions. Self-host `kconnect-server` on trusted infrastructure in Private mode (`token` required).
