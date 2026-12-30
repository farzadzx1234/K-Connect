# K-Connect Wire Protocol (`PROTOCOL.md`)

> **Version:** `0x01`
> **Scope:** Authoritative binary wire specification for `kconnect-proto`, `kconnect-crypto`, `kconnect-server`, `kconnect-core`, and future Android/cross-platform clients.

---

## 1. Design Goals

1. **Zero-Knowledge Relay:** Signaling and blind relay servers (`kconnect-server`) route opaque `RelayEnvelope` payloads using `session_id` without ever possessing Layer-2 E2EE session keys.
2. **Pre-Allocation Bounds:** Every wire frame starts with a fixed 8-byte big-endian header whose length is validated against hard per-kind limits before any heap allocation occurs.
3. **Hybrid Post-Quantum Security:** Transport (Layer 1) uses `rustls` + `aws-lc-rs` (`X25519MLKEM768`) with SPK-pinned verification; End-to-End Session (Layer 2) uses `X25519 + ML-KEM-768` for key exchange and `Ed25519 + ML-DSA-65` for identity authentication.
4. **Transport Agnosticism:** Identical Layer-2 `SessionHandshake` and `SessionEncrypted` frames travel over LAN Direct TCP/QUIC, WAN P2P QUIC (`quinn`), or `RelayEnvelope` fallback.

---

## 2. Invite URI & QR Payload (`kconnect://`)

```text
kconnect://<host>:<port>?spk=<spk_b64u>[&token=<token_b64u>][&mode=<private|open>][&name=<url_encoded_label>]
```

- `host`: DNS hostname, IPv4 literal, or bracketed IPv6 literal (`[::1]`).
- `port`: `u16` (`1..=65535`, defaults to `7443`; port `0` is rejected).
- `spk`: Required 32-byte server public key pin, encoded as unpadded base64url: `base64url_nopad(BLAKE3(server_x509_spki_der))`.
- `token`: Optional access token (required by private-mode servers).
- `mode`: `private` or `open` (defaults to `private` when `token` is present, otherwise `open`).
- `name`: Optional display label (max 128 bytes).
- **Maximum URI length:** `2048` bytes. Userinfo (`user@host`) and URL fragments (`#...`) are rejected.

Clients **MUST** ship with zero hardcoded default public relay servers; users add servers via `kconnect://` URI, QR scan, or manual entry.

---

## 3. 8-Byte Big-Endian Binary Wire Framing

All stream transports (`TCP/TLS`, `QUIC` streams) frame payloads with an 8-byte big-endian header:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Magic (0x4B, 0x43 = "KC") | Version (0x01)|  FrameKind    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Payload Length (u32 BE)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Payload Bytes [0..Length]             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| `FrameKind` | Value | Hard Max Payload Limit | Description |
| :--- | :--- | :--- | :--- |
| `ServerSignaling` | `0x01` | `64 KiB` (`65,536 B`) | Layer-1 control, registration, keepalive, rendezvous |
| `RelayEnvelope` | `0x02` | `8 MiB` (`8,388,608 B`) | Layer-1 blind relay wrapper (`session_id` + opaque ciphertext) |
| `SessionHandshake` | `0x10` | `256 KiB` (`262,144 B`) | Layer-2 `ClientHello`, `ServerHello`, `SessionFinish` |
| `SessionEncrypted` | `0x11` | `8 MiB` (`8,388,608 B`) | Layer-2 AEAD frame (`epoch`, `counter`, `channel_id`, `ciphertext_and_tag`) |
| `LanDiscovery` | `0x20` | `64 KiB` (`65,536 B`) | Signed UDP local discovery beacon (port `7444`) |

Unknown magic, unsupported version, unknown `FrameKind`, or `Payload Length > limit` causes immediate rejection prior to buffer allocation.

---

## 4. Layer 1: Signaling, STUN-lite & Blind Relay

### 4.1 Device Identity & `Register` Anti-Hijack Proof-of-Possession
Each endpoint generates a long-term Hybrid PQC identity (`Ed25519` + `ML-DSA-65`).
- Canonical fingerprint: `identity_fp = BLAKE3("kconnect-devid-v1" || ed25519_pk[32] || mldsa65_pk[1952])` (32 bytes).
- 9-digit display ID: `device_id = u64::from_be_bytes(identity_fp[0..8]) % 1_000_000_000` (`XXX XXX XXX`).
- `Register` carries both public keys, `timestamp_ms`, and dual signatures `(reg_sig_ed25519, reg_sig_mldsa65)` over:
  `"kconnect-reg-v1" || server_spk[32] || device_id_be[4] || timestamp_ms_be[8]`.
- The server verifies `identity_fp` -> `device_id` consistency, timestamp skew (`<= 300s`), and **both** signatures before locking `device_id` (first-owner lock prevents ID hijacking).

### 4.2 `ServerSignalingMsg` Variants
1. `Register`: Client registration & dual PoP signatures.
2. `RegisterAck`: Acceptance status, observed TCP peer address, UDP STUN-lite port.
3. `Ping` / `Pong`: Keepalive & RTT measurement.
4. `ConnectRequest`: Initiator rendezvous request with `target_device_id`, 16-byte `session_id`, and reflexive UDP candidates.
5. `IncomingConnect`: Forwarded to target host with `from_device_id`, `session_id`, candidates, `force_relay`.
6. `ConnectAccept` / `ConnectReject`: Host rendezvous response.
7. `PeerOffline`: Returned when `target_device_id` is not registered.

### 4.3 Stateless UDP STUN-lite (`3478`) & LAN Beacon (`7444`)
- `UdpProbeReq` (36 bytes): `magic = "KCP1"`, `nonce[16]`, `client_device_id[16]`.
- `UdpProbeResp`: `magic = "KCR1"`, `nonce[16]`, binary-encoded IPv4/IPv6 `SocketAddr`.
- `LanDiscoveryBeacon`: Signed by `DeviceIdentity` (`Ed25519` + `ML-DSA-65`) over `"kconnect-lan-v1" || body` on UDP `7444`.

### 4.4 `RelayEnvelope`
`RelayEnvelope` consists of `session_id[16] || len_u32_be || opaque_ciphertext`. The server checks sender membership in `session_id` and forwards bytes verbatim under a bounded 16 MiB per-direction queue.

---

## 5. Layer 2: Hybrid PQC Handshake & Key Schedule

### 5.1 Handshake Flow
1. **`ClientHello` (Initiator -> Responder):**
   - Contains `session_id[16]`, `target_device_id`, ephemeral `X25519` PK (`32 B`), ephemeral `ML-KEM-768` EK (`1184 B`), long-term `Ed25519` PK (`32 B`), long-term `ML-DSA-65` PK (`1952 B`), `client_nonce[32]`, and `supported_ciphers`.
   - Dual-signed `(Ed25519, ML-DSA-65)` over `BLAKE3("kconnect-ch-v1" || session_id || target_device_id_be[4] || ClientHello_body)`.
2. **`ServerHello` (Responder -> Initiator):**
   - Contains ephemeral `X25519` PK (`32 B`), `ML-KEM-768` ciphertext (`1088 B`), long-term `Ed25519` PK (`32 B`), long-term `ML-DSA-65` PK (`1952 B`), `server_nonce[32]`, `chosen_cipher` (`Aes256Gcm` | `ChaCha20Poly1305`), and optional `unattended_salt_and_challenge ([u8; 16], [u8; 32])`.
   - Dual-signed `(Ed25519, ML-DSA-65)` over `BLAKE3("kconnect-sh-v1" || ClientHello_bytes || ServerHello_body)`.
3. **`SessionFinish` (Initiator -> Responder):**
   - Carries optional `unattended_proof: [u8; 32]` = `BLAKE3::keyed_hash(&argon2id_derived_key, &(challenge || transcript_hash))`, where `argon2id_derived_key` uses Argon2id (`m=65536 KiB, t=3, p=1, 32 B output`).

### 5.2 Key Derivation (`HKDF-SHA-384`)
- `transcript_hash = BLAKE3("kconnect-hs-v1" || ClientHello_bytes || ServerHello_body_bytes)`
- `prk = HKDF-SHA-384::extract(salt = transcript_hash, ikm = ss_x25519 || ss_mlkem || client_nonce || server_nonce)`
  - X25519 shared secret MUST pass `!is_identity()` (non-contributory all-zero check).
- Epoch 0 directional keys (`epoch = 0u32`):
  - `c2s_key[0] = HKDF-SHA-384::expand(prk, "kconnect-c2s-epoch-v1" || 0u32.to_be_bytes(), 32)`
  - `s2c_key[0] = HKDF-SHA-384::expand(prk, "kconnect-s2c-epoch-v1" || 0u32.to_be_bytes(), 32)`
  - `rekey_secret[0] = HKDF-SHA-384::expand(prk, "kconnect-rekey-chain-v1" || 0u32.to_be_bytes(), 48)` (48 B matches SHA-384 `HashLen` per RFC 5869 §2.3)
  - `sas_bytes = HKDF-SHA-384::expand(prk, "kconnect-sas-v1" || client_fp || server_fp, 24)` -> formatted as 6 groups of 5 decimal digits (`XXXXX XXXXX XXXXX XXXXX XXXXX XXXXX`).

### 5.3 AEAD Framing, Replay Window & Synchronized Rekeying
Inside `SessionEncrypted`:
- Wire body: `epoch (u32 BE) || counter (u64 BE) || channel_id (u16 BE) || len (u32 BE) || ciphertext_and_tag`.
- **12-byte Nonce:** `[epoch (4B BE) || counter (8B BE)]`.
- **15-byte AAD:** `[0x11 || epoch (4B BE) || counter (8B BE) || channel_id (2B BE)]`.
- **Replay Window:** Initialized per epoch with `highest_seq = None`, `bitmap = 0` (accepts `seq == 0` cleanly, tracks a 64-frame sliding window, and commits `seq` **only after** AEAD tag verification succeeds).
- **Synchronized Rekeying:** Triggered at `counter >= 1,048,576`, `bytes >= 512 MiB`, or `age >= 900s`.
  - Advances `rekey_secret[next]` (`48 B`), `c2s_key[next]` (`32 B`), `s2c_key[next]` (`32 B`) via `HKDF-SHA-384` from `rekey_secret[epoch]`, resetting `counter = 0`.
  - Negotiated via Channel 0 `RekeyNotice { next_epoch }` / `RekeyAck { epoch }`.
  - Receiver retains `epoch - 1` RX key in a bounded grace window (`max 256 frames` or `5s`) before zeroizing and evicting it.

---

## 6. Multiplexed Session Channels (`0..=9`)

All traffic on Channels `1..=9` MUST be dropped until `PermissionGrant` on Channel `0` has completed.

| Channel | Name | Key Messages |
| :--- | :--- | :--- |
| `0` | `Control` | `PermissionRequest`, `PermissionGrant`, `PermissionReject`, `MonitorList`, `SelectMonitor`, `QualityHint`, `PrivacyModeToggle`, `ElevationStatus`, `RekeyNotice`, `RekeyAck`, `Ping`/`Pong`, `Disconnect` |
| `1` | `Video` | `VideoFrame` (H.264), `RequestKeyframe` |
| `2` | `Audio` | `AudioFrame` (`PcmF32Le` / `PcmI16Le`) |
| `3` | `Input` | `MouseMove`, `MouseButton`, `MouseWheel`, `KeyEvent`, `ReleaseAllKeys` |
| `4` | `Clipboard` | `ClipboardText`, `ClipboardImage`, `ClipboardFileList` |
| `5` | `FileTransfer` | `DirListReq`/`Resp`, `FileOffer`, `FileResumeReq`, `FileChunk` (per-chunk BLAKE3), `FileAck`, `FileCancel` |
| `6` | `Chat` | `ChatMessage` |
| `7` | `Whiteboard` | `StrokeStart`, `StrokePoint`, `StrokeEnd`, `ClearBoard`, `UndoStroke` |
| `8` | `TcpTunnel` | `TunnelOpen`, `TunnelOpenAck`, `TunnelData`, `TunnelClose` |
| `9` | `WakeOnLan` | `WolRelayReq`, `WolRelayResp` |
