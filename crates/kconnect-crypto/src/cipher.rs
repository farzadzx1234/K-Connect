use std::time::{Duration, Instant};

use aes_gcm::{
    Aes256Gcm, Nonce as AesNonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use kconnect_proto::{ChannelId, CipherSuite, EncryptedFrameBody};

use crate::error::CryptoError;
use crate::handshake::{HandshakeOutcome, REKEY_SECRET_BYTES};

type DirectionalKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Sender counter rekey threshold (1,048,576 frames).
pub const REKEY_MAX_FRAMES: u64 = 1_048_576;

/// Sender byte volume rekey threshold (512 MiB).
pub const REKEY_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Sender time rekey threshold (900 seconds = 15 minutes).
pub const REKEY_MAX_AGE: Duration = Duration::from_secs(900);

/// Bounded RX grace-window limits for `epoch - 1` during synchronized rekeying.
pub const GRACE_MAX_FRAMES: u16 = 256;
pub const GRACE_MAX_DURATION: Duration = Duration::from_secs(5);

/// Peer role determining directional TX/RX key assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Initiator,
    Responder,
}

/// 64-frame sliding replay window initialized cleanly at `None` so `seq == 0` is accepted.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    highest_seq: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_seq: None,
            bitmap: 0,
        }
    }

    /// Check whether `seq` would be accepted without mutating state.
    pub fn check(&self, epoch: u32, seq: u64) -> Result<(), CryptoError> {
        let Some(highest) = self.highest_seq else {
            return Ok(());
        };
        if seq > highest {
            return Ok(());
        }
        let diff = highest - seq;
        if diff >= 64 {
            return Err(CryptoError::ReplayRejected {
                epoch,
                counter: seq,
            });
        }
        if (self.bitmap & (1u64 << diff)) != 0 {
            return Err(CryptoError::ReplayRejected {
                epoch,
                counter: seq,
            });
        }
        Ok(())
    }

    /// Commit `seq` after AEAD tag verification succeeds.
    pub fn mark_accepted(&mut self, seq: u64) {
        match self.highest_seq {
            None => {
                self.highest_seq = Some(seq);
                self.bitmap = 1;
            }
            Some(highest) if seq > highest => {
                let shift = seq - highest;
                if shift >= 64 {
                    self.bitmap = 1;
                } else {
                    self.bitmap = (self.bitmap << shift) | 1;
                }
                self.highest_seq = Some(seq);
            }
            Some(highest) => {
                let diff = highest - seq;
                if diff < 64 {
                    self.bitmap |= 1u64 << diff;
                }
            }
        }
    }
}

const NUM_CHANNELS: usize = 10;

struct EpochRxState {
    epoch: u32,
    key: Zeroizing<[u8; 32]>,
    replay: [ReplayWindow; NUM_CHANNELS],
}

impl EpochRxState {
    fn new(epoch: u32, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            epoch,
            key,
            replay: [const { ReplayWindow::new() }; NUM_CHANNELS],
        }
    }

    #[inline]
    fn replay_for(&self, channel_id: ChannelId) -> Result<&ReplayWindow, CryptoError> {
        self.replay
            .get(usize::from(channel_id.as_u16()))
            .ok_or(CryptoError::DecryptFailed)
    }

    #[inline]
    fn replay_for_mut(&mut self, channel_id: ChannelId) -> Result<&mut ReplayWindow, CryptoError> {
        self.replay
            .get_mut(usize::from(channel_id.as_u16()))
            .ok_or(CryptoError::DecryptFailed)
    }
}

impl Drop for EpochRxState {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ZeroizeOnDrop for EpochRxState {}

struct GraceRxState {
    state: EpochRxState,
    frames_remaining: u16,
    expires_at: Instant,
}

impl ZeroizeOnDrop for GraceRxState {}

/// Stateful Layer-2 bidirectional AEAD session cipher with replay protection and
/// deterministic synchronized epoch rekeying.
pub struct SessionCipher {
    role: SessionRole,
    suite: CipherSuite,
    tx_epoch: u32,
    tx_counter: u64,
    tx_bytes: u64,
    tx_epoch_started_at: Instant,
    tx_key: Zeroizing<[u8; 32]>,
    rx_active: EpochRxState,
    rx_pending: Option<EpochRxState>,
    rx_grace: Option<GraceRxState>,
    rekey_secret: Zeroizing<[u8; REKEY_SECRET_BYTES]>,
    rekey_chain_epoch: u32,
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rekey_secret.zeroize();
    }
}

impl ZeroizeOnDrop for SessionCipher {}

impl SessionCipher {
    /// Construct a `SessionCipher` at Epoch 0 from a completed `HandshakeOutcome`.
    #[must_use]
    pub fn from_handshake(outcome: &HandshakeOutcome) -> Self {
        let role = if outcome.is_initiator {
            SessionRole::Initiator
        } else {
            SessionRole::Responder
        };
        let (tx_key, rx_key) = match role {
            SessionRole::Initiator => (outcome.c2s_key.clone(), outcome.s2c_key.clone()),
            SessionRole::Responder => (outcome.s2c_key.clone(), outcome.c2s_key.clone()),
        };
        Self {
            role,
            suite: outcome.cipher_suite,
            tx_epoch: 0,
            tx_counter: 0,
            tx_bytes: 0,
            tx_epoch_started_at: Instant::now(),
            tx_key,
            rx_active: EpochRxState::new(0, rx_key),
            rx_pending: None,
            rx_grace: None,
            rekey_secret: outcome.rekey_secret.clone(),
            rekey_chain_epoch: 0,
        }
    }

    #[must_use]
    pub const fn tx_epoch(&self) -> u32 {
        self.tx_epoch
    }

    #[must_use]
    pub const fn tx_counter(&self) -> u64 {
        self.tx_counter
    }

    #[must_use]
    pub const fn rx_epoch(&self) -> u32 {
        self.rx_active.epoch
    }

    #[must_use]
    pub const fn has_active_grace(&self) -> bool {
        self.rx_grace.is_some()
    }

    /// Check whether a rekey should be initiated based on frame count, byte volume, or age.
    #[must_use]
    pub fn needs_rekey(&self) -> bool {
        self.tx_counter >= REKEY_MAX_FRAMES
            || self.tx_bytes >= REKEY_MAX_BYTES
            || self.tx_epoch_started_at.elapsed() >= REKEY_MAX_AGE
    }

    /// Build the deterministic 12-byte nonce `[epoch(4B BE) || counter(8B BE)]`.
    #[must_use]
    pub fn build_nonce(epoch: u32, counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&epoch.to_be_bytes());
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    /// Build the 15-byte AAD `[0x11 || epoch(4B BE) || counter(8B BE) || channel_id(2B BE)]`.
    #[must_use]
    pub fn build_aad(epoch: u32, counter: u64, channel_id: ChannelId) -> [u8; 15] {
        let mut aad = [0u8; 15];
        aad[0] = 0x11;
        aad[1..5].copy_from_slice(&epoch.to_be_bytes());
        aad[5..13].copy_from_slice(&counter.to_be_bytes());
        aad[13..15].copy_from_slice(&channel_id.as_u16().to_be_bytes());
        aad
    }

    /// Encrypt `plaintext` for `channel_id` using the current TX epoch & monotonic counter.
    pub fn encrypt(
        &mut self,
        channel_id: ChannelId,
        plaintext: &[u8],
    ) -> Result<EncryptedFrameBody, CryptoError> {
        if self.tx_counter == u64::MAX {
            return Err(CryptoError::CounterExhausted);
        }
        let epoch = self.tx_epoch;
        let counter = self.tx_counter;
        let nonce = Self::build_nonce(epoch, counter);
        let aad = Self::build_aad(epoch, counter, channel_id);
        let ciphertext_and_tag = aead_encrypt(self.suite, &self.tx_key, &nonce, &aad, plaintext)?;

        self.tx_counter += 1;
        self.tx_bytes = self.tx_bytes.saturating_add(plaintext.len() as u64);

        Ok(EncryptedFrameBody {
            epoch,
            counter,
            channel_id,
            ciphertext_and_tag,
        })
    }

    /// Decrypt and authenticate a received `EncryptedFrameBody`.
    ///
    /// Enforces replay protection across the active RX epoch and any bounded `epoch - 1`
    /// grace window, updating replay state ONLY after AEAD verification succeeds.
    pub fn decrypt(&mut self, body: &EncryptedFrameBody) -> Result<Vec<u8>, CryptoError> {
        self.decrypt_at(body, Instant::now())
    }

    /// Time-parameterized decrypt for deterministic grace-window testing.
    pub fn decrypt_at(
        &mut self,
        body: &EncryptedFrameBody,
        now: Instant,
    ) -> Result<Vec<u8>, CryptoError> {
        self.expire_grace_if_needed(now);

        let nonce = Self::build_nonce(body.epoch, body.counter);
        let aad = Self::build_aad(body.epoch, body.counter, body.channel_id);

        if body.epoch == self.rx_active.epoch {
            self.rx_active
                .replay_for(body.channel_id)?
                .check(body.epoch, body.counter)?;
            let pt = aead_decrypt(
                self.suite,
                &self.rx_active.key,
                &nonce,
                &aad,
                &body.ciphertext_and_tag,
            )?;
            self.rx_active
                .replay_for_mut(body.channel_id)?
                .mark_accepted(body.counter);
            return Ok(pt);
        }

        if let Some(pending) = self.rx_pending.as_mut()
            && body.epoch == pending.epoch
        {
            pending
                .replay_for(body.channel_id)?
                .check(body.epoch, body.counter)?;
            let pt = aead_decrypt(
                self.suite,
                &pending.key,
                &nonce,
                &aad,
                &body.ciphertext_and_tag,
            )?;
            pending
                .replay_for_mut(body.channel_id)?
                .mark_accepted(body.counter);
            if let Some(promoted) = self.rx_pending.take() {
                let prev_rx = core::mem::replace(&mut self.rx_active, promoted);
                self.rx_grace = Some(GraceRxState {
                    state: prev_rx,
                    frames_remaining: GRACE_MAX_FRAMES,
                    expires_at: now + GRACE_MAX_DURATION,
                });
            }
            return Ok(pt);
        }

        if let Some(grace) = self.rx_grace.as_mut()
            && body.epoch == grace.state.epoch
        {
            grace
                .state
                .replay_for(body.channel_id)?
                .check(body.epoch, body.counter)?;
            let pt = aead_decrypt(
                self.suite,
                &grace.state.key,
                &nonce,
                &aad,
                &body.ciphertext_and_tag,
            )?;
            grace
                .state
                .replay_for_mut(body.channel_id)?
                .mark_accepted(body.counter);
            grace.frames_remaining = grace.frames_remaining.saturating_sub(1);
            if grace.frames_remaining == 0 {
                self.rx_grace = None;
            }
            return Ok(pt);
        }

        Err(CryptoError::EpochOutOfWindow { epoch: body.epoch })
    }

    /// Evict and zeroize the `epoch - 1` grace window if its time or frame budget expired.
    pub fn expire_grace_if_needed(&mut self, now: Instant) {
        if let Some(grace) = &self.rx_grace
            && (grace.frames_remaining == 0 || now >= grace.expires_at)
        {
            self.rx_grace = None;
        }
    }

    /// Initiate synchronized rekeying on the sender side:
    /// advances TX to `next_epoch = tx_epoch + 1` with `tx_counter = 0` and zeroizes the old TX key.
    /// Caller sends `SessionMessage::RekeyNotice { next_epoch }` on Channel 0 (encrypted under
    /// the new or prior key before switching? Wait: peer switches upon receiving `RekeyNotice`,
    /// so caller sends `RekeyNotice` BEFORE calling `initiate_rekey`, or receives `RekeyNotice`
    /// under `epoch` and then switches!).
    ///
    /// Specifically:
    /// 1. Initiator encrypts & sends `RekeyNotice { next_epoch: current + 1 }` under `epoch`.
    /// 2. Initiator calls `switch_tx_epoch(next_epoch)` (`counter = 0`, old TX key zeroized).
    /// 3. Responder receives `RekeyNotice { next_epoch }`, calls `accept_rekey_notice(next_epoch)`
    ///    (moves old RX to bounded grace window, installs `next_epoch` RX & TX with `counter = 0`),
    ///    and sends `RekeyAck { epoch: next_epoch }`.
    /// 4. Initiator receives `RekeyAck { epoch: next_epoch }` (or first `next_epoch` frame) and
    ///    calls `accept_rekey_ack(epoch)` to move its RX to `next_epoch` + grace window.
    pub fn switch_tx_epoch(&mut self, next_epoch: u32) -> Result<(), CryptoError> {
        let expected = self
            .tx_epoch
            .checked_add(1)
            .ok_or(CryptoError::InvalidRekeyEpoch)?;
        if next_epoch != expected {
            return Err(CryptoError::InvalidRekeyEpoch);
        }
        let (tx_new, rx_new) = self.ensure_chain_epoch_keys(next_epoch)?;
        self.tx_key = tx_new;
        self.tx_epoch = next_epoch;
        self.tx_counter = 0;
        self.tx_bytes = 0;
        self.tx_epoch_started_at = Instant::now();
        if self.rx_active.epoch < next_epoch {
            self.rx_pending = Some(EpochRxState::new(next_epoch, rx_new));
        }
        Ok(())
    }

    /// Responder transitions RX (with bounded grace window for `epoch - 1`) and TX to `next_epoch`.
    pub fn accept_rekey_notice(&mut self, next_epoch: u32) -> Result<(), CryptoError> {
        self.accept_rekey_notice_at(next_epoch, Instant::now())
    }

    /// Time-parameterized `accept_rekey_notice` for deterministic testing.
    pub fn accept_rekey_notice_at(
        &mut self,
        next_epoch: u32,
        now: Instant,
    ) -> Result<(), CryptoError> {
        let expected_rx = self
            .rx_active
            .epoch
            .checked_add(1)
            .ok_or(CryptoError::InvalidRekeyEpoch)?;
        if next_epoch != expected_rx {
            return Err(CryptoError::InvalidRekeyEpoch);
        }
        let (tx_new, rx_new) = self.ensure_chain_epoch_keys(next_epoch)?;
        self.rx_pending = None;

        // Move active RX into bounded grace window; any older grace state is dropped & zeroized.
        let prev_rx = core::mem::replace(
            &mut self.rx_active,
            EpochRxState::new(next_epoch, rx_new),
        );
        self.rx_grace = Some(GraceRxState {
            state: prev_rx,
            frames_remaining: GRACE_MAX_FRAMES,
            expires_at: now + GRACE_MAX_DURATION,
        });

        if self.tx_epoch < next_epoch {
            self.tx_key = tx_new;
            self.tx_epoch = next_epoch;
            self.tx_counter = 0;
            self.tx_bytes = 0;
            self.tx_epoch_started_at = now;
        }
        Ok(())
    }

    /// Initiator transitions RX (with bounded grace window for `epoch - 1`) upon `RekeyAck`.
    pub fn accept_rekey_ack(&mut self, ack_epoch: u32) -> Result<(), CryptoError> {
        self.accept_rekey_ack_at(ack_epoch, Instant::now())
    }

    /// Time-parameterized `accept_rekey_ack` for deterministic testing.
    pub fn accept_rekey_ack_at(&mut self, ack_epoch: u32, now: Instant) -> Result<(), CryptoError> {
        if ack_epoch != self.tx_epoch {
            return Err(CryptoError::InvalidRekeyEpoch);
        }
        if self.rx_active.epoch == ack_epoch {
            self.rx_pending = None;
            return Ok(());
        }
        if let Some(pending) = self.rx_pending.take() {
            if pending.epoch == ack_epoch {
                let prev_rx = core::mem::replace(&mut self.rx_active, pending);
                self.rx_grace = Some(GraceRxState {
                    state: prev_rx,
                    frames_remaining: GRACE_MAX_FRAMES,
                    expires_at: now + GRACE_MAX_DURATION,
                });
                return Ok(());
            }
            return Err(CryptoError::InvalidRekeyEpoch);
        }
        let expected_rx = self
            .rx_active
            .epoch
            .checked_add(1)
            .ok_or(CryptoError::InvalidRekeyEpoch)?;
        if ack_epoch != expected_rx {
            return Err(CryptoError::InvalidRekeyEpoch);
        }
        let (_tx_new, rx_new) = self.ensure_chain_epoch_keys(ack_epoch)?;
        let prev_rx = core::mem::replace(
            &mut self.rx_active,
            EpochRxState::new(ack_epoch, rx_new),
        );
        self.rx_grace = Some(GraceRxState {
            state: prev_rx,
            frames_remaining: GRACE_MAX_FRAMES,
            expires_at: now + GRACE_MAX_DURATION,
        });
        Ok(())
    }

    /// Advance the forward-secure `rekey_secret` chain to `target_epoch` and return `(tx_key, rx_key)`.
    fn ensure_chain_epoch_keys(
        &mut self,
        target_epoch: u32,
    ) -> Result<DirectionalKeys, CryptoError> {
        if target_epoch <= self.rekey_chain_epoch {
            // Re-deriving current chain epoch (e.g. RX catching up to TX's already-advanced epoch)
            return self.expand_directional_from_current_rekey(target_epoch);
        }
        while self.rekey_chain_epoch < target_epoch {
            let next_ep = self.rekey_chain_epoch + 1;
            let ep_bytes = next_ep.to_be_bytes();
            let hk = Hkdf::<Sha384>::from_prk(self.rekey_secret.as_ref())
                .map_err(|_| CryptoError::KdfFailure)?;
            let mut next_rekey = Zeroizing::new([0u8; REKEY_SECRET_BYTES]);
            hk.expand_multi_info(&[b"kconnect-rekey-chain-v1", &ep_bytes], next_rekey.as_mut())
                .map_err(|_| CryptoError::KdfFailure)?;
            // Zeroizes old rekey_secret when overwritten
            self.rekey_secret = next_rekey;
            self.rekey_chain_epoch = next_ep;
        }
        self.expand_directional_from_current_rekey(target_epoch)
    }

    fn expand_directional_from_current_rekey(
        &self,
        epoch: u32,
    ) -> Result<DirectionalKeys, CryptoError> {
        let ep_bytes = epoch.to_be_bytes();
        let hk = Hkdf::<Sha384>::from_prk(self.rekey_secret.as_ref())
            .map_err(|_| CryptoError::KdfFailure)?;
        let mut c2s = Zeroizing::new([0u8; 32]);
        let mut s2c = Zeroizing::new([0u8; 32]);
        hk.expand_multi_info(&[b"kconnect-c2s-epoch-v1", &ep_bytes], c2s.as_mut())
            .map_err(|_| CryptoError::KdfFailure)?;
        hk.expand_multi_info(&[b"kconnect-s2c-epoch-v1", &ep_bytes], s2c.as_mut())
            .map_err(|_| CryptoError::KdfFailure)?;
        Ok(match self.role {
            SessionRole::Initiator => (c2s, s2c),
            SessionRole::Responder => (s2c, c2s),
        })
    }
}

fn aead_encrypt(
    suite: CipherSuite,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match suite {
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            cipher
                .encrypt(
                    &AesNonce::from(*nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::EncryptFailed)
        }
        CipherSuite::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(key.into());
            cipher
                .encrypt(
                    &ChaChaNonce::from(*nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::EncryptFailed)
        }
    }
}

fn aead_decrypt(
    suite: CipherSuite,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match suite {
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            cipher
                .decrypt(
                    &AesNonce::from(*nonce),
                    Payload {
                        msg: ciphertext_and_tag,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptFailed)
        }
        CipherSuite::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(key.into());
            cipher
                .decrypt(
                    &ChaChaNonce::from(*nonce),
                    Payload {
                        msg: ciphertext_and_tag,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{ClientHandshake, ServerHandshake};
    use crate::identity::DeviceIdentity;

    #[test]
    fn per_channel_replay_allows_delayed_video_after_100_priority_frames() {
        let client_id = DeviceIdentity::generate().expect("client id");
        let server_id = DeviceIdentity::generate().expect("server id");
        let sid = [0x44u8; 16];

        let (ch, ch_bytes) = ClientHandshake::start(
            &client_id,
            sid,
            server_id.device_id(),
            vec![CipherSuite::ChaCha20Poly1305],
        )
        .expect("ch");
        let (sh, sh_bytes) = ServerHandshake::respond(
            &server_id,
            sid,
            &ch_bytes,
            &[CipherSuite::ChaCha20Poly1305],
            None,
        )
        .expect("sh");
        let (c_out, sf) = ch.finish(&sh_bytes, None).expect("c finish");
        let (s_out, _, _) = sh.finish(&sf).expect("s finish");

        let mut tx = SessionCipher::from_handshake(&c_out);
        let mut rx = SessionCipher::from_handshake(&s_out);

        // Encrypt a VideoFrame first (counter 0) and delay its arrival
        let delayed_video = tx
            .encrypt(ChannelId::Video, b"delayed-video-keyframe")
            .expect("encrypt video");
        assert_eq!(delayed_video.counter, 0);

        // Encrypt & decrypt 120 priority frames (80 Audio + 40 Input) ahead of the delayed VideoFrame
        for i in 0..80u64 {
            let aud = tx
                .encrypt(ChannelId::Audio, &i.to_le_bytes())
                .expect("encrypt audio");
            assert_eq!(rx.decrypt(&aud).expect("decrypt audio"), i.to_le_bytes());
        }
        for i in 0..40u64 {
            let inp = tx
                .encrypt(ChannelId::Input, &i.to_le_bytes())
                .expect("encrypt input");
            assert_eq!(rx.decrypt(&inp).expect("decrypt input"), i.to_le_bytes());
        }

        // Delayed VideoFrame still decrypts cleanly without ReplayRejected!
        assert_eq!(
            rx.decrypt(&delayed_video).expect("delayed video succeeds"),
            b"delayed-video-keyframe"
        );

        // Replaying the exact same VideoFrame is strictly rejected!
        assert_eq!(
            rx.decrypt(&delayed_video),
            Err(CryptoError::ReplayRejected {
                epoch: 0,
                counter: 0,
            })
        );

        // AAD channel binding still prevents cross-channel relabeling
        let mut tampered = tx.encrypt(ChannelId::Audio, b"audio-aad").expect("enc");
        tampered.channel_id = ChannelId::Video;
        assert_eq!(rx.decrypt(&tampered), Err(CryptoError::DecryptFailed));
    }
}
