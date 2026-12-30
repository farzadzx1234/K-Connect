use std::net::IpAddr;

use kconnect_crypto::{
    AuthRateLimiter, ClientHandshake, DeviceIdentity, HandshakeOutcome, ServerHandshake,
    SessionCipher, SessionRole, TofuStatus, UnattendedVerifier, check_tofu_pin,
};
use kconnect_proto::{
    ChannelId, CipherSuite, DeviceId, EncryptedFrameBody, FrameKind, PermissionProfile,
    SessionMessage, WireFrame,
};

use crate::error::CoreError;
use crate::transport::SessionTransport;

/// Layer-2 session lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Handshaking,
    TofuBlocked,
    AwaitingPermission,
    Active,
    Disconnected,
}

/// High-level events surfaced by `SessionEngine` to the desktop/mobile shell.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    HandshakeComplete {
        peer_device_id: DeviceId,
        peer_fp: [u8; 32],
        safety_number: String,
        tofu_status: TofuStatus,
    },
    TofuKeyChangedAlert {
        peer_device_id: DeviceId,
        expected_fp: [u8; 32],
        actual_fp: [u8; 32],
        safety_number: String,
    },
    IncomingPermissionPrompt {
        peer_device_id: DeviceId,
        peer_fp: [u8; 32],
        safety_number: String,
        requested: PermissionProfile,
    },
    PermissionGranted(PermissionProfile),
    PermissionRejected(String),
    RekeyCompleted {
        epoch: u32,
    },
    Message(SessionMessage),
    ChannelDroppedBeforeGrant {
        channel: ChannelId,
    },
    Disconnected(String),
}

/// Synchronous result of decrypting and processing one inbound `WireFrame` without holding
/// any lock across async transport I/O.
#[derive(Debug, Clone)]
pub struct DecryptedOutcome {
    pub event: Option<SessionEvent>,
    pub outbound_frames: Vec<(FrameKind, Vec<u8>, Option<ChannelId>)>,
}

/// Stateful Layer-2 Hybrid PQC session engine managing handshake, TOFU pinning,
/// Argon2id unattended verification, permission gating on Channels `1..=9`, and synchronized rekeying.
pub struct SessionEngine {
    state: SessionState,
    role: Option<SessionRole>,
    cipher: Option<SessionCipher>,
    handshake_outcome: Option<HandshakeOutcome>,
    pending_finish_frame: Option<Vec<u8>>,
    granted_permissions: Option<PermissionProfile>,
    rekey_in_flight: Option<u32>,
    #[cfg(test)]
    force_rekey_next_send: bool,
}

impl SessionEngine {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SessionState::Idle,
            role: None,
            cipher: None,
            handshake_outcome: None,
            pending_finish_frame: None,
            granted_permissions: None,
            rekey_in_flight: None,
            #[cfg(test)]
            force_rekey_next_send: false,
        }
    }

    #[cfg(test)]
    pub fn force_rekey_for_test(&mut self) {
        self.force_rekey_next_send = true;
    }

    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    #[must_use]
    pub const fn role(&self) -> Option<SessionRole> {
        self.role
    }

    #[must_use]
    pub fn safety_number(&self) -> Option<&str> {
        self.handshake_outcome
            .as_ref()
            .map(|o| o.safety_number.as_str())
    }

    #[must_use]
    pub fn peer_fp(&self) -> Option<[u8; 32]> {
        self.handshake_outcome.as_ref().map(|o| o.peer_fp)
    }

    #[must_use]
    pub const fn granted_permissions(&self) -> Option<PermissionProfile> {
        self.granted_permissions
    }

    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.handshake_outcome.as_ref().map(|o| o.cipher_suite)
    }

    /// Run Initiator (Controller) Layer-2 Hybrid PQC handshake over `transport`.
    ///
    /// Hard-blocks with `TofuKeyChangedAlert` if `expected_peer_fp` is present and changed,
    /// buffering `SessionFinish` until `override_tofu_block_and_send_finish()` is called.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_initiator_handshake(
        &mut self,
        transport: &SessionTransport,
        identity: &DeviceIdentity,
        session_id: [u8; 16],
        target_device_id: DeviceId,
        supported_ciphers: Vec<CipherSuite>,
        expected_peer_fp: Option<[u8; 32]>,
        unattended_password: Option<&str>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.state = SessionState::Handshaking;
        self.role = Some(SessionRole::Initiator);
        self.pending_finish_frame = None;
        let (ch_state, ch_bytes) =
            ClientHandshake::start(identity, session_id, target_device_id, supported_ciphers)?;
        transport
            .send_frame(FrameKind::SessionHandshake, &ch_bytes, None)
            .await?;

        let sh_frame = loop {
            let f = transport.recv_frame().await?;
            if f.kind == FrameKind::SessionHandshake {
                break f;
            }
        };

        let (outcome, sf_bytes) = ch_state.finish(&sh_frame.payload, unattended_password)?;
        let tofu_status = check_tofu_pin(expected_peer_fp.as_ref(), &outcome.peer_fp);
        if let TofuStatus::KeyChanged { expected, actual } = tofu_status {
            self.state = SessionState::TofuBlocked;
            self.pending_finish_frame = Some(sf_bytes);
            self.handshake_outcome = Some(outcome.clone());
            return Ok(vec![SessionEvent::TofuKeyChangedAlert {
                peer_device_id: target_device_id,
                expected_fp: expected,
                actual_fp: actual,
                safety_number: outcome.safety_number.clone(),
            }]);
        }

        transport
            .send_frame(FrameKind::SessionHandshake, &sf_bytes, None)
            .await?;

        let cipher = SessionCipher::from_handshake(&outcome);
        let peer_fp = outcome.peer_fp;
        let safety_number = outcome.safety_number.clone();
        self.cipher = Some(cipher);
        self.handshake_outcome = Some(outcome);
        self.state = SessionState::AwaitingPermission;

        Ok(vec![SessionEvent::HandshakeComplete {
            peer_device_id: target_device_id,
            peer_fp,
            safety_number,
            tofu_status,
        }])
    }

    /// Run Responder (Host) Layer-2 Hybrid PQC handshake over `transport` with a static `expected_peer_fp`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_responder_handshake(
        &mut self,
        transport: &SessionTransport,
        identity: &DeviceIdentity,
        expected_session_id: [u8; 16],
        preferred_ciphers: &[CipherSuite],
        expected_peer_fp: Option<[u8; 32]>,
        unattended_verifier: Option<&UnattendedVerifier>,
        unattended_perms: PermissionProfile,
        rate_limiter: &mut AuthRateLimiter,
        peer_ip: IpAddr,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.run_responder_handshake_with_lookup(
            transport,
            identity,
            expected_session_id,
            preferred_ciphers,
            |_| expected_peer_fp,
            unattended_verifier,
            unattended_perms,
            rate_limiter,
            peer_ip,
        )
        .await
    }

    /// Run Responder (Host) Layer-2 Hybrid PQC handshake over `transport`, resolving the caller's
    /// expected TOFU fingerprint dynamically from `peer_device_id` before evaluating unattended auth
    /// or sending `PermissionGrant`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_responder_handshake_with_lookup<F>(
        &mut self,
        transport: &SessionTransport,
        identity: &DeviceIdentity,
        expected_session_id: [u8; 16],
        preferred_ciphers: &[CipherSuite],
        lookup_expected_fp: F,
        unattended_verifier: Option<&UnattendedVerifier>,
        unattended_perms: PermissionProfile,
        rate_limiter: &mut AuthRateLimiter,
        peer_ip: IpAddr,
    ) -> Result<Vec<SessionEvent>, CoreError>
    where
        F: FnOnce(DeviceId) -> Option<[u8; 32]>,
    {
        self.state = SessionState::Handshaking;
        self.role = Some(SessionRole::Responder);
        self.pending_finish_frame = None;
        let ch_frame = loop {
            let f = transport.recv_frame().await?;
            if f.kind == FrameKind::SessionHandshake {
                break f;
            }
        };

        let salt = unattended_verifier.map(UnattendedVerifier::salt);
        let (sh_state, sh_bytes) = ServerHandshake::respond(
            identity,
            expected_session_id,
            &ch_frame.payload,
            preferred_ciphers,
            salt,
        )?;
        transport
            .send_frame(FrameKind::SessionHandshake, &sh_bytes, None)
            .await?;

        let sf_frame = loop {
            let f = transport.recv_frame().await?;
            if f.kind == FrameKind::SessionHandshake {
                break f;
            }
        };

        let (outcome, proof_opt, challenge_opt) = sh_state.finish(&sf_frame.payload)?;
        let peer_device_id = outcome.peer_identity.device_id();
        let expected_peer_fp = lookup_expected_fp(peer_device_id);
        let tofu_status = check_tofu_pin(expected_peer_fp.as_ref(), &outcome.peer_fp);
        if let TofuStatus::KeyChanged { expected, actual } = tofu_status {
            self.state = SessionState::TofuBlocked;
            self.handshake_outcome = Some(outcome.clone());
            return Ok(vec![SessionEvent::TofuKeyChangedAlert {
                peer_device_id,
                expected_fp: expected,
                actual_fp: actual,
                safety_number: outcome.safety_number.clone(),
            }]);
        }

        let mut events = vec![SessionEvent::HandshakeComplete {
            peer_device_id,
            peer_fp: outcome.peer_fp,
            safety_number: outcome.safety_number.clone(),
            tofu_status,
        }];

        let mut auto_granted = false;
        if let (Some(verifier), Some(proof), Some(challenge)) =
            (unattended_verifier, proof_opt, challenge_opt)
        {
            let now = std::time::Instant::now();
            if rate_limiter.check_allowed(&outcome.peer_fp, peer_ip, now).is_ok() {
                if verifier.verify_proof(&challenge, &outcome.transcript_hash, &proof) {
                    rate_limiter.record_success(&outcome.peer_fp, peer_ip);
                    auto_granted = true;
                } else {
                    rate_limiter.record_failure(&outcome.peer_fp, peer_ip, now);
                }
            }
        }

        let cipher = SessionCipher::from_handshake(&outcome);
        self.cipher = Some(cipher);
        self.handshake_outcome = Some(outcome);

        if auto_granted {
            self.granted_permissions = Some(unattended_perms);
            self.state = SessionState::Active;
            self.send_message(
                transport,
                &SessionMessage::PermissionGrant {
                    granted: unattended_perms,
                },
            )
            .await?;
            events.push(SessionEvent::PermissionGranted(unattended_perms));
        } else {
            self.state = SessionState::AwaitingPermission;
        }

        Ok(events)
    }

    /// Synchronously validate host role/state, update `granted_permissions` & `Active` state,
    /// and encrypt `SessionMessage::PermissionGrant` without performing async transport I/O.
    pub fn prepare_permission_grant(
        &mut self,
        granted: PermissionProfile,
    ) -> Result<Vec<(FrameKind, Vec<u8>, Option<ChannelId>)>, CoreError> {
        if self.cipher.is_none()
            || !matches!(
                self.state,
                SessionState::AwaitingPermission | SessionState::Active
            )
        {
            return Err(CoreError::InvalidState(
                "cannot grant permissions in current state",
            ));
        }
        if self.role != Some(SessionRole::Responder) {
            return Err(CoreError::PermissionDenied(
                "only host can grant permissions",
            ));
        }
        self.granted_permissions = Some(granted);
        self.state = SessionState::Active;
        self.encrypt_outbound(&SessionMessage::PermissionGrant { granted })
    }

    /// Host explicitly accepts an interactive session or pushes live permission updates while `Active`.
    pub async fn grant_permissions(
        &mut self,
        transport: &SessionTransport,
        granted: PermissionProfile,
    ) -> Result<(), CoreError> {
        let frames = self.prepare_permission_grant(granted)?;
        for (kind, payload, ch) in frames {
            transport.send_frame(kind, &payload, ch).await?;
        }
        Ok(())
    }

    /// Host explicitly rejects an incoming session.
    pub async fn reject_permissions(
        &mut self,
        transport: &SessionTransport,
        reason: String,
    ) -> Result<(), CoreError> {
        if self.cipher.is_some() {
            let _ = self
                .send_message(transport, &SessionMessage::PermissionReject { reason })
                .await;
        }
        self.state = SessionState::Disconnected;
        Ok(())
    }

    /// Controller trusts a changed TOFU fingerprint after explicit user confirmation on the MITM alert modal,
    /// transmits the buffered `SessionFinish` frame, initializes the session cipher, and enters `AwaitingPermission`.
    pub async fn override_tofu_block_and_send_finish(
        &mut self,
        transport: &SessionTransport,
    ) -> Result<(), CoreError> {
        if self.state != SessionState::TofuBlocked {
            return Err(CoreError::InvalidState("not in TofuBlocked state"));
        }
        let finish_bytes = self
            .pending_finish_frame
            .take()
            .ok_or(CoreError::InvalidState("missing pending SessionFinish frame"))?;
        let outcome = self
            .handshake_outcome
            .as_ref()
            .ok_or(CoreError::InvalidState("missing handshake outcome"))?;
        transport
            .send_frame(FrameKind::SessionHandshake, &finish_bytes, None)
            .await?;
        self.cipher = Some(SessionCipher::from_handshake(outcome));
        self.state = SessionState::AwaitingPermission;
        Ok(())
    }

    /// Responder (or test caller) trusts a changed TOFU fingerprint after explicit user confirmation
    /// on the MITM alert modal and transitions `TofuBlocked -> AwaitingPermission`.
    pub fn override_tofu_block_ready(&mut self) -> Result<(), CoreError> {
        if self.state != SessionState::TofuBlocked {
            return Err(CoreError::InvalidState("not in TofuBlocked state"));
        }
        let outcome = self
            .handshake_outcome
            .as_ref()
            .ok_or(CoreError::InvalidState("missing handshake outcome"))?;
        self.pending_finish_frame = None;
        self.cipher = Some(SessionCipher::from_handshake(outcome));
        self.state = SessionState::AwaitingPermission;
        Ok(())
    }

    /// Synchronously encrypt a `SessionMessage` (and any preceding `RekeyNotice` if thresholds are met)
    /// into wire frames ready to transmit outside any `SessionEngine` mutex.
    pub fn encrypt_outbound(
        &mut self,
        msg: &SessionMessage,
    ) -> Result<Vec<(FrameKind, Vec<u8>, Option<ChannelId>)>, CoreError> {
        let ch = msg.channel_id();
        if ch != ChannelId::Control {
            let perms = self
                .granted_permissions
                .ok_or(CoreError::PermissionDenied("no active PermissionGrant"))?;
            if !is_channel_permitted(ch, &perms) {
                return Err(CoreError::PermissionDenied("channel disabled by PermissionProfile"));
            }
        }

        #[cfg(test)]
        let force_rekey = core::mem::take(&mut self.force_rekey_next_send);
        #[cfg(not(test))]
        let force_rekey = false;

        let mut frames = Vec::with_capacity(2);

        // Check rekey threshold before sending normal traffic
        if (self
            .cipher
            .as_ref()
            .is_some_and(SessionCipher::needs_rekey)
            || force_rekey)
            && self.rekey_in_flight.is_none()
        {
            let next_epoch = self
                .cipher
                .as_ref()
                .map(|c| c.tx_epoch() + 1)
                .ok_or(CoreError::InvalidState("missing cipher"))?;
            let notice_bytes = SessionMessage::RekeyNotice { next_epoch }.encode()?;
            let notice_body = self
                .cipher
                .as_mut()
                .ok_or(CoreError::InvalidState("missing cipher"))?
                .encrypt(ChannelId::Control, &notice_bytes)?;
            frames.push((
                FrameKind::SessionEncrypted,
                notice_body.encode()?,
                Some(ChannelId::Control),
            ));
            self.cipher
                .as_mut()
                .ok_or(CoreError::InvalidState("missing cipher"))?
                .switch_tx_epoch(next_epoch)?;
            self.rekey_in_flight = Some(next_epoch);
        }

        let payload = msg.encode()?;
        let enc = self
            .cipher
            .as_mut()
            .ok_or(CoreError::InvalidState("session cipher not initialized"))?
            .encrypt(ch, &payload)?;
        frames.push((FrameKind::SessionEncrypted, enc.encode()?, Some(ch)));
        Ok(frames)
    }

    /// Encrypt and transmit a `SessionMessage`, initiating synchronized epoch rekeying if thresholds are met.
    pub async fn send_message(
        &mut self,
        transport: &SessionTransport,
        msg: &SessionMessage,
    ) -> Result<(), CoreError> {
        let frames = self.encrypt_outbound(msg)?;
        for (kind, payload, ch) in frames {
            transport.send_frame(kind, &payload, ch).await?;
        }
        Ok(())
    }

    /// Synchronously decrypt and process one incoming `WireFrame` without performing async I/O.
    ///
    /// Enforces AEAD decryption, per-channel replay protection, synchronized rekeying,
    /// host-authoritative role rules, and strict dropping of Channels `1..=9` prior to `PermissionGrant`.
    pub fn decrypt_and_process(&mut self, frame: WireFrame) -> Result<DecryptedOutcome, CoreError> {
        if self.state == SessionState::TofuBlocked {
            return Err(CoreError::TofuKeyChanged {
                device_id: self
                    .handshake_outcome
                    .as_ref()
                    .map(|o| o.peer_identity.device_id().formatted())
                    .unwrap_or_default(),
            });
        }
        if frame.kind != FrameKind::SessionEncrypted {
            return Ok(DecryptedOutcome {
                event: None,
                outbound_frames: Vec::new(),
            });
        }
        let enc_body = EncryptedFrameBody::decode(&frame.payload)?;
        let cipher = self
            .cipher
            .as_mut()
            .ok_or(CoreError::InvalidState("cipher not initialized"))?;
        let plaintext = cipher.decrypt(&enc_body)?;
        let msg = SessionMessage::decode(enc_body.channel_id, &plaintext)?;

        // Drop Channels 1..=9 before PermissionGrant or when disabled by PermissionProfile!
        if enc_body.channel_id != ChannelId::Control {
            let Some(perms) = self.granted_permissions else {
                return Ok(DecryptedOutcome {
                    event: Some(SessionEvent::ChannelDroppedBeforeGrant {
                        channel: enc_body.channel_id,
                    }),
                    outbound_frames: Vec::new(),
                });
            };
            if !is_channel_permitted(enc_body.channel_id, &perms) {
                return Ok(DecryptedOutcome {
                    event: Some(SessionEvent::ChannelDroppedBeforeGrant {
                        channel: enc_body.channel_id,
                    }),
                    outbound_frames: Vec::new(),
                });
            }
            return Ok(DecryptedOutcome {
                event: Some(SessionEvent::Message(msg)),
                outbound_frames: Vec::new(),
            });
        }

        // Handle Control channel messages with host-authoritative role enforcement
        match msg {
            SessionMessage::RekeyNotice { next_epoch } => {
                cipher.accept_rekey_notice(next_epoch)?;
                let ack_bytes = SessionMessage::RekeyAck { epoch: next_epoch }.encode()?;
                let ack_enc = cipher.encrypt(ChannelId::Control, &ack_bytes)?;
                Ok(DecryptedOutcome {
                    event: Some(SessionEvent::RekeyCompleted { epoch: next_epoch }),
                    outbound_frames: vec![(
                        FrameKind::SessionEncrypted,
                        ack_enc.encode()?,
                        Some(ChannelId::Control),
                    )],
                })
            }
            SessionMessage::RekeyAck { epoch } => {
                if cipher.rx_epoch() < epoch {
                    cipher.accept_rekey_ack(epoch)?;
                }
                if self.rekey_in_flight == Some(epoch) {
                    self.rekey_in_flight = None;
                }
                Ok(DecryptedOutcome {
                    event: Some(SessionEvent::RekeyCompleted { epoch }),
                    outbound_frames: Vec::new(),
                })
            }
            SessionMessage::PermissionRequest { requested } => {
                if self.role == Some(SessionRole::Initiator) {
                    return Err(CoreError::PermissionDenied(
                        "controller cannot process PermissionRequest",
                    ));
                }
                let outcome = self
                    .handshake_outcome
                    .as_ref()
                    .ok_or(CoreError::InvalidState("missing handshake outcome"))?;
                Ok(DecryptedOutcome {
                    event: Some(SessionEvent::IncomingPermissionPrompt {
                        peer_device_id: outcome.peer_identity.device_id(),
                        peer_fp: outcome.peer_fp,
                        safety_number: outcome.safety_number.clone(),
                        requested,
                    }),
                    outbound_frames: Vec::new(),
                })
            }
            SessionMessage::PermissionGrant { granted } => {
                if self.role == Some(SessionRole::Responder) {
                    return Err(CoreError::PermissionDenied(
                        "host rejects controller PermissionGrant",
                    ));
                }
                self.granted_permissions = Some(granted);
                self.state = SessionState::Active;
                Ok(DecryptedOutcome {
                    event: Some(SessionEvent::PermissionGranted(granted)),
                    outbound_frames: Vec::new(),
                })
            }
            SessionMessage::PermissionReject { reason } => {
                if self.role == Some(SessionRole::Responder) {
                    return Err(CoreError::PermissionDenied(
                        "host rejects controller PermissionReject",
                    ));
                }
                self.state = SessionState::Disconnected;
                Ok(DecryptedOutcome {
                    event: Some(SessionEvent::PermissionRejected(reason)),
                    outbound_frames: Vec::new(),
                })
            }
            SessionMessage::PrivacyModeToggle { .. }
                if self.role == Some(SessionRole::Responder) =>
            {
                Err(CoreError::PermissionDenied(
                    "host rejects controller PrivacyModeToggle",
                ))
            }
            SessionMessage::Disconnect { reason } => {
                self.state = SessionState::Disconnected;
                Ok(DecryptedOutcome {
                    event: Some(SessionEvent::Disconnected(reason)),
                    outbound_frames: Vec::new(),
                })
            }
            other => Ok(DecryptedOutcome {
                event: Some(SessionEvent::Message(other)),
                outbound_frames: Vec::new(),
            }),
        }
    }

    /// Process one incoming `WireFrame`, enforcing AEAD decryption, replay protection,
    /// synchronized rekeying, and strict dropping of Channels `1..=9` prior to `PermissionGrant`.
    pub async fn handle_incoming_frame(
        &mut self,
        transport: &SessionTransport,
        frame: WireFrame,
    ) -> Result<Option<SessionEvent>, CoreError> {
        let outcome = self.decrypt_and_process(frame)?;
        for (kind, payload, ch) in outcome.outbound_frames {
            transport.send_frame(kind, &payload, ch).await?;
        }
        Ok(outcome.event)
    }
}

impl Default for SessionEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Enforce `PermissionProfile` capabilities per session channel.
#[must_use]
pub const fn is_channel_permitted(channel: ChannelId, perms: &PermissionProfile) -> bool {
    match channel {
        ChannelId::Control => true,
        ChannelId::Video => perms.view_screen,
        ChannelId::Audio => perms.audio,
        ChannelId::Input => perms.mouse_keyboard && !perms.view_only,
        ChannelId::Clipboard => perms.clipboard && !perms.view_only,
        ChannelId::FileTransfer => perms.file_transfer,
        ChannelId::Chat => true,
        ChannelId::Whiteboard => perms.view_screen,
        ChannelId::TcpTunnel => perms.tcp_tunnel && !perms.view_only,
        ChannelId::WakeOnLan => perms.mouse_keyboard && !perms.view_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::LanDirectLink;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn pregrant_channel_dropped_then_allowed_after_grant() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0x7Au8; 16];

        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let transport =
                SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
            let mut host = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            let _ = host
                .run_responder_handshake(
                    &transport,
                    &host_id_srv,
                    sid,
                    &[CipherSuite::ChaCha20Poly1305],
                    None,
                    None,
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .unwrap();

            // First frame: Channel 3 Input sent before PermissionGrant -> must be dropped!
            let f1 = transport.recv_frame().await.unwrap();
            let ev1 = host.handle_incoming_frame(&transport, f1).await.unwrap();
            assert!(matches!(
                ev1,
                Some(SessionEvent::ChannelDroppedBeforeGrant {
                    channel: ChannelId::Input
                })
            ));

            // Grant permissions
            host.grant_permissions(&transport, PermissionProfile::interactive_default())
                .await
                .unwrap();

            // Second frame: Channel 6 Chat after PermissionGrant -> must be accepted!
            let f2 = transport.recv_frame().await.unwrap();
            let ev2 = host.handle_incoming_frame(&transport, f2).await.unwrap();
            assert!(matches!(
                ev2,
                Some(SessionEvent::Message(SessionMessage::ChatMessage { .. }))
            ));
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client = SessionEngine::new();
        client
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                None,
                None,
            )
            .await
            .unwrap();

        // Bypass client outbound check using internal cipher to simulate rogue peer sending Input before grant
        let enc_input = client
            .cipher
            .as_mut()
            .unwrap()
            .encrypt(
                ChannelId::Input,
                &SessionMessage::ReleaseAllKeys.encode().unwrap(),
            )
            .unwrap();
        c_transport
            .send_frame(
                FrameKind::SessionEncrypted,
                &enc_input.encode().unwrap(),
                Some(ChannelId::Input),
            )
            .await
            .unwrap();

        // Receive PermissionGrant from host
        let grant_frame = c_transport.recv_frame().await.unwrap();
        let grant_ev = client
            .handle_incoming_frame(&c_transport, grant_frame)
            .await
            .unwrap();
        assert!(matches!(
            grant_ev,
            Some(SessionEvent::PermissionGranted(_))
        ));

        // Now send Chat over Channel 6
        client
            .send_message(
                &c_transport,
                &SessionMessage::ChatMessage {
                    id: 1,
                    timestamp_ms: 100,
                    sender_name: "Alice".into(),
                    text: "Verified".into(),
                },
            )
            .await
            .unwrap();

        srv.await.unwrap();
    }
}
