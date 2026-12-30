/// Resample & remix interleaved `f32` samples from `(src_rate, src_channels)` to
/// `(dst_rate, dst_channels)` into `out` (appended after clearing `out`).
pub fn resample_and_remix_f32(
    samples: &[f32],
    src_rate: u32,
    src_channels: u16,
    dst_rate: u32,
    dst_channels: u16,
    out: &mut Vec<f32>,
) {
    out.clear();
    let sc = usize::from(src_channels.max(1));
    let dc = usize::from(dst_channels.max(1));
    let sr = src_rate.max(1) as f64;
    let dr = dst_rate.max(1) as f64;

    let src_frames = samples.len() / sc;
    if src_frames == 0 {
        return;
    }

    let dst_frames = if src_rate == dst_rate {
        src_frames
    } else {
        ((src_frames as f64) * dr / sr).round().max(1.0) as usize
    };
    out.reserve(dst_frames * dc);

    let read_remixed = |frame_idx: usize, dst_ch: usize| -> f32 {
        let base = frame_idx.min(src_frames - 1) * sc;
        if sc == dc {
            samples[base + dst_ch]
        } else if sc == 1 {
            samples[base]
        } else if dc == 1 {
            let mut sum = 0.0f32;
            for c in 0..sc {
                sum += samples[base + c];
            }
            sum / (sc as f32)
        } else if dst_ch < sc {
            samples[base + dst_ch]
        } else {
            samples[base + (dst_ch % sc)]
        }
    };

    if src_rate == dst_rate {
        for f in 0..src_frames {
            for ch in 0..dc {
                out.push(read_remixed(f, ch));
            }
        }
    } else {
        let step = sr / dr;
        for f in 0..dst_frames {
            let pos = (f as f64) * step;
            let idx0 = (pos.floor() as usize).min(src_frames - 1);
            let idx1 = (idx0 + 1).min(src_frames - 1);
            let frac = (pos - (idx0 as f64)) as f32;
            for ch in 0..dc {
                let s0 = read_remixed(idx0, ch);
                let s1 = read_remixed(idx1, ch);
                out.push(s0 + (s1 - s0) * frac);
            }
        }
    }
}

/// Convert interleaved PCM bytes into normalized `f32` frames, remap channel count,
/// and linearly resample from `src_rate` to `dst_rate` into `out`.
pub fn resample_and_remix_pcm(
    format: kconnect_proto::AudioFormat,
    pcm_bytes: &[u8],
    src_rate: u32,
    src_channels: u16,
    dst_rate: u32,
    dst_channels: u16,
    out: &mut Vec<f32>,
) {
    out.clear();
    let mut samples: Vec<f32> = Vec::new();
    match format {
        kconnect_proto::AudioFormat::PcmF32Le => {
            samples.reserve(pcm_bytes.len() / 4);
            for &chunk in pcm_bytes.as_chunks::<4>().0 {
                let v = f32::from_le_bytes(chunk);
                samples.push(if v.is_finite() { v.clamp(-1.0, 1.0) } else { 0.0 });
            }
        }
        kconnect_proto::AudioFormat::PcmI16Le => {
            samples.reserve(pcm_bytes.len() / 2);
            for &chunk in pcm_bytes.as_chunks::<2>().0 {
                samples.push(f32::from(i16::from_le_bytes(chunk)) / f32::from(i16::MAX));
            }
        }
        kconnect_proto::AudioFormat::Opus => {
            // Opus packets are decoded by `CpalAudioSink` before resampling.
            return;
        }
    }
    resample_and_remix_f32(&samples, src_rate, src_channels, dst_rate, dst_channels, out);
}

/// Quantize interleaved little-endian `f32` PCM bytes to `i16` PCM to halve network bandwidth.
pub fn quantize_f32_le_to_i16_le(pcm_f32_le: &[u8]) -> Vec<u8> {
    let chunks = pcm_f32_le.as_chunks::<4>().0;
    let mut out = Vec::with_capacity(chunks.len() * 2);
    for &c in chunks {
        let f = f32::from_le_bytes(c);
        let clamped = if f.is_finite() { f.clamp(-1.0, 1.0) } else { 0.0 };
        let s = (clamped * f32::from(i16::MAX)).round() as i16;
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

#[cfg(windows)]
mod imp {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc as std_mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    use cpal::traits::{DeviceTrait as _, HostTrait as _, StreamTrait as _};
    use kconnect_core::{AudioSink, AudioSource, CoreError, RawAudioChunk};
    use kconnect_proto::AudioFormat;
    use rusty_opus::{Application, OpusDecoder, OpusEncoder};
    use wasapi::{DeviceEnumerator, Direction, SampleType, StreamMode};

    use super::{quantize_f32_le_to_i16_le, resample_and_remix_f32, resample_and_remix_pcm};

    pub(crate) const OPUS_SAMPLE_RATE: i32 = 48_000;
    pub(crate) const OPUS_CHANNELS: usize = 2;
    pub(crate) const OPUS_FRAME_SAMPLES: usize = 960; // 20 ms at 48 kHz
    pub(crate) const OPUS_BITRATE_BPS: i32 = 64_000; // ~24x smaller than 48kHz stereo i16 PCM (1,536 kbps)
    const OPUS_MAX_PACKET_BYTES: usize = 1500;
    const OPUS_MAX_DECODE_FRAMES: usize = 5760; // 120 ms max RFC 6716 packet

    /// WASAPI shared-mode loopback audio capturer implementing `AudioSource`.
    pub struct WasapiLoopbackSource {
        stop_flag: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl WasapiLoopbackSource {
        #[must_use]
        pub fn new() -> Self {
            Self {
                stop_flag: Arc::new(AtomicBool::new(false)),
                worker: None,
            }
        }
    }

    impl Default for WasapiLoopbackSource {
        fn default() -> Self {
            Self::new()
        }
    }

    impl AudioSource for WasapiLoopbackSource {
        fn start_loopback(
            &mut self,
            audio_tx: std_mpsc::SyncSender<RawAudioChunk>,
        ) -> Result<(), CoreError> {
            let _ = self.stop();
            self.stop_flag = Arc::new(AtomicBool::new(false));
            let stop_flag = self.stop_flag.clone();

            let handle = thread::Builder::new()
                .name("kconnect-wasapi-loopback".into())
                .spawn(move || {
                    let _com = unsafe {
                        windows::Win32::System::Com::CoInitializeEx(
                            None,
                            windows::Win32::System::Com::COINIT_MULTITHREADED,
                        )
                    };
                    let enumerator = match DeviceEnumerator::new() {
                        Ok(e) => e,
                        Err(e) => {
                            tracing::warn!("WASAPI DeviceEnumerator failed: {e}");
                            return;
                        }
                    };
                    let device = match enumerator.get_default_device(Direction::Render) {
                        Ok(d) => d,
                        Err(e) => {
                            tracing::warn!("WASAPI default render device unavailable: {e}");
                            return;
                        }
                    };
                    let mut client = match device.get_iaudioclient() {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!("WASAPI get_iaudioclient failed: {e}");
                            return;
                        }
                    };
                    let fmt = match client.get_mixformat() {
                        Ok(f) => f,
                        Err(e) => {
                            tracing::warn!("WASAPI get_mixformat failed: {e}");
                            return;
                        }
                    };
                    let sample_rate = fmt.get_samplespersec();
                    let channels = fmt.get_nchannels();
                    let is_float = matches!(fmt.get_subformat(), Ok(SampleType::Float));
                    let (default_period, _) = match client.get_device_period() {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!("WASAPI get_device_period failed: {e}");
                            return;
                        }
                    };
                    let mode = StreamMode::PollingShared {
                        autoconvert: true,
                        buffer_duration_hns: default_period.max(200_000),
                    };
                    if let Err(e) = client.initialize_client(&fmt, Direction::Capture, mode, None) {
                        tracing::warn!("WASAPI initialize_client failed: {e}");
                        return;
                    }
                    let cap = match client.get_audiocaptureclient() {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!("WASAPI get_audiocaptureclient failed: {e}");
                            return;
                        }
                    };
                    if let Err(e) = client.start_stream() {
                        tracing::warn!("WASAPI start_stream failed: {e}");
                        return;
                    }

                    let mut opus_enc = match OpusEncoder::new(
                        OPUS_SAMPLE_RATE,
                        OPUS_CHANNELS,
                        Application::RestrictedLowDelay,
                    ) {
                        Ok(mut e) => {
                            e.bitrate_bps = OPUS_BITRATE_BPS;
                            tracing::info!(
                                sample_rate = OPUS_SAMPLE_RATE,
                                channels = OPUS_CHANNELS,
                                bitrate_bps = OPUS_BITRATE_BPS,
                                "WASAPI loopback using pure-Rust Opus low-delay encoder"
                            );
                            Some(e)
                        }
                        Err(e) => {
                            tracing::warn!("Opus encoder init failed, falling back to PCM i16: {e:?}");
                            None
                        }
                    };
                    let mut opus_accum: Vec<f32> = Vec::with_capacity(OPUS_FRAME_SAMPLES * OPUS_CHANNELS * 4);
                    let mut resampled: Vec<f32> = Vec::with_capacity(OPUS_FRAME_SAMPLES * OPUS_CHANNELS * 2);
                    let mut opus_pkt = [0u8; OPUS_MAX_PACKET_BYTES];
                    let frame_len_interleaved = OPUS_FRAME_SAMPLES * OPUS_CHANNELS;

                    let start = Instant::now();
                    let mut buf_deque = VecDeque::new();
                    while !stop_flag.load(Ordering::Relaxed) {
                        if cap.read_from_device_to_deque(&mut buf_deque).is_ok()
                            && !buf_deque.is_empty()
                        {
                            let raw: Vec<u8> = buf_deque.drain(..).collect();
                            if let Some(enc) = opus_enc.as_mut() {
                                let src_fmt = if is_float {
                                    AudioFormat::PcmF32Le
                                } else {
                                    AudioFormat::PcmI16Le
                                };
                                resample_and_remix_pcm(
                                    src_fmt,
                                    &raw,
                                    sample_rate,
                                    channels,
                                    OPUS_SAMPLE_RATE as u32,
                                    OPUS_CHANNELS as u16,
                                    &mut resampled,
                                );
                                opus_accum.extend_from_slice(&resampled);
                                while opus_accum.len() >= frame_len_interleaved {
                                    match enc.encode(
                                        &opus_accum[..frame_len_interleaved],
                                        OPUS_FRAME_SAMPLES,
                                        &mut opus_pkt,
                                    ) {
                                        Ok(n) if n > 0 => {
                                            let chunk = RawAudioChunk {
                                                sample_rate: OPUS_SAMPLE_RATE as u32,
                                                channels: OPUS_CHANNELS as u16,
                                                timestamp_us: start.elapsed().as_micros() as u64,
                                                format: AudioFormat::Opus,
                                                data: opus_pkt[..n].to_vec(),
                                            };
                                            let _ = audio_tx.try_send(chunk);
                                        }
                                        Ok(_) => {}
                                        Err(e) => {
                                            tracing::debug!("Opus encode frame failed: {e:?}");
                                        }
                                    }
                                    opus_accum.drain(..frame_len_interleaved);
                                }
                            } else {
                                // Fallback: compact 16-bit PCM (50% less bandwidth than raw f32)
                                let data = if is_float {
                                    quantize_f32_le_to_i16_le(&raw)
                                } else {
                                    raw
                                };
                                let chunk = RawAudioChunk {
                                    sample_rate,
                                    channels,
                                    timestamp_us: start.elapsed().as_micros() as u64,
                                    format: AudioFormat::PcmI16Le,
                                    data,
                                };
                                let _ = audio_tx.try_send(chunk);
                            }
                        }
                        thread::sleep(std::time::Duration::from_millis(8));
                    }
                    let _ = client.stop_stream();
                })
                .map_err(|e| CoreError::Provider(format!("failed to spawn WASAPI thread: {e}")))?;

            self.worker = Some(handle);
            Ok(())
        }

        fn stop(&mut self) -> Result<(), CoreError> {
            self.stop_flag.store(true, Ordering::Relaxed);
            if let Some(h) = self.worker.take() {
                let _ = h.join();
            }
            Ok(())
        }
    }

    impl Drop for WasapiLoopbackSource {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }

    /// `cpal`-backed audio playback sink implementing `AudioSink` with Opus decoding,
    /// resampling, channel remapping, and a low-latency (~160 ms) jitter buffer.
    pub struct CpalAudioSink {
        ring: Arc<Mutex<VecDeque<f32>>>,
        scratch: Vec<f32>,
        opus_decoder: Option<OpusDecoder>,
        opus_pcm_scratch: Vec<f32>,
        stream: Option<cpal::Stream>,
        target_rate: u32,
        target_channels: u16,
    }

    unsafe impl Send for CpalAudioSink {}
    unsafe impl Sync for CpalAudioSink {}

    impl CpalAudioSink {
        pub fn new() -> Result<Self, CoreError> {
            let host = cpal::default_host();
            let device = host
                .default_output_device()
                .ok_or_else(|| CoreError::Provider("no default audio output device".into()))?;
            let config = device
                .default_output_config()
                .map_err(|e| CoreError::Provider(format!("cpal default_output_config failed: {e}")))?;
            let target_rate = config.sample_rate();
            let target_channels = config.channels();
            let max_cap = ((target_rate as usize) * (target_channels as usize) * 16) / 100;
            let ring = Arc::new(Mutex::new(VecDeque::<f32>::with_capacity(max_cap)));
            let ring_cb = ring.clone();

            let stream = match config.sample_format() {
                cpal::SampleFormat::F32 => device.build_output_stream(
                    config.into(),
                    move |data: &mut [f32], _| {
                        let mut guard = ring_cb.lock().unwrap_or_else(|e| e.into_inner());
                        for sample in data.iter_mut() {
                            *sample = guard.pop_front().unwrap_or(0.0);
                        }
                    },
                    |err| tracing::warn!("cpal output stream error: {err}"),
                    None,
                ),
                cpal::SampleFormat::I16 => device.build_output_stream(
                    config.into(),
                    move |data: &mut [i16], _| {
                        let mut guard = ring_cb.lock().unwrap_or_else(|e| e.into_inner());
                        for sample in data.iter_mut() {
                            let f = guard.pop_front().unwrap_or(0.0).clamp(-1.0, 1.0);
                            *sample = (f * f32::from(i16::MAX)) as i16;
                        }
                    },
                    |err| tracing::warn!("cpal output stream error: {err}"),
                    None,
                ),
                other => {
                    return Err(CoreError::Provider(format!(
                        "unsupported cpal sample format: {other:?}"
                    )));
                }
            }
            .map_err(|e| CoreError::Provider(format!("cpal build_output_stream failed: {e}")))?;

            stream
                .play()
                .map_err(|e| CoreError::Provider(format!("cpal stream play failed: {e}")))?;

            Ok(Self {
                ring,
                scratch: Vec::with_capacity(4096),
                opus_decoder: None,
                opus_pcm_scratch: vec![0.0f32; OPUS_MAX_DECODE_FRAMES * OPUS_CHANNELS],
                stream: Some(stream),
                target_rate,
                target_channels,
            })
        }
    }

    impl AudioSink for CpalAudioSink {
        fn push_audio(
            &mut self,
            sample_rate: u32,
            channels: u16,
            format: AudioFormat,
            pcm_bytes: &[u8],
        ) -> Result<(), CoreError> {
            if format == AudioFormat::Opus {
                if self.opus_decoder.is_none() {
                    let dec = OpusDecoder::new(OPUS_SAMPLE_RATE, OPUS_CHANNELS)
                        .map_err(|e| CoreError::Provider(format!("Opus decoder init failed: {e:?}")))?;
                    self.opus_decoder = Some(dec);
                }
                let dec = self.opus_decoder.as_mut().expect("opus decoder initialized");
                let decoded_frames = match dec.decode(
                    pcm_bytes,
                    OPUS_MAX_DECODE_FRAMES,
                    &mut self.opus_pcm_scratch,
                ) {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::debug!("Opus decode packet failed: {e:?}");
                        return Ok(());
                    }
                };
                if decoded_frames == 0 {
                    return Ok(());
                }
                let total_samples = decoded_frames * OPUS_CHANNELS;
                resample_and_remix_f32(
                    &self.opus_pcm_scratch[..total_samples],
                    OPUS_SAMPLE_RATE as u32,
                    OPUS_CHANNELS as u16,
                    self.target_rate,
                    self.target_channels,
                    &mut self.scratch,
                );
            } else {
                resample_and_remix_pcm(
                    format,
                    pcm_bytes,
                    sample_rate,
                    channels,
                    self.target_rate,
                    self.target_channels,
                    &mut self.scratch,
                );
            }
            if self.scratch.is_empty() {
                return Ok(());
            }
            let mut guard = self.ring.lock().unwrap_or_else(|e| e.into_inner());
            // Keep max jitter buffer tight (~160 ms) to avoid 1-second audio lag behind video
            let max_samples = ((self.target_rate as usize) * (self.target_channels as usize) * 16) / 100;
            for &s in &self.scratch {
                if guard.len() >= max_samples {
                    guard.pop_front();
                }
                guard.push_back(s);
            }
            Ok(())
        }

        fn stop(&mut self) -> Result<(), CoreError> {
            self.stream.take();
            if let Ok(mut guard) = self.ring.lock() {
                guard.clear();
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use imp::{CpalAudioSink, WasapiLoopbackSource};

#[cfg(test)]
mod tests {
    use super::*;
    use kconnect_proto::AudioFormat;

    #[test]
    fn quantize_f32_halves_size_and_clamps() {
        let mut bytes = Vec::new();
        for v in [0.0f32, 0.5, -1.0, 2.5, f32::NAN] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        let q = quantize_f32_le_to_i16_le(&bytes);
        assert_eq!(q.len(), 10);
        let samples: Vec<i16> = q
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect();
        assert_eq!(samples[0], 0);
        assert!(samples[1] > 16000 && samples[1] < 16500);
        assert_eq!(samples[2], -i16::MAX);
        assert_eq!(samples[3], i16::MAX);
        assert_eq!(samples[4], 0);
    }

    #[test]
    fn resample_and_remix_mono_24k_to_stereo_48k() {
        let mut pcm = Vec::new();
        for s in [0i16, 16000, 32000, 16000] {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
        let mut out = Vec::new();
        resample_and_remix_pcm(AudioFormat::PcmI16Le, &pcm, 24_000, 1, 48_000, 2, &mut out);
        // 4 mono frames at 24k -> 8 stereo frames at 48k = 16 f32 samples
        assert_eq!(out.len(), 16);
        // L and R channels match for mono source
        for pair in out.as_chunks::<2>().0 {
            assert!((pair[0] - pair[1]).abs() < 1e-6);
        }
        assert!(out[0].abs() < 1e-6);
        assert!(out[2] > 0.2 && out[2] < 0.3);
    }

    #[test]
    fn opus_low_delay_roundtrip_compresses_48khz_stereo() {
        use rusty_opus::{Application, OpusDecoder, OpusEncoder};
        const RATE: i32 = 48_000;
        const CH: usize = 2;
        const FRAME: usize = 960; // 20 ms

        let mut enc = OpusEncoder::new(RATE, CH, Application::RestrictedLowDelay)
            .expect("init opus encoder");
        enc.bitrate_bps = 64_000;
        let mut dec = OpusDecoder::new(RATE, CH).expect("init opus decoder");

        // 20 ms stereo 440 Hz sine wave (raw i16 PCM would be 960*2*2 = 3840 bytes)
        let mut pcm_in = vec![0.0f32; FRAME * CH];
        for i in 0..FRAME {
            let s = ((i as f32) * 440.0 * core::f32::consts::TAU / (RATE as f32)).sin() * 0.5;
            pcm_in[i * 2] = s;
            pcm_in[i * 2 + 1] = s;
        }
        let mut pkt = [0u8; 1500];
        let encoded_len = enc.encode(&pcm_in, FRAME, &mut pkt).expect("opus encode");
        // Verify massive compression vs raw i16 PCM (3840 bytes)
        assert!(encoded_len > 10 && encoded_len < 400, "unexpected Opus pkt len: {encoded_len}");

        let mut pcm_out = vec![0.0f32; FRAME * CH];
        let decoded_frames = dec
            .decode(&pkt[..encoded_len], FRAME, &mut pcm_out)
            .expect("opus decode");
        assert_eq!(decoded_frames, FRAME);
        let energy: f32 = pcm_out.iter().map(|s| s * s).sum::<f32>() / (pcm_out.len() as f32);
        assert!(energy > 0.01, "expected audible decoded signal energy, got {energy}");
    }
}
