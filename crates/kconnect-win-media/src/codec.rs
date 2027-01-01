#[cfg(windows)]
mod imp {
    use kconnect_core::{CoreError, DecodedBgraFrame, EncodedVideoFrame, VideoCodec};
    use openh264::OpenH264API;
    use openh264::decoder::{Decoder, DecoderConfig};
    use openh264::encoder::{
        BitRate, Complexity, Encoder, EncoderConfig, FrameRate, FrameType, IntraFramePeriod,
        QpRange, RateControlMode, UsageType, VuiConfig,
    };
    use openh264::formats::{BGRA8Source, BgraSliceU8, RGB8Source, RGBSource, YUVBuffer, YUVSource};
    use windows::Win32::Media::MediaFoundation::{
        MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE, MFStartup, MFShutdown, MFTEnumEx,
        MF_VERSION,
    };
    use windows::Win32::System::Com::CoTaskMemFree;

    /// Default maximum software encode width (`2560px` QHD) for crisp desktop text;
    /// hardware GPU MFTs can encode up to 4K (`3840px`) on unconstrained LAN/P2P links.
    const DEFAULT_MAX_ENCODE_WIDTH: u32 = 2560;
    const HW_NATIVE_MAX_ENCODE_WIDTH: u32 = 3840;

    /// Check whether a Windows Media Foundation hardware H.264 encoder MFT is available
    /// on this GPU (optional acceleration probe; software OpenH264 remains universal fallback).
    pub fn probe_media_foundation_hw_h264() -> bool {
        unsafe {
            if MFStartup(MF_VERSION, 0).is_err() {
                return false;
            }
            let mut activates = std::ptr::null_mut();
            let mut count = 0u32;
            let res = MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE,
                None,
                None,
                &mut activates,
                &mut count,
            );
            if !activates.is_null() {
                CoTaskMemFree(Some(activates.cast()));
            }
            let _ = MFShutdown();
            res.is_ok() && count > 0
        }
    }

    /// Crisp bilinear aspect-preserving downscale for BGRA8 buffers (no blocky nearest-neighbor).
    pub fn downscale_bgra_bilinear(
        src: &[u8],
        src_w: usize,
        src_h: usize,
        src_stride: usize,
        dst_w: usize,
        dst_h: usize,
        dst: &mut Vec<u8>,
    ) {
        if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
            dst.clear();
            return;
        }
        let min_stride = src_w * 4;
        if src_stride < min_stride || src.len() < (src_h - 1) * src_stride + min_stride {
            dst.clear();
            return;
        }

        dst.resize(dst_w * dst_h * 4, 0);
        let x_ratio = ((src_w - 1) as u32) << 16;
        let y_ratio = ((src_h - 1) as u32) << 16;
        let dx = x_ratio / (dst_w as u32);
        let dy = y_ratio / (dst_h as u32);

        let mut fy = 0u32;
        for y in 0..dst_h {
            let sy = (fy >> 16) as usize;
            let wy = (fy >> 8) & 0xFF;
            let iwy = 256 - wy;
            let sy1 = (sy + 1).min(src_h - 1);
            let row0 = &src[sy * src_stride..sy * src_stride + min_stride];
            let row1 = &src[sy1 * src_stride..sy1 * src_stride + min_stride];
            let dst_row = &mut dst[y * dst_w * 4..(y + 1) * dst_w * 4];

            let mut fx = 0u32;
            for dst_px in dst_row.chunks_exact_mut(4) {
                let sx = (fx >> 16) as usize;
                let wx = (fx >> 8) & 0xFF;
                let iwx = 256 - wx;
                let sx1 = (sx + 1).min(src_w - 1);

                let o0 = sx * 4;
                let o1 = sx1 * 4;

                let w00 = iwx * iwy;
                let w10 = wx * iwy;
                let w01 = iwx * wy;
                let w11 = wx * wy;

                let p00 = &row0[o0..o0 + 4];
                let p10 = &row0[o1..o1 + 4];
                let p01 = &row1[o0..o0 + 4];
                let p11 = &row1[o1..o1 + 4];

                dst_px[0] = ((u32::from(p00[0]) * w00
                    + u32::from(p10[0]) * w10
                    + u32::from(p01[0]) * w01
                    + u32::from(p11[0]) * w11)
                    >> 16) as u8;
                dst_px[1] = ((u32::from(p00[1]) * w00
                    + u32::from(p10[1]) * w10
                    + u32::from(p01[1]) * w01
                    + u32::from(p11[1]) * w11)
                    >> 16) as u8;
                dst_px[2] = ((u32::from(p00[2]) * w00
                    + u32::from(p10[2]) * w10
                    + u32::from(p01[2]) * w01
                    + u32::from(p11[2]) * w11)
                    >> 16) as u8;
                dst_px[3] = 255;

                fx += dx;
            }
            fy += dy;
        }
    }

    #[derive(Copy, Clone)]
    struct StridedBgraSource<'a> {
        data: &'a [u8],
        dimensions: (usize, usize),
        padded_width_px: usize,
    }

    impl RGBSource for StridedBgraSource<'_> {
        fn dimensions(&self) -> (usize, usize) {
            self.dimensions
        }

        fn pixel_f32(&self, x: usize, y: usize) -> (f32, f32, f32) {
            let offset = (y * self.padded_width_px + x) * 4;
            (
                f32::from(self.data[offset + 2]),
                f32::from(self.data[offset + 1]),
                f32::from(self.data[offset]),
            )
        }
    }

    impl RGB8Source for StridedBgraSource<'_> {
        fn dimensions_padded(&self) -> (usize, usize) {
            (self.padded_width_px, self.dimensions.1)
        }

        fn rgb8_data(&self) -> &[u8] {
            self.data
        }

        fn pixel_stride(&self) -> usize {
            4
        }

        fn rgb_channel_offsets(&self) -> (usize, usize, usize) {
            (2, 1, 0)
        }
    }

    impl BGRA8Source for StridedBgraSource<'_> {}

    /// Software H.264 encoder/decoder using `openh264 0.9.10` tuned for crisp text & low relay latency.
    pub struct OpenH264Codec {
        encoder: Encoder,
        decoder: Decoder,
        yuv_scratch: Option<YUVBuffer>,
        scale_scratch: Vec<u8>,
        hw_available: bool,
        current_kbps: u32,
        current_fps: u8,
        max_encode_width: u32,
    }

    impl OpenH264Codec {
        fn encoder_threads() -> u16 {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 4) as u16)
                .unwrap_or(2)
        }

        fn build_encoder(target_bitrate_kbps: u32, target_fps: u8) -> Result<(Encoder, u32, u8), CoreError> {
            let api = OpenH264API::from_source();
            let clamped_kbps = target_bitrate_kbps.clamp(400, 40_000);
            let clamped_fps = target_fps.clamp(10, 60);
            // Multi-slice (48 KB) unlocks OpenH264's multi-threaded encoder (~4.3x faster than single-slice);
            // CameraVideoRealTime + Complexity::Low avoids OpenH264's 63ms/frame single-threaded VAA screen-scroll pass
            // while tighter QP bands keep desktop text razor-sharp at 60+ FPS under BT.601 limited-range.
            let qp_range = if clamped_kbps >= 12_000 {
                QpRange::new(6, 18)
            } else if clamped_kbps >= 6_000 {
                QpRange::new(8, 22)
            } else {
                QpRange::new(12, 26)
            };
            let enc_cfg = EncoderConfig::new()
                .bitrate(BitRate::from_bps(clamped_kbps.saturating_mul(1000)))
                .max_frame_rate(FrameRate::from_hz(f32::from(clamped_fps)))
                .usage_type(UsageType::CameraVideoRealTime)
                .rate_control_mode(RateControlMode::Quality)
                .complexity(Complexity::Low)
                .qp(qp_range)
                .skip_frames(false)
                .adaptive_quantization(false)
                .scene_change_detect(true)
                .background_detection(false)
                .intra_frame_period(IntraFramePeriod::from_num_frames(300))
                .max_slice_len(48_000)
                .vui(VuiConfig::bt601())
                .num_threads(Self::encoder_threads());
            let encoder = Encoder::with_api_config(api, enc_cfg)
                .map_err(|e| CoreError::Provider(format!("OpenH264 encoder init failed: {e}")))?;
            Ok((encoder, clamped_kbps, clamped_fps))
        }

        pub fn new(target_bitrate_kbps: u32, target_fps: u8) -> Result<Self, CoreError> {
            let (encoder, current_kbps, current_fps) =
                Self::build_encoder(target_bitrate_kbps, target_fps)?;
            let decoder = Decoder::with_api_config(OpenH264API::from_source(), DecoderConfig::new())
                .map_err(|e| CoreError::Provider(format!("OpenH264 decoder init failed: {e}")))?;

            Ok(Self {
                encoder,
                decoder,
                yuv_scratch: None,
                scale_scratch: Vec::new(),
                hw_available: probe_media_foundation_hw_h264(),
                current_kbps,
                current_fps,
                max_encode_width: DEFAULT_MAX_ENCODE_WIDTH,
            })
        }

        #[must_use]
        pub const fn is_media_foundation_hw_available(&self) -> bool {
            self.hw_available
        }

        #[must_use]
        pub const fn current_bitrate_kbps(&self) -> u32 {
            self.current_kbps
        }

        #[must_use]
        pub const fn current_fps(&self) -> u8 {
            self.current_fps
        }

        #[must_use]
        pub const fn max_encode_width(&self) -> u32 {
            self.max_encode_width
        }

        /// Configure the maximum encode width (clamped to `640..=3840`, even-aligned).
        pub fn set_max_encode_width(&mut self, max_width: u32) {
            self.max_encode_width = max_width.clamp(640, HW_NATIVE_MAX_ENCODE_WIDTH) & !1;
        }

        /// Force the next encoded frame to be an IDR keyframe.
        pub fn force_keyframe(&mut self) {
            self.encoder.force_intra_frame();
        }

        /// Alias for `force_keyframe` matching OpenH264 terminology.
        pub fn force_intra_frame(&mut self) {
            self.encoder.force_intra_frame();
        }

        /// Dynamically reconfigure target bitrate and FPS with hysteresis to avoid
        /// unnecessary encoder resets on minor bandwidth jitter.
        pub fn reconfigure_bitrate(&mut self, kbps: u32, fps: u8) -> Result<(), CoreError> {
            let target_kbps = kbps.clamp(400, 40_000);
            let target_fps = fps.clamp(10, 60);
            let kbps_delta_pct = (target_kbps.abs_diff(self.current_kbps) * 100) / self.current_kbps.max(1);
            if kbps_delta_pct < 25 && target_fps.abs_diff(self.current_fps) < 10 {
                return Ok(());
            }

            let (mut new_encoder, actual_kbps, actual_fps) =
                Self::build_encoder(target_kbps, target_fps)?;
            new_encoder.force_intra_frame();
            self.encoder = new_encoder;
            self.current_kbps = actual_kbps;
            self.current_fps = actual_fps;
            Ok(())
        }

        /// Decode H.264 Annex-B NAL bytes into tightly packed planar I420 (`Y(w*h) || U(w*h/4) || V(w*h/4)`),
        /// reusing caller-owned capacity in `out_buf` to minimize WebView2 IPC & heap overhead.
        pub fn decode_i420_into(
            &mut self,
            nal_bytes: &[u8],
            out_buf: &mut Vec<u8>,
        ) -> Result<Option<(u32, u32)>, CoreError> {
            let Some(yuv) = self
                .decoder
                .decode(nal_bytes)
                .map_err(|e| CoreError::Provider(format!("OpenH264 decode failed: {e}")))?
            else {
                return Ok(None);
            };
            let (w, h) = yuv.dimensions();
            let cw = w / 2;
            let ch = h / 2;
            let y_len = w * h;
            let uv_len = cw * ch;
            let required = y_len + uv_len * 2;
            out_buf.resize(required, 0);

            let (sy, su, sv) = yuv.strides();
            let y_src = yuv.y();
            let u_src = yuv.u();
            let v_src = yuv.v();

            let (y_dst, uv_dst) = out_buf.split_at_mut(y_len);
            let (u_dst, v_dst) = uv_dst.split_at_mut(uv_len);

            if sy == w && y_src.len() >= y_len {
                y_dst.copy_from_slice(&y_src[..y_len]);
            } else {
                for row in 0..h {
                    let src_off = row * sy;
                    let dst_off = row * w;
                    y_dst[dst_off..dst_off + w].copy_from_slice(&y_src[src_off..src_off + w]);
                }
            }

            if su == cw && u_src.len() >= uv_len {
                u_dst.copy_from_slice(&u_src[..uv_len]);
            } else {
                for row in 0..ch {
                    let src_off = row * su;
                    let dst_off = row * cw;
                    u_dst[dst_off..dst_off + cw].copy_from_slice(&u_src[src_off..src_off + cw]);
                }
            }

            if sv == cw && v_src.len() >= uv_len {
                v_dst.copy_from_slice(&v_src[..uv_len]);
            } else {
                for row in 0..ch {
                    let src_off = row * sv;
                    let dst_off = row * cw;
                    v_dst[dst_off..dst_off + cw].copy_from_slice(&v_src[src_off..src_off + cw]);
                }
            }

            Ok(Some((w as u32, h as u32)))
        }

        /// Decode H.264 Annex-B NAL bytes into a caller-owned RGBA8 buffer (`out_buf`),
        /// reusing existing capacity to avoid per-frame multi-megabyte heap allocations.
        pub fn decode_rgba_into(
            &mut self,
            nal_bytes: &[u8],
            out_buf: &mut Vec<u8>,
        ) -> Result<Option<(u32, u32)>, CoreError> {
            let Some(yuv) = self
                .decoder
                .decode(nal_bytes)
                .map_err(|e| CoreError::Provider(format!("OpenH264 decode failed: {e}")))?
            else {
                return Ok(None);
            };
            let (w, h) = yuv.dimensions();
            let required = w * h * 4;
            out_buf.resize(required, 0);
            yuv.write_rgba8(out_buf);
            Ok(Some((w as u32, h as u32)))
        }

        /// Decode H.264 Annex-B NAL bytes directly to RGBA8 without extra BGRA/RGBA swaps.
        pub fn decode_rgba(&mut self, nal_bytes: &[u8]) -> Result<Option<DecodedBgraFrame>, CoreError> {
            let mut rgba = Vec::new();
            let Some((w, h)) = self.decode_rgba_into(nal_bytes, &mut rgba)? else {
                return Ok(None);
            };
            Ok(Some(DecodedBgraFrame {
                width: w,
                height: h,
                bgra: rgba,
            }))
        }
    }

    impl VideoCodec for OpenH264Codec {
        fn encode_bgra(
            &mut self,
            width: u32,
            height: u32,
            stride: u32,
            bgra: &[u8],
            force_idr: bool,
        ) -> Result<EncodedVideoFrame, CoreError> {
            let src_w = (width as usize) & !1;
            let src_h = (height as usize) & !1;
            if src_w < 2 || src_h < 2 {
                return Err(CoreError::Provider("frame dimensions too small for H.264".into()));
            }
            let min_row_bytes = src_w * 4;
            let stride_usize = stride as usize;
            if stride_usize < min_row_bytes || bgra.len() < stride_usize * (src_h - 1) + min_row_bytes {
                return Err(CoreError::Provider("BGRA buffer smaller than dimensions".into()));
            }

            let max_sw_w = (self.max_encode_width as usize) & !1;
            let (enc_w, enc_h) = if src_w > max_sw_w {
                let target_w = max_sw_w;
                let target_h = ((src_h * target_w) / src_w).max(2) & !1;
                downscale_bgra_bilinear(
                    bgra,
                    src_w,
                    src_h,
                    stride_usize,
                    target_w,
                    target_h,
                    &mut self.scale_scratch,
                );
                let bgra_src = BgraSliceU8::new(self.scale_scratch.as_slice(), (target_w, target_h));
                match &mut self.yuv_scratch {
                    Some(existing) if existing.dimensions() == (target_w, target_h) => {
                        existing.read_bgra8(bgra_src);
                    }
                    slot => {
                        *slot = Some(YUVBuffer::from_bgra8_source(bgra_src));
                    }
                }
                (target_w, target_h)
            } else if stride_usize == min_row_bytes && bgra.len() == min_row_bytes * src_h {
                let bgra_src = BgraSliceU8::new(bgra, (src_w, src_h));
                match &mut self.yuv_scratch {
                    Some(existing) if existing.dimensions() == (src_w, src_h) => {
                        existing.read_bgra8(bgra_src);
                    }
                    slot => {
                        *slot = Some(YUVBuffer::from_bgra8_source(bgra_src));
                    }
                }
                (src_w, src_h)
            } else if stride_usize % 4 == 0 {
                let padded_w_px = stride_usize / 4;
                let needed = ((src_h - 1) * padded_w_px + src_w) * 4;
                let bgra_src = StridedBgraSource {
                    data: &bgra[..needed],
                    dimensions: (src_w, src_h),
                    padded_width_px: padded_w_px,
                };
                match &mut self.yuv_scratch {
                    Some(existing) if existing.dimensions() == (src_w, src_h) => {
                        existing.read_bgra8(bgra_src);
                    }
                    slot => {
                        *slot = Some(YUVBuffer::from_bgra8_source(bgra_src));
                    }
                }
                (src_w, src_h)
            } else {
                self.scale_scratch.clear();
                self.scale_scratch.reserve(min_row_bytes * src_h);
                for row in 0..src_h {
                    let start = row * stride_usize;
                    self.scale_scratch
                        .extend_from_slice(&bgra[start..start + min_row_bytes]);
                }
                let bgra_src = BgraSliceU8::new(self.scale_scratch.as_slice(), (src_w, src_h));
                match &mut self.yuv_scratch {
                    Some(existing) if existing.dimensions() == (src_w, src_h) => {
                        existing.read_bgra8(bgra_src);
                    }
                    slot => {
                        *slot = Some(YUVBuffer::from_bgra8_source(bgra_src));
                    }
                }
                (src_w, src_h)
            };

            let yuv = self.yuv_scratch.as_ref().expect("yuv_scratch initialized");

            if force_idr {
                self.encoder.force_intra_frame();
            }

            let bs = self
                .encoder
                .encode(yuv)
                .map_err(|e| CoreError::Provider(format!("OpenH264 encode failed: {e}")))?;
            let frame_type = bs.frame_type();
            let data = bs.to_vec();
            if matches!(frame_type, FrameType::Skip | FrameType::Invalid) || data.is_empty() {
                return Err(CoreError::Provider(format!(
                    "OpenH264 skipped frame or produced empty bitstream ({frame_type:?})"
                )));
            }
            let is_keyframe = matches!(frame_type, FrameType::IDR | FrameType::I);

            Ok(EncodedVideoFrame {
                width: enc_w as u32,
                height: enc_h as u32,
                is_keyframe,
                data,
            })
        }

        fn decode_h264(&mut self, nal_bytes: &[u8]) -> Result<Option<DecodedBgraFrame>, CoreError> {
            let Some(mut frame) = self.decode_rgba(nal_bytes)? else {
                return Ok(None);
            };
            for px in frame.bgra.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
            }
            Ok(Some(frame))
        }
    }

    const HW_MAX_CONSECUTIVE_ERRORS: u8 = 3;

    #[inline]
    pub(super) fn should_fallback_on_hw_error(consecutive_errors: &mut u8) -> bool {
        *consecutive_errors = consecutive_errors.saturating_add(1);
        *consecutive_errors >= HW_MAX_CONSECUTIVE_ERRORS
    }

    /// Hybrid H.264 encoder: prefers GPU hardware Media Foundation MFT (AMD AMF / NVIDIA NVENC /
    /// Intel QuickSync) for ultra-low latency and minimal CPU load, with automatic transparent
    /// fallback to tuned multi-slice OpenH264 software encoding.
    pub struct HybridH264Encoder {
        hw: Option<crate::mf_codec::MfHwH264Encoder>,
        sw: Option<OpenH264Codec>,
        hw_failed: bool,
        hw_produced_any: bool,
        hw_consecutive_errors: u8,
        hw_consecutive_empty: u8,
        target_bitrate_kbps: u32,
        target_fps: u8,
        max_encode_width: u32,
        scale_scratch: Vec<u8>,
        backend_label: String,
    }

    impl HybridH264Encoder {
        #[must_use]
        pub fn new(target_bitrate_kbps: u32, target_fps: u8) -> Self {
            Self {
                hw: None,
                sw: None,
                hw_failed: false,
                hw_produced_any: false,
                hw_consecutive_errors: 0,
                hw_consecutive_empty: 0,
                target_bitrate_kbps: target_bitrate_kbps.clamp(400, 40_000),
                target_fps: target_fps.clamp(10, 60),
                max_encode_width: DEFAULT_MAX_ENCODE_WIDTH,
                scale_scratch: Vec::new(),
                backend_label: "uninitialized".into(),
            }
        }

        #[must_use]
        pub fn backend_name(&self) -> &str {
            &self.backend_label
        }

        #[must_use]
        pub const fn max_encode_width(&self) -> u32 {
            self.max_encode_width
        }

        /// Propagate adaptive maximum encode width (`640..=3840`, even-aligned) to both HW and SW encoders.
        pub fn set_max_encode_width(&mut self, max_width: u32) {
            let clamped = max_width.clamp(640, HW_NATIVE_MAX_ENCODE_WIDTH) & !1;
            self.max_encode_width = clamped;
            if let Some(sw) = self.sw.as_mut() {
                sw.set_max_encode_width(clamped);
            }
        }

        pub fn reconfigure_bitrate(&mut self, kbps: u32, fps: u8) -> Result<(), CoreError> {
            self.target_bitrate_kbps = kbps.clamp(400, 40_000);
            self.target_fps = fps.clamp(10, 60);
            if let Some(hw) = self.hw.as_mut() {
                let _ = hw.reconfigure_bitrate(self.target_bitrate_kbps, self.target_fps);
            }
            if let Some(sw) = self.sw.as_mut() {
                let _ = sw.reconfigure_bitrate(self.target_bitrate_kbps, self.target_fps);
            }
            Ok(())
        }

        fn ensure_sw(&mut self) -> Result<&mut OpenH264Codec, CoreError> {
            if self.sw.is_none() {
                let mut sw = OpenH264Codec::new(self.target_bitrate_kbps, self.target_fps)?;
                sw.set_max_encode_width(self.max_encode_width);
                self.sw = Some(sw);
                self.backend_label = "OpenH264".into();
                tracing::info!(
                    bitrate_kbps = self.target_bitrate_kbps,
                    fps = self.target_fps,
                    max_encode_width = self.max_encode_width,
                    "Host video encoder active: OpenH264 (software fallback)"
                );
            }
            Ok(self.sw.as_mut().expect("sw encoder initialized"))
        }

        pub fn encode_bgra(
            &mut self,
            width: u32,
            height: u32,
            stride: u32,
            bgra: &[u8],
            force_idr: bool,
        ) -> Result<Option<EncodedVideoFrame>, CoreError> {
            let src_w = (width as usize) & !1;
            let src_h = (height as usize) & !1;
            if src_w < 16 || src_h < 16 {
                return Err(CoreError::Provider("frame dimensions too small for H.264".into()));
            }
            // Hardware GPU MFTs support native 4K (3840px) when unconstrained (>= 2560),
            // and scale down cleanly when congestion adaptation lowers max_encode_width.
            let hw_cap_w = if self.max_encode_width >= DEFAULT_MAX_ENCODE_WIDTH {
                HW_NATIVE_MAX_ENCODE_WIDTH as usize
            } else {
                (self.max_encode_width as usize) & !1
            };
            let (enc_w, enc_h, use_scaled) = if src_w > hw_cap_w {
                let tw = hw_cap_w & !1;
                let th = ((src_h * tw) / src_w).max(16) & !1;
                (tw as u32, th as u32, true)
            } else {
                (src_w as u32, src_h as u32, false)
            };

            if !self.hw_failed {
                let needs_init = match self.hw.as_ref() {
                    Some(hw) => hw.dimensions() != (enc_w, enc_h),
                    None => true,
                };
                if needs_init {
                    self.hw.take();
                    self.hw_consecutive_errors = 0;
                    self.hw_consecutive_empty = 0;
                    self.hw_produced_any = false;
                    match crate::mf_codec::MfHwH264Encoder::new(
                        enc_w,
                        enc_h,
                        self.target_bitrate_kbps,
                        self.target_fps,
                    ) {
                        Ok(hw) => {
                            self.backend_label = hw.adapter_name().to_string();
                            tracing::info!(
                                backend = %self.backend_label,
                                width = enc_w,
                                height = enc_h,
                                bitrate_kbps = self.target_bitrate_kbps,
                                fps = self.target_fps,
                                "Host video encoder active: GPU Hardware H.264"
                            );
                            self.hw = Some(hw);
                        }
                        Err(e) => {
                            tracing::warn!("GPU HW H.264 init unavailable, falling back to OpenH264: {e}");
                            self.hw_failed = true;
                        }
                    }
                }

                if let Some(hw) = self.hw.as_mut() {
                    let res = if use_scaled {
                        downscale_bgra_bilinear(
                            bgra,
                            src_w,
                            src_h,
                            stride as usize,
                            enc_w as usize,
                            enc_h as usize,
                            &mut self.scale_scratch,
                        );
                        hw.encode_bgra(
                            enc_w,
                            enc_h,
                            enc_w * 4,
                            &self.scale_scratch,
                            force_idr,
                        )
                    } else {
                        hw.encode_bgra(enc_w, enc_h, stride, bgra, force_idr)
                    };
                    match res {
                        Ok(Some(frame)) => {
                            self.hw_consecutive_errors = 0;
                            self.hw_consecutive_empty = 0;
                            self.hw_produced_any = true;
                            return Ok(Some(frame));
                        }
                        Ok(None) => {
                            self.hw_consecutive_empty = self.hw_consecutive_empty.saturating_add(1);
                            if self.hw_consecutive_empty >= 3 {
                                tracing::warn!(
                                    backend = %self.backend_label,
                                    consecutive_empty = self.hw_consecutive_empty,
                                    "GPU HW H.264 produced no output frames; falling back to OpenH264"
                                );
                                self.hw.take();
                                self.hw_failed = true;
                            } else {
                                return Ok(None);
                            }
                        }
                        Err(e) => {
                            if self.hw_produced_any
                                && !should_fallback_on_hw_error(&mut self.hw_consecutive_errors)
                            {
                                tracing::warn!(
                                    consecutive_errors = self.hw_consecutive_errors,
                                    "GPU HW H.264 transient encode error, retrying live instance: {e}"
                                );
                                return Err(e);
                            }
                            tracing::warn!(
                                backend = %self.backend_label,
                                "GPU HW H.264 encode failed, falling back to OpenH264: {e}"
                            );
                            self.hw.take();
                            self.hw_failed = true;
                        }
                    }
                }
            }

            let sw = self.ensure_sw()?;
            sw.encode_bgra(width, height, stride, bgra, force_idr).map(Some)
        }
    }

    /// Encode a raw BGRA desktop frame into a lossless 4:4:4 RGB24 PNG still refresh
    /// for crystal-clear static text (DeskRT-style). Returns `None` if dimensions are
    /// invalid, encoding fails, or the output exceeds `max_bytes`.
    pub fn encode_bgra_sharp_png(
        width: u32,
        height: u32,
        stride: u32,
        bgra: &[u8],
        max_bytes: usize,
    ) -> Option<Vec<u8>> {
        let w = width as usize;
        let h = height as usize;
        let st = stride as usize;
        if w == 0 || h == 0 || max_bytes == 0 {
            return None;
        }
        let min_row = w.checked_mul(4)?;
        if st < min_row || bgra.len() < (h - 1).checked_mul(st)?.checked_add(min_row)? {
            return None;
        }

        let mut rgb = Vec::with_capacity(w * h * 3);
        for row in 0..h {
            let src_row = &bgra[row * st..row * st + min_row];
            for px in src_row.chunks_exact(4) {
                rgb.push(px[2]);
                rgb.push(px[1]);
                rgb.push(px[0]);
            }
        }

        let mut out = Vec::with_capacity((max_bytes / 4).clamp(4096, 256 * 1024));
        {
            let mut encoder = png::Encoder::new(&mut out, width, height);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Fast);
            encoder.set_filter(png::Filter::Sub);
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&rgb).ok()?;
            writer.finish().ok()?;
        }

        if out.is_empty() || out.len() > max_bytes {
            None
        } else {
            Some(out)
        }
    }
}

#[cfg(windows)]
pub use imp::{
    HybridH264Encoder, OpenH264Codec, downscale_bgra_bilinear, encode_bgra_sharp_png,
    probe_media_foundation_hw_h264,
};

#[cfg(all(test, windows))]
mod tests {
    use super::imp::should_fallback_on_hw_error;
    use super::*;

    #[test]
    fn hybrid_hw_error_retries_three_times_and_resets() {
        let mut consecutive = 0u8;
        assert!(!should_fallback_on_hw_error(&mut consecutive));
        assert_eq!(consecutive, 1);
        assert!(!should_fallback_on_hw_error(&mut consecutive));
        assert_eq!(consecutive, 2);

        // Simulated Ok encode resets counter
        consecutive = 0;
        assert!(!should_fallback_on_hw_error(&mut consecutive));
        assert!(!should_fallback_on_hw_error(&mut consecutive));
        assert!(should_fallback_on_hw_error(&mut consecutive));
        assert_eq!(consecutive, 3);
    }

    #[test]
    fn encoder_bitrate_ceilings_match_40_mbps() {
        let codec = OpenH264Codec::new(45_000, 60).expect("init OpenH264Codec");
        assert_eq!(codec.current_bitrate_kbps(), 40_000);
        assert_eq!(codec.current_fps(), 60);

        let mut hybrid = HybridH264Encoder::new(45_000, 60);
        hybrid.reconfigure_bitrate(28_000, 60).expect("reconfigure hybrid");
    }

    #[test]
    fn encode_bgra_sharp_png_produces_valid_compact_png() {
        let w = 320u32;
        let h = 180u32;
        let mut bgra = vec![255u8; (w * h * 4) as usize];
        // Draw crisp black horizontal bars to simulate UI text lines
        for y in (20..160).step_by(12) {
            for x in 20..300 {
                let o = ((y * w + x) * 4) as usize;
                bgra[o] = 16;
                bgra[o + 1] = 24;
                bgra[o + 2] = 28;
            }
        }
        let png_bytes = encode_bgra_sharp_png(w, h, w * 4, &bgra, 1_500_000)
            .expect("expected valid sharp PNG bytes");
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png_bytes.len() < 16_000);
        // Enforces max_bytes ceiling cleanly
        assert!(encode_bgra_sharp_png(w, h, w * 4, &bgra, 8).is_none());
    }
}
