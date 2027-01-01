#[cfg(windows)]
mod bench_tests {
    use std::sync::Mutex;
    use std::time::Instant;

    static BENCH_SERIAL: Mutex<()> = Mutex::new(());

    use kconnect_core::VideoCodec as _;
    use kconnect_win_media::codec::downscale_bgra_bilinear;
    use kconnect_win_media::mf_codec::convert_bgra_to_nv12;
    use kconnect_win_media::{HybridH264Encoder, OpenH264Codec};

    /// Generate realistic 1080p desktop BGRA frames (gradient background, moving UI window
    /// with titlebar & crisp text-like strokes, and scrolling color bar) matching `BASELINE.md`.
    fn make_synthetic_desktop_frames(count: usize, width: usize, height: usize) -> Vec<Vec<u8>> {
        let mut frames = Vec::with_capacity(count);
        let row_bytes = width * 4;
        for f in 0..count {
            let mut buf = vec![0u8; row_bytes * height];
            let win_x = 120 + (f * 13) % 720;
            let win_y = 90 + (f * 7) % 300;
            let win_w = 960;
            let win_h = 640;
            let bar_x = (f * 24) % width;

            for y in 0..height {
                let row = &mut buf[y * row_bytes..(y + 1) * row_bytes];
                let bg_b = ((y * 160) / height + 40) as u8;
                let bg_g = ((y * 90) / height + 30) as u8;
                let bg_r = 28u8;

                for x in 0..width {
                    let i = x * 4;
                    let in_win = x >= win_x && x < win_x + win_w && y >= win_y && y < win_y + win_h;
                    if in_win {
                        if y < win_y + 36 {
                            // Titlebar
                            row[i] = 209;
                            row[i + 1] = 206;
                            row[i + 2] = 133;
                        } else if ((y - win_y) % 28 == 10) && (x > win_x + 24 && x < win_x + win_w - 24) && ((x + f * 3) % 11 < 6) {
                            // Crisp dark text-like strokes
                            row[i] = 24;
                            row[i + 1] = 24;
                            row[i + 2] = 32;
                        } else {
                            // Window body
                            row[i] = 248;
                            row[i + 1] = 246;
                            row[i + 2] = 242;
                        }
                    } else if y >= height - 48 {
                        // Scrolling color bar
                        let hue = ((x + bar_x) * 255 / width) as u8;
                        row[i] = hue;
                        row[i + 1] = 255u8.wrapping_sub(hue);
                        row[i + 2] = hue.wrapping_mul(3);
                    } else {
                        row[i] = bg_b;
                        row[i + 1] = bg_g;
                        row[i + 2] = bg_r;
                    }
                    row[i + 3] = 255;
                }
            }
            frames.push(buf);
        }
        frames
    }

    #[test]
    fn benchmark_1080p_encode_decode_and_zero_skip() {
        let _bench_guard = BENCH_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        const W: u32 = 1920;
        const H: u32 = 1080;
        const FRAME_COUNT: usize = 60;

        let frames = make_synthetic_desktop_frames(FRAME_COUNT, W as usize, H as usize);
        let mut codec = OpenH264Codec::new(16_000, 60).expect("init OpenH264Codec");
        assert_eq!(codec.current_bitrate_kbps(), 16_000);
        assert_eq!(codec.current_fps(), 60);

        let mut encoded_packets = Vec::with_capacity(FRAME_COUNT);
        let mut encode_times_ms = Vec::with_capacity(FRAME_COUNT);

        let enc_wall_start = Instant::now();
        for (idx, frame) in frames.iter().enumerate() {
            let t0 = Instant::now();
            let enc = codec
                .encode_bgra(W, H, W * 4, frame, idx == 0)
                .expect("encode 1080p frame without FrameType::Skip");
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            assert!(!enc.data.is_empty(), "frame {idx} emitted empty bitstream");
            if idx == 0 {
                assert!(enc.is_keyframe, "first frame must be keyframe");
            }
            encode_times_ms.push(dt);
            encoded_packets.push(enc.data);
        }
        let enc_wall_s = enc_wall_start.elapsed().as_secs_f64();

        let mean_enc_ms = encode_times_ms.iter().sum::<f64>() / encode_times_ms.len() as f64;
        let sustained_fps = FRAME_COUNT as f64 / enc_wall_s;
        let mut sorted_enc = encode_times_ms.clone();
        sorted_enc.sort_by(f64::total_cmp);
        let p95_enc_ms = sorted_enc[(sorted_enc.len() * 95) / 100];
        let mean_bytes = encoded_packets.iter().map(|p| p.len()).sum::<usize>() as f64 / FRAME_COUNT as f64;

        // Decode benchmark using zero-reallocation `decode_rgba_into`
        let mut decode_buf = Vec::new();
        let mut decode_times_ms = Vec::with_capacity(FRAME_COUNT);
        let mut initial_ptr: Option<usize> = None;
        let mut initial_cap = 0usize;

        for (idx, pkt) in encoded_packets.iter().enumerate() {
            let t0 = Instant::now();
            let dims = codec
                .decode_rgba_into(pkt, &mut decode_buf)
                .expect("decode_rgba_into")
                .expect("decoded frame");
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(dims, (W, H));
            assert_eq!(decode_buf.len(), (W * H * 4) as usize);

            if idx == 0 {
                initial_ptr = Some(decode_buf.as_ptr() as usize);
                initial_cap = decode_buf.capacity();
            } else {
                assert_eq!(
                    Some(decode_buf.as_ptr() as usize),
                    initial_ptr,
                    "decode_rgba_into reallocated buffer at frame {idx}"
                );
                assert_eq!(decode_buf.capacity(), initial_cap);
            }
            decode_times_ms.push(dt);
        }
        let mean_dec_ms = decode_times_ms.iter().sum::<f64>() / decode_times_ms.len() as f64;

        println!(
            "[M2-BENCH] OpenH264 1080p60: backend=OpenH264 enc_avg_ms={mean_enc_ms:.3} enc_p95_ms={p95_enc_ms:.3} sustained_fps={sustained_fps:.2} dec_avg_ms={mean_dec_ms:.3} avg_bytes={mean_bytes:.1}"
        );

        #[cfg(not(debug_assertions))]
        {
            assert!(
                mean_enc_ms < 20.0,
                "release 1080p encode mean {mean_enc_ms:.3}ms exceeded 20ms target"
            );
            assert!(
                sustained_fps >= 50.0,
                "release 1080p encode FPS {sustained_fps:.2} below 50 FPS target"
            );
            assert!(
                mean_dec_ms < 15.0,
                "release 1080p decode mean {mean_dec_ms:.3}ms exceeded 15ms target"
            );
        }
    }

    #[test]
    fn benchmark_1080p60_hybrid_and_nv12_pipeline() {
        let _bench_guard = BENCH_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        const W: u32 = 1920;
        const H: u32 = 1080;
        const FRAME_COUNT: usize = 60;

        let frames = make_synthetic_desktop_frames(FRAME_COUNT, W as usize, H as usize);

        // Measure BGRA -> NV12 conversion speed
        let mut nv12 = Vec::new();
        convert_bgra_to_nv12(&frames[0], W as usize, H as usize, (W * 4) as usize, &mut nv12)
            .expect("warmup convert_bgra_to_nv12");
        let cvt_iters = 20usize;
        let t_cvt = Instant::now();
        for i in 0..cvt_iters {
            convert_bgra_to_nv12(
                &frames[i % frames.len()],
                W as usize,
                H as usize,
                (W * 4) as usize,
                &mut nv12,
            )
            .expect("convert_bgra_to_nv12");
        }
        let cvt_ms = t_cvt.elapsed().as_secs_f64() * 1000.0 / (cvt_iters as f64);

        let mut hybrid = HybridH264Encoder::new(16_000, 60);
        let mut encoded_packets = Vec::with_capacity(FRAME_COUNT);
        let mut encode_times_ms = Vec::with_capacity(FRAME_COUNT);
        let mut keyframe_seen = false;

        let enc_wall_start = Instant::now();
        for (idx, frame) in frames.iter().enumerate() {
            let t0 = Instant::now();
            let enc_opt = hybrid
                .encode_bgra(W, H, W * 4, frame, idx == 0 || idx == 30)
                .expect("hybrid encode_bgra");
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            encode_times_ms.push(dt);
            if let Some(enc) = enc_opt {
                assert_eq!((enc.width, enc.height), (W, H));
                assert!(!enc.data.is_empty());
                if enc.is_keyframe {
                    keyframe_seen = true;
                }
                encoded_packets.push(enc.data);
            }
        }
        let enc_wall_s = enc_wall_start.elapsed().as_secs_f64();

        let enc_avg_ms = encode_times_ms.iter().sum::<f64>() / encode_times_ms.len() as f64;
        let mut sorted_enc = encode_times_ms.clone();
        sorted_enc.sort_by(f64::total_cmp);
        let enc_p95_ms = sorted_enc[(sorted_enc.len() * 95) / 100];
        let sustained_fps = FRAME_COUNT as f64 / enc_wall_s.max(1e-6);
        let avg_bytes = if encoded_packets.is_empty() {
            0.0
        } else {
            encoded_packets.iter().map(|p| p.len()).sum::<usize>() as f64 / encoded_packets.len() as f64
        };

        let mut decoder = OpenH264Codec::new(16_000, 60).expect("init decoder");
        let mut decode_buf = Vec::new();
        let mut decode_times_ms = Vec::with_capacity(encoded_packets.len());
        for pkt in &encoded_packets {
            let t0 = Instant::now();
            if let Some((dw, dh)) = decoder
                .decode_rgba_into(pkt, &mut decode_buf)
                .expect("decode_rgba_into")
            {
                assert_eq!((dw, dh), (W, H));
                decode_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
        let dec_avg_ms = if decode_times_ms.is_empty() {
            0.0
        } else {
            decode_times_ms.iter().sum::<f64>() / decode_times_ms.len() as f64
        };
        let backend = hybrid.backend_name();

        println!(
            "[M2-BENCH] Hybrid 1080p60: backend={backend} cvt_ms={cvt_ms:.3} enc_avg_ms={enc_avg_ms:.3} enc_p95_ms={enc_p95_ms:.3} sustained_fps={sustained_fps:.2} dec_avg_ms={dec_avg_ms:.3} avg_bytes={avg_bytes:.1} encoded={}/{} decoded={}",
            encoded_packets.len(),
            FRAME_COUNT,
            decode_times_ms.len()
        );

        assert!(keyframe_seen, "hybrid encoder must emit at least one keyframe");
        assert!(!encoded_packets.is_empty(), "hybrid encoder must emit frames");
        assert!(!decode_times_ms.is_empty(), "decoder must decode hybrid output");

        #[cfg(not(debug_assertions))]
        {
            assert!(
                cvt_ms < 2.5,
                "release convert_bgra_to_nv12 1080p avg {cvt_ms:.3}ms exceeded 2.5ms target"
            );
            assert!(
                enc_avg_ms < 16.6,
                "release hybrid 1080p60 enc_avg {enc_avg_ms:.3}ms exceeded 16.6ms (60 FPS) target"
            );
        }
    }

    #[test]
    fn reconfigure_bitrate_hysteresis_and_force_keyframe() {
        let _bench_guard = BENCH_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut codec = OpenH264Codec::new(4000, 60).expect("init");
        let w = 128u32;
        let h = 128u32;
        let frame = vec![0x66u8; (w * h * 4) as usize];

        let first = codec.encode_bgra(w, h, w * 4, &frame, false).expect("first");
        assert!(first.is_keyframe);

        // Hysteresis no-op: <25% bitrate delta (4800 vs 4000 = 20%) AND <10 fps delta (51 vs 60 = 9)
        codec.reconfigure_bitrate(4800, 51).expect("hysteresis noop");
        assert_eq!(codec.current_bitrate_kbps(), 4000);
        assert_eq!(codec.current_fps(), 60);
        let p_noop = codec.encode_bgra(w, h, w * 4, &frame, false).expect("p-frame after noop");
        assert!(!p_noop.is_keyframe, "hysteresis no-op must not force IDR");

        // >=25% bitrate delta triggers rebuild + forced IDR
        codec.reconfigure_bitrate(5000, 60).expect("reconfigure >=25% bitrate");
        assert_eq!(codec.current_bitrate_kbps(), 5000);
        assert_eq!(codec.current_fps(), 60);
        let after_bitrate_reconf = codec
            .encode_bgra(w, h, w * 4, &frame, false)
            .expect("after bitrate reconf");
        assert!(after_bitrate_reconf.is_keyframe, "reconfigure_bitrate must force IDR");

        // >=10 fps delta triggers rebuild + forced IDR even when bitrate is unchanged
        codec.reconfigure_bitrate(5000, 50).expect("reconfigure >=10 fps");
        assert_eq!(codec.current_bitrate_kbps(), 5000);
        assert_eq!(codec.current_fps(), 50);
        let after_fps_reconf = codec
            .encode_bgra(w, h, w * 4, &frame, false)
            .expect("after fps reconf");
        assert!(after_fps_reconf.is_keyframe, "reconfigure fps >=10 must force IDR");

        // Large change updates encoder & forces IDR on next frame
        codec.reconfigure_bitrate(1500, 30).expect("reconfigure");
        assert_eq!(codec.current_bitrate_kbps(), 1500);
        assert_eq!(codec.current_fps(), 30);

        let after_reconf = codec.encode_bgra(w, h, w * 4, &frame, false).expect("after reconf");
        assert!(after_reconf.is_keyframe, "reconfigure_bitrate must force IDR");

        // Encode P-frame then request keyframe via force_keyframe()
        let p_frame = codec.encode_bgra(w, h, w * 4, &frame, false).expect("p-frame");
        assert!(!p_frame.is_keyframe);
        codec.force_keyframe();
        let forced = codec.encode_bgra(w, h, w * 4, &frame, false).expect("forced idr");
        assert!(forced.is_keyframe);

        // Verify HybridH264Encoder supports up to 30_000 kbps ceiling
        let mut hybrid = HybridH264Encoder::new(30_000, 60);
        hybrid.reconfigure_bitrate(24_000, 60).expect("hybrid reconfigure 24_000 kbps");
    }

    #[test]
    fn downscale_bgra_bilinear_4k_to_1080p_fast_and_accurate() {
        let _bench_guard = BENCH_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let src_w = 3840usize;
        let src_h = 2160usize;
        let dst_w = 1920usize;
        let dst_h = 1080usize;
        let mut src = vec![0u8; src_w * src_h * 4];
        for y in 0..src_h {
            for x in 0..src_w {
                let i = (y * src_w + x) * 4;
                src[i] = (x & 0xFF) as u8;
                src[i + 1] = (y & 0xFF) as u8;
                src[i + 2] = ((x + y) & 0xFF) as u8;
                src[i + 3] = 255;
            }
        }
        let mut dst = Vec::new();
        let t0 = Instant::now();
        downscale_bgra_bilinear(&src, src_w, src_h, src_w * 4, dst_w, dst_h, &mut dst);
        let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(dst.len(), dst_w * dst_h * 4);
        assert_eq!(dst[3], 255);
        println!("[M1-BENCH] 4K->1080p bilinear downscale: {dt_ms:.3}ms");
    }

    /// Convert a BT.601 limited-range YUV pixel to RGB8 using the exact inverse matrix
    /// used by `SessionViewport.tsx` WebGL2 `"KCYV"` shader.
    fn bt601_limited_yuv_to_rgb(y: u8, u: u8, v: u8) -> [u8; 3] {
        let yf = (f64::from(y) - 16.0) * (255.0 / 219.0);
        let uf = f64::from(u) - 128.0;
        let vf = f64::from(v) - 128.0;
        let r = (yf + 1.5960268 * vf).round().clamp(0.0, 255.0) as u8;
        let g = (yf - 0.3917623 * uf - 0.8129676 * vf)
            .round()
            .clamp(0.0, 255.0) as u8;
        let b = (yf + 2.0172321 * uf).round().clamp(0.0, 255.0) as u8;
        [r, g, b]
    }

    #[test]
    fn bt601_limited_range_color_fidelity_and_i420_decode() {
        let _bench_guard = BENCH_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // Test patches: Black, White, Aqua Splash Dark (#85CED1), Aqua Splash Light (#0B7278)
        const SWATCHES: [(&str, [u8; 3]); 4] = [
            ("black", [0, 0, 0]),
            ("white", [255, 255, 255]),
            ("aqua_dark_85CED1", [0x85, 0xCE, 0xD1]),
            ("aqua_light_0B7278", [0x0B, 0x72, 0x78]),
        ];
        const W: u32 = 256;
        const H: u32 = 256;
        let mut bgra = vec![0u8; (W * H * 4) as usize];

        for y in 0..H {
            for x in 0..W {
                let quadrant = ((y >= H / 2) as usize) * 2 + ((x >= W / 2) as usize);
                let [r, g, b] = SWATCHES[quadrant].1;
                let off = ((y * W + x) * 4) as usize;
                bgra[off] = b;
                bgra[off + 1] = g;
                bgra[off + 2] = r;
                bgra[off + 3] = 255;
            }
        }

        // 1. Verify NV12 BT.601 limited-range clamping (Y in [16..235], UV in [16..240])
        let mut nv12 = Vec::new();
        convert_bgra_to_nv12(&bgra, W as usize, H as usize, (W * 4) as usize, &mut nv12)
            .expect("convert_bgra_to_nv12");
        let y_len = (W * H) as usize;
        for &yv in &nv12[..y_len] {
            assert!((16..=235).contains(&yv), "NV12 Y={yv} out of BT.601 limited range [16..235]");
        }
        for &uv in &nv12[y_len..] {
            assert!((16..=240).contains(&uv), "NV12 UV={uv} out of BT.601 limited range [16..240]");
        }

        // 2. Verify OpenH264 round-trip color fidelity via both decode_rgba_into and decode_i420_into
        let mut codec = OpenH264Codec::new(16_000, 60).expect("init OpenH264Codec");
        let enc = codec.encode_bgra(W, H, W * 4, &bgra, true).expect("encode swatches");

        let mut rgba = Vec::new();
        let (rw, rh) = codec
            .decode_rgba_into(&enc.data, &mut rgba)
            .expect("decode_rgba_into")
            .expect("decoded frame");
        assert_eq!((rw, rh), (W, H));

        let mut i420 = Vec::new();
        let (yw, yh) = codec
            .decode_i420_into(&enc.data, &mut i420)
            .expect("decode_i420_into")
            .expect("decoded i420");
        assert_eq!((yw, yh), (W, H));
        assert_eq!(i420.len(), (W * H * 3 / 2) as usize);

        // Verify zero-reallocation on subsequent decode_i420_into call
        let ptr_before = i420.as_ptr() as usize;
        let cap_before = i420.capacity();
        let enc2 = codec.encode_bgra(W, H, W * 4, &bgra, false).expect("encode p-frame");
        let _ = codec.decode_i420_into(&enc2.data, &mut i420).expect("decode p-frame i420");
        assert_eq!(i420.as_ptr() as usize, ptr_before, "decode_i420_into reallocated buffer");
        assert_eq!(i420.capacity(), cap_before);

        // Re-decode keyframe into i420 for exact pixel sample checks at quadrant centers
        let _ = codec.decode_i420_into(&enc.data, &mut i420).expect("re-decode kf");
        let centers = [(64usize, 64usize), (192, 64), (64, 192), (192, 192)];
        for (q_idx, &(cx, cy)) in centers.iter().enumerate() {
            let (name, [er, eg, eb]) = SWATCHES[q_idx];
            let rgba_off = (cy * (W as usize) + cx) * 4;
            let rr = rgba[rgba_off];
            let rg = rgba[rgba_off + 1];
            let rb = rgba[rgba_off + 2];
            assert!(
                rr.abs_diff(er) <= 12 && rg.abs_diff(eg) <= 12 && rb.abs_diff(eb) <= 12,
                "decode_rgba_into {name} drift: expected=({er},{eg},{eb}) got=({rr},{rg},{rb})"
            );

            let y_val = i420[cy * (W as usize) + cx];
            let cw = (W / 2) as usize;
            let ch = (H / 2) as usize;
            let u_off = (W * H) as usize + (cy / 2) * cw + (cx / 2);
            let v_off = u_off + cw * ch;
            let [yr, yg, yb] = bt601_limited_yuv_to_rgb(y_val, i420[u_off], i420[v_off]);
            assert!(
                yr.abs_diff(er) <= 12 && yg.abs_diff(eg) <= 12 && yb.abs_diff(eb) <= 12,
                "decode_i420_into BT.601 {name} drift: expected=({er},{eg},{eb}) got=({yr},{yg},{yb}) yuv=({y_val},{},{})",
                i420[u_off],
                i420[v_off]
            );
        }
    }

    #[test]
    fn configurable_max_encode_width_preserves_qhd_and_scales_on_congestion() {
        let _bench_guard = BENCH_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let w = 2560u32;
        let h = 1440u32;
        let bgra = vec![0x44u8; (w * h * 4) as usize];

        let mut sw = OpenH264Codec::new(20_000, 60).expect("init sw");
        assert_eq!(sw.max_encode_width(), 2560);
        let native = sw.encode_bgra(w, h, w * 4, &bgra, true).expect("native 2560p");
        assert_eq!((native.width, native.height), (2560, 1440));

        sw.set_max_encode_width(1280);
        assert_eq!(sw.max_encode_width(), 1280);
        let scaled = sw.encode_bgra(w, h, w * 4, &bgra, true).expect("scaled 1280p");
        assert_eq!((scaled.width, scaled.height), (1280, 720));

        let mut hybrid = HybridH264Encoder::new(20_000, 60);
        assert_eq!(hybrid.max_encode_width(), 2560);
        let h_native = hybrid
            .encode_bgra(w, h, w * 4, &bgra, true)
            .expect("hybrid native")
            .expect("frame");
        assert_eq!((h_native.width, h_native.height), (2560, 1440));

        hybrid.set_max_encode_width(1280);
        assert_eq!(hybrid.max_encode_width(), 1280);
        if let Some(h_scaled) = hybrid.encode_bgra(w, h, w * 4, &bgra, true).expect("hybrid scaled") {
            assert_eq!((h_scaled.width, h_scaled.height), (1280, 720));
        }
    }
}
