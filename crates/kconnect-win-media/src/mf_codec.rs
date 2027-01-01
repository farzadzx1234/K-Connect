#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::ptr;

    use crate::capture::HighResTimer;
    use kconnect_core::{CoreError, EncodedVideoFrame};
    use windows::Win32::Media::MediaFoundation::{
        CODECAPI_AVEncCommonMaxBitRate, CODECAPI_AVEncCommonMeanBitRate,
        CODECAPI_AVEncCommonQuality, CODECAPI_AVEncCommonRateControlMode,
        CODECAPI_AVEncMPVDefaultBPictureCount, CODECAPI_AVEncMPVGOPSize,
        CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVEncVideoMaxQP, CODECAPI_AVEncVideoMinQP,
        CODECAPI_AVLowLatencyMode, ICodecAPI, IMFActivate, IMFMediaBuffer, IMFMediaEventGenerator,
        IMFMediaType, IMFSample, IMFTransform, MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS,
        METransformHaveOutput, METransformNeedInput, MFT_CATEGORY_VIDEO_ENCODER,
        MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
        MFT_MESSAGE_COMMAND_FLUSH, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
        MFT_MESSAGE_NOTIFY_END_OF_STREAM, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
        MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO,
        MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video,
        MFNominalRange_16_235, MFSampleExtension_CleanPoint, MFShutdown, MFStartup, MFTEnumEx,
        MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
        MFVideoTransferMatrix_BT601, MF_E_TRANSFORM_NEED_MORE_INPUT, MF_MT_AVG_BITRATE,
        MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
        MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MF_MT_VIDEO_NOMINAL_RANGE,
        MF_MT_YUV_MATRIX, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
        eAVEncCommonRateControlMode_LowDelayVBR, eAVEncH264VProfile_Base,
        eAVEncH264VProfile_High, eAVEncH264VProfile_Main,
    };
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree};
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{GUID, Interface};

    // MF_TRANSFORM_ASYNC: {F81A699A-649A-497D-8C73-29F8FED6AD7A}
    const MF_TRANSFORM_ASYNC_GUID: GUID =
        GUID::from_u128(0xf81a699a_649a_497d_8c73_29f8fed6ad7a);
    // MFT_FRIENDLY_NAME_Attribute: {314FFBAE-5B41-4C95-9C19-4E7D586FACE3}
    const MFT_FRIENDLY_NAME_GUID: GUID =
        GUID::from_u128(0x314ffbae_5b41_4c95_9c19_4e7d586face3);

    const MF_EVENT_FLAG_NO_WAIT_U32: u32 = 1;
    const MAX_ASYNC_EVENT_ITERS: usize = 32;

    fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
        (u64::from(hi) << 32) | u64::from(lo)
    }

    #[inline]
    fn convert_bgra_nv12_strip(
        bgra_strip: &[u8],
        stride: usize,
        w: usize,
        y_strip: &mut [u8],
        uv_strip: &mut [u8],
    ) {
        let pair_rows = uv_strip.len() / w;
        let row_bytes = w * 4;
        for pair in 0..pair_rows {
            let src0 = &bgra_strip[(pair * 2) * stride..(pair * 2) * stride + row_bytes];
            let src1 = &bgra_strip[(pair * 2 + 1) * stride..(pair * 2 + 1) * stride + row_bytes];
            let pair_slice = &mut y_strip[(pair * 2) * w..(pair * 2 + 2) * w];
            let (y0, y1) = pair_slice.split_at_mut(w);
            let uv = &mut uv_strip[pair * w..(pair + 1) * w];

            for ((((c0, c1), y0p), y1p), uvp) in src0
                .chunks_exact(8)
                .zip(src1.chunks_exact(8))
                .zip(y0.chunks_exact_mut(2))
                .zip(y1.chunks_exact_mut(2))
                .zip(uv.chunks_exact_mut(2))
            {
                let b00 = i32::from(c0[0]);
                let g00 = i32::from(c0[1]);
                let r00 = i32::from(c0[2]);
                let b01 = i32::from(c0[4]);
                let g01 = i32::from(c0[5]);
                let r01 = i32::from(c0[6]);

                let b10 = i32::from(c1[0]);
                let g10 = i32::from(c1[1]);
                let r10 = i32::from(c1[2]);
                let b11 = i32::from(c1[4]);
                let g11 = i32::from(c1[5]);
                let r11 = i32::from(c1[6]);

                y0p[0] =
                    (((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16).clamp(0, 255) as u8;
                y0p[1] =
                    (((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16).clamp(0, 255) as u8;
                y1p[0] =
                    (((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16).clamp(0, 255) as u8;
                y1p[1] =
                    (((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16).clamp(0, 255) as u8;

                let b = (b00 + b01 + b10 + b11) >> 2;
                let g = (g00 + g01 + g10 + g11) >> 2;
                let r = (r00 + r01 + r10 + r11) >> 2;
                uvp[0] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
                uvp[1] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
            }
        }
    }

    /// Fused single-pass 2-row parallel BGRA8 -> NV12 conversion reusing `nv12_out`
    /// (zero per-frame heap alloc, parallelized across horizontal strips for `>= 1280x720`).
    pub fn convert_bgra_to_nv12(
        bgra: &[u8],
        width: usize,
        height: usize,
        stride: usize,
        nv12_out: &mut Vec<u8>,
    ) -> Result<(), CoreError> {
        let w = width & !1;
        let h = height & !1;
        if w < 2 || h < 2 {
            return Err(CoreError::Provider("frame dimensions too small for NV12".into()));
        }
        let min_row = w * 4;
        if stride < min_row || bgra.len() < (h - 1) * stride + min_row {
            return Err(CoreError::Provider("BGRA buffer smaller than dimensions".into()));
        }
        let y_size = w * h;
        let uv_size = y_size / 2;
        nv12_out.resize(y_size + uv_size, 0);
        let (y_plane, uv_plane) = nv12_out.split_at_mut(y_size);

        let total_pairs = h / 2;
        let workers = if w * h >= 1280 * 720 {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2)
        } else {
            1
        };

        if workers <= 1 || total_pairs < workers * 2 {
            convert_bgra_nv12_strip(bgra, stride, w, y_plane, uv_plane);
            return Ok(());
        }

        let pairs_per_chunk = total_pairs.div_ceil(workers).max(1);
        std::thread::scope(|scope| {
            for (chunk_idx, (y_strip, uv_strip)) in y_plane
                .chunks_mut(pairs_per_chunk * 2 * w)
                .zip(uv_plane.chunks_mut(pairs_per_chunk * w))
                .enumerate()
            {
                let start_pair = chunk_idx * pairs_per_chunk;
                let bgra_start = start_pair * 2 * stride;
                let bgra_strip = &bgra[bgra_start..];
                scope.spawn(move || {
                    convert_bgra_nv12_strip(bgra_strip, stride, w, y_strip, uv_strip);
                });
            }
        });
        Ok(())
    }

    fn annexb_contains_idr_or_sps(data: &[u8]) -> bool {
        let mut has_idr = false;
        let mut has_sps = false;
        for_each_annexb_nal(data, |nal| {
            if let Some(&b) = nal.first() {
                match b & 0x1F {
                    5 => has_idr = true,
                    7 => has_sps = true,
                    _ => {}
                }
            }
        });
        has_idr || has_sps
    }

    fn for_each_annexb_nal(data: &[u8], mut f: impl FnMut(&[u8])) {
        let len = data.len();
        let mut starts: Vec<(usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i + 3 < len {
            if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
            } else if i + 4 < len
                && data[i] == 0
                && data[i + 1] == 0
                && data[i + 2] == 0
                && data[i + 3] == 1
            {
                starts.push((i, i + 4));
                i += 4;
            } else {
                i += 1;
            }
        }
        for (idx, &(_, payload_start)) in starts.iter().enumerate() {
            let end = starts.get(idx + 1).map_or(len, |&(sc, _)| sc);
            if payload_start < end {
                f(&data[payload_start..end]);
            }
        }
    }

    fn update_and_ensure_sps_pps(data: &mut Vec<u8>, cached_sps_pps: &mut Vec<u8>, is_keyframe: bool) {
        let mut has_sps = false;
        let mut has_pps = false;
        let mut sps_buf = Vec::new();
        let mut pps_buf = Vec::new();
        for_each_annexb_nal(data, |nal| {
            if let Some(&b) = nal.first() {
                match b & 0x1F {
                    7 => {
                        has_sps = true;
                        sps_buf.extend_from_slice(&[0, 0, 0, 1]);
                        sps_buf.extend_from_slice(nal);
                    }
                    8 => {
                        has_pps = true;
                        pps_buf.extend_from_slice(&[0, 0, 0, 1]);
                        pps_buf.extend_from_slice(nal);
                    }
                    _ => {}
                }
            }
        });
        if has_sps && has_pps {
            cached_sps_pps.clear();
            cached_sps_pps.extend_from_slice(&sps_buf);
            cached_sps_pps.extend_from_slice(&pps_buf);
        } else if is_keyframe && !has_sps && !cached_sps_pps.is_empty() {
            let mut combined = Vec::with_capacity(cached_sps_pps.len() + data.len());
            combined.extend_from_slice(cached_sps_pps);
            combined.extend_from_slice(data);
            *data = combined;
        }
    }

    fn get_activate_friendly_name(act: &IMFActivate) -> String {
        unsafe {
            let Ok(mut len) = act.GetStringLength(&MFT_FRIENDLY_NAME_GUID) else {
                return "MF-HW-H264".into();
            };
            if len == 0 {
                return "MF-HW-H264".into();
            }
            let mut buf = vec![0u16; (len as usize) + 1];
            if act
                .GetString(&MFT_FRIENDLY_NAME_GUID, &mut buf, Some(&mut len))
                .is_ok()
            {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let s = String::from_utf16_lossy(&buf[..end]);
                if !s.trim().is_empty() {
                    return s;
                }
            }
            "MF-HW-H264".into()
        }
    }

    /// Windows Media Foundation GPU Hardware H.264 Encoder (AMD AMF / NVIDIA NVENC / Intel QuickSync).
    pub struct MfHwH264Encoder {
        mft: Option<IMFTransform>,
        event_gen: Option<IMFMediaEventGenerator>,
        codec_api: Option<ICodecAPI>,
        is_async: bool,
        pending_need_input: bool,
        provider_provides_output: bool,
        output_buf_size: u32,
        input_stream_id: u32,
        output_stream_id: u32,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u8,
        frame_index: u64,
        nv12_scratch: Vec<u8>,
        cached_sps_pps: Vec<u8>,
        adapter_name: String,
        timer: HighResTimer,
    }

    unsafe impl Send for MfHwH264Encoder {}
    unsafe impl Sync for MfHwH264Encoder {}

    impl MfHwH264Encoder {
        pub fn new(width: u32, height: u32, bitrate_kbps: u32, fps: u8) -> Result<Self, CoreError> {
            let w = width & !1;
            let h = height & !1;
            if w < 16 || h < 16 {
                return Err(CoreError::Provider("MF HW H264 dimensions too small".into()));
            }
            let clamped_kbps = bitrate_kbps.clamp(400, 40_000);
            let clamped_fps = fps.clamp(10, 60);

            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                MFStartup(MF_VERSION, 0)
                    .map_err(|e| CoreError::Provider(format!("MFStartup failed: {e}")))?;

                let out_info = MFT_REGISTER_TYPE_INFO {
                    guidMajorType: MFMediaType_Video,
                    guidSubtype: MFVideoFormat_H264,
                };
                let flags = MFT_ENUM_FLAG_HARDWARE
                    | MFT_ENUM_FLAG_ASYNCMFT
                    | MFT_ENUM_FLAG_SORTANDFILTER;

                let mut raw_activates: *mut Option<IMFActivate> = ptr::null_mut();
                let mut count = 0u32;
                let enum_res = MFTEnumEx(
                    MFT_CATEGORY_VIDEO_ENCODER,
                    flags,
                    None,
                    Some(&out_info),
                    &mut raw_activates,
                    &mut count,
                );
                if enum_res.is_err() || count == 0 || raw_activates.is_null() {
                    let _ = MFShutdown();
                    return Err(CoreError::Provider("No hardware H.264 encoder MFT found".into()));
                }

                let mut chosen: Option<Self> = None;
                let mut last_err = String::from("Failed to activate hardware H.264 MFT");
                for i in 0..(count as usize) {
                    let act_opt = ptr::read(raw_activates.add(i));
                    if let Some(act) = act_opt {
                        if chosen.is_none() {
                            let name = get_activate_friendly_name(&act);
                            match act.ActivateObject::<IMFTransform>() {
                                Ok(mft) => match Self::configure_mft(
                                    mft,
                                    name.clone(),
                                    w,
                                    h,
                                    clamped_kbps,
                                    clamped_fps,
                                ) {
                                    Ok(enc) => {
                                        chosen = Some(enc);
                                        // Do NOT call ShutdownObject() on the active chosen MFT's activate.
                                        continue;
                                    }
                                    Err(e) => {
                                        tracing::warn!(adapter = %name, "HW H.264 MFT configure failed, trying next adapter: {e}");
                                        last_err = format!("{name}: {e}");
                                    }
                                },
                                Err(e) => {
                                    tracing::warn!(adapter = %name, "HW H.264 MFT ActivateObject failed, trying next adapter: {e}");
                                    last_err = format!("{name}: {e}");
                                }
                            }
                        }
                        let _ = act.ShutdownObject();
                    }
                }
                CoTaskMemFree(Some(raw_activates as *const c_void));

                match chosen {
                    Some(enc) => Ok(enc),
                    None => {
                        let _ = MFShutdown();
                        Err(CoreError::Provider(last_err))
                    }
                }
            }
        }

        unsafe fn configure_mft(
            mft: IMFTransform,
            adapter_name: String,
            w: u32,
            h: u32,
            bitrate_kbps: u32,
            fps: u8,
        ) -> Result<Self, CoreError> {
            unsafe {
                // Unlock asynchronous MFT if required (AMD AMF, Intel QSV, NVIDIA NVENC are commonly async)
                let mut is_async = false;
                if let Ok(attrs) = mft.GetAttributes()
                    && attrs.GetUINT32(&MF_TRANSFORM_ASYNC_GUID).unwrap_or(0) != 0
                {
                    attrs
                        .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                        .map_err(|e| CoreError::Provider(format!("MF_TRANSFORM_ASYNC_UNLOCK failed: {e}")))?;
                    is_async = true;
                }

                let event_gen = if is_async {
                    mft.cast::<IMFMediaEventGenerator>().ok()
                } else {
                    None
                };

                let mut in_count = 0u32;
                let mut out_count = 0u32;
                let _ = mft.GetStreamCount(&mut in_count, &mut out_count);
                let mut input_stream_id = 0u32;
                let mut output_stream_id = 0u32;
                let mut in_ids = vec![0u32; in_count.max(1) as usize];
                let mut out_ids = vec![0u32; out_count.max(1) as usize];
                if mft.GetStreamIDs(&mut in_ids, &mut out_ids).is_ok() {
                    input_stream_id = in_ids[0];
                    output_stream_id = out_ids[0];
                }

                // Low-latency ICodecAPI settings (best effort — vendors vary)
                let codec_api = mft.cast::<ICodecAPI>().ok();
                if let Some(api) = codec_api.as_ref() {
                    let v_true = VARIANT::from(true);
                    let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_true);
                    let v_zero = VARIANT::from(0u32);
                    let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &v_zero);
                    let v_rc = VARIANT::from(eAVEncCommonRateControlMode_LowDelayVBR.0 as u32);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonRateControlMode, &v_rc);
                    let mean_bps = bitrate_kbps.saturating_mul(1000);
                    let max_bps = bitrate_kbps.saturating_mul(1500).min(50_000_000);
                    let v_mean = VARIANT::from(mean_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_mean);
                    let v_max = VARIANT::from(max_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMaxBitRate, &v_max);
                    // Long GOP (10s) eliminates periodic IDR spikes; loss/scene recovery uses force_keyframe.
                    let v_gop = VARIANT::from(u32::from(fps) * 10);
                    let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &v_gop);
                    let quality = if bitrate_kbps >= 10_000 { 88u32 } else { 78u32 };
                    let v_q = VARIANT::from(quality);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonQuality, &v_q);
                    let v_min_qp = VARIANT::from(8u32);
                    let _ = api.SetValue(&CODECAPI_AVEncVideoMinQP, &v_min_qp);
                    let max_qp = if bitrate_kbps >= 10_000 { 20u32 } else { 24u32 };
                    let v_max_qp = VARIANT::from(max_qp);
                    let _ = api.SetValue(&CODECAPI_AVEncVideoMaxQP, &v_max_qp);
                }

                // Prefer H.264 High Profile (CABAC + 8x8dct for sharper text/UI edges), falling back to Main then Base.
                let mut selected_profile = eAVEncH264VProfile_High;
                let mut out_set_err = None;
                for profile in [
                    eAVEncH264VProfile_High,
                    eAVEncH264VProfile_Main,
                    eAVEncH264VProfile_Base,
                ] {
                    let out_type: IMFMediaType = MFCreateMediaType().map_err(|e| {
                        CoreError::Provider(format!("MFCreateMediaType out failed: {e}"))
                    })?;
                    out_type
                        .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    out_type
                        .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    out_type
                        .SetUINT32(&MF_MT_AVG_BITRATE, bitrate_kbps.saturating_mul(1000))
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    out_type
                        .SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(w, h))
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    out_type
                        .SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(u32::from(fps), 1))
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    out_type
                        .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, profile.0 as u32);
                    let _ = out_type.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT601.0 as u32);
                    let _ = out_type.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);

                    match mft.SetOutputType(output_stream_id, &out_type, 0) {
                        Ok(()) => {
                            selected_profile = profile;
                            out_set_err = None;
                            break;
                        }
                        Err(e) => {
                            out_set_err = Some(e);
                        }
                    }
                }
                if let Some(e) = out_set_err {
                    return Err(CoreError::Provider(format!("MF SetOutputType(H264) failed: {e}")));
                }
                let _ = selected_profile;

                // Configure NV12 input media type (universally supported by AMD/NVIDIA/Intel HW MFTs)
                let in_type: IMFMediaType = MFCreateMediaType()
                    .map_err(|e| CoreError::Provider(format!("MFCreateMediaType in failed: {e}")))?;
                in_type
                    .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                in_type
                    .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                in_type
                    .SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(w, h))
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                in_type
                    .SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(u32::from(fps), 1))
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                in_type
                    .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                let _ = in_type.SetUINT32(&MF_MT_DEFAULT_STRIDE, w);
                let _ = in_type.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT601.0 as u32);
                let _ = in_type.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);

                mft.SetInputType(input_stream_id, &in_type, 0)
                    .map_err(|e| CoreError::Provider(format!("MF SetInputType(NV12) failed: {e}")))?;

                let out_stream_info = mft
                    .GetOutputStreamInfo(output_stream_id)
                    .map_err(|e| CoreError::Provider(format!("MF GetOutputStreamInfo failed: {e}")))?;
                let provider_provides_output =
                    (out_stream_info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32) != 0;
                let output_buf_size = out_stream_info.cbSize.max(512 * 1024);

                let nv12_bytes = (w as usize) * (h as usize) * 3 / 2;

                let _ = mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
                let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
                let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

                tracing::info!(
                    adapter = %adapter_name,
                    width = w,
                    height = h,
                    bitrate_kbps,
                    fps,
                    is_async,
                    provider_provides_output,
                    "Media Foundation GPU HW H.264 encoder initialized"
                );

                Ok(Self {
                    mft: Some(mft),
                    event_gen,
                    codec_api,
                    is_async,
                    pending_need_input: false,
                    provider_provides_output,
                    output_buf_size,
                    input_stream_id,
                    output_stream_id,
                    width: w,
                    height: h,
                    bitrate_kbps,
                    fps,
                    frame_index: 0,
                    nv12_scratch: Vec::with_capacity(nv12_bytes),
                    cached_sps_pps: Vec::with_capacity(128),
                    adapter_name,
                    timer: HighResTimer::new(),
                })
            }
        }

        #[must_use]
        pub fn adapter_name(&self) -> &str {
            &self.adapter_name
        }

        #[must_use]
        pub const fn dimensions(&self) -> (u32, u32) {
            (self.width, self.height)
        }

        #[must_use]
        pub const fn current_bitrate_kbps(&self) -> u32 {
            self.bitrate_kbps
        }

        #[must_use]
        pub const fn current_fps(&self) -> u8 {
            self.fps
        }

        pub fn reconfigure_bitrate(&mut self, kbps: u32, fps: u8) -> Result<(), CoreError> {
            let target_kbps = kbps.clamp(400, 40_000);
            let target_fps = fps.clamp(10, 60);
            if let Some(api) = self.codec_api.as_ref() {
                unsafe {
                    let mean_bps = target_kbps.saturating_mul(1000);
                    let max_bps = target_kbps.saturating_mul(1500).min(50_000_000);
                    let v_mean = VARIANT::from(mean_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_mean);
                    let v_max = VARIANT::from(max_bps);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMaxBitRate, &v_max);
                    let quality = if target_kbps >= 10_000 { 88u32 } else { 78u32 };
                    let v_q = VARIANT::from(quality);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonQuality, &v_q);
                    let max_qp = if target_kbps >= 10_000 { 20u32 } else { 24u32 };
                    let v_max_qp = VARIANT::from(max_qp);
                    let _ = api.SetValue(&CODECAPI_AVEncVideoMaxQP, &v_max_qp);
                    if target_fps != self.fps {
                        let v_gop = VARIANT::from(u32::from(target_fps) * 10);
                        let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &v_gop);
                    }
                }
            }
            self.bitrate_kbps = target_kbps;
            self.fps = target_fps;
            Ok(())
        }

        pub fn force_keyframe(&mut self) {
            if let Some(api) = self.codec_api.as_ref() {
                unsafe {
                    let v = VARIANT::from(1u32);
                    let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &v);
                }
            }
        }

        unsafe fn drain_output(&mut self) -> Result<Option<EncodedVideoFrame>, CoreError> {
            unsafe {
                let mut out_sample_opt = if self.provider_provides_output {
                    None
                } else {
                    let s: IMFSample = MFCreateSample()
                        .map_err(|e| CoreError::Provider(format!("MFCreateSample out failed: {e}")))?;
                    let b = MFCreateMemoryBuffer(self.output_buf_size)
                        .map_err(|e| CoreError::Provider(format!("MFCreateMemoryBuffer out failed: {e}")))?;
                    s.AddBuffer(&b)
                        .map_err(|e| CoreError::Provider(e.to_string()))?;
                    Some(s)
                };

                let mut out_buffers = [MFT_OUTPUT_DATA_BUFFER {
                    dwStreamID: self.output_stream_id,
                    pSample: match out_sample_opt.take() {
                        Some(s) => std::mem::ManuallyDrop::new(Some(s)),
                        None => std::mem::ManuallyDrop::new(None),
                    },
                    dwStatus: 0,
                    pEvents: std::mem::ManuallyDrop::new(None),
                }];
                let mut status = 0u32;
                let res = self
                    .mft
                    .as_ref()
                    .ok_or_else(|| CoreError::Provider("MF MFT already dropped".into()))?
                    .ProcessOutput(0, &mut out_buffers, &mut status);

                // Always reclaim ManuallyDrop COM pointers cleanly
                let sample_out = std::mem::ManuallyDrop::take(&mut out_buffers[0].pSample);
                let _events_out = std::mem::ManuallyDrop::take(&mut out_buffers[0].pEvents);

                match res {
                    Ok(()) => {
                        let Some(sample) = sample_out else {
                            return Ok(None);
                        };
                        let clean_point = sample
                            .GetUINT32(&MFSampleExtension_CleanPoint)
                            .unwrap_or(0)
                            != 0;
                        let buf = sample
                            .ConvertToContiguousBuffer()
                            .map_err(|e| CoreError::Provider(e.to_string()))?;
                        let mut ptr_data: *mut u8 = ptr::null_mut();
                        let mut cur_len = 0u32;
                        buf.Lock(&mut ptr_data, None, Some(&mut cur_len))
                            .map_err(|e| CoreError::Provider(e.to_string()))?;
                        let mut data = if !ptr_data.is_null() && cur_len > 0 {
                            std::slice::from_raw_parts(ptr_data, cur_len as usize).to_vec()
                        } else {
                            Vec::new()
                        };
                        let _ = buf.Unlock();
                        if data.is_empty() {
                            return Ok(None);
                        }
                        let is_keyframe = clean_point || annexb_contains_idr_or_sps(&data);
                        update_and_ensure_sps_pps(&mut data, &mut self.cached_sps_pps, is_keyframe);
                        Ok(Some(EncodedVideoFrame {
                            width: self.width,
                            height: self.height,
                            is_keyframe,
                            data,
                        }))
                    }
                    Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(None),
                    Err(e) => Err(CoreError::Provider(format!("MF ProcessOutput failed: {e}"))),
                }
            }
        }

        pub fn encode_bgra(
            &mut self,
            width: u32,
            height: u32,
            stride: u32,
            bgra: &[u8],
            force_idr: bool,
        ) -> Result<Option<EncodedVideoFrame>, CoreError> {
            let w = width & !1;
            let h = height & !1;
            if w != self.width || h != self.height {
                return Err(CoreError::Provider("MF HW H264 dimensions changed".into()));
            }
            convert_bgra_to_nv12(
                bgra,
                w as usize,
                h as usize,
                stride as usize,
                &mut self.nv12_scratch,
            )?;

            unsafe {
                if force_idr {
                    self.force_keyframe();
                }

                // Allocate a fresh IMFSample + IMFMediaBuffer per frame so async GPU MFTs
                // (NVIDIA NVENC / Intel QSV / AMD AMF) safely own input memory without corruption.
                let nv12_len = self.nv12_scratch.len() as u32;
                let mem_buf: IMFMediaBuffer = MFCreateMemoryBuffer(nv12_len)
                    .map_err(|e| CoreError::Provider(format!("MFCreateMemoryBuffer failed: {e}")))?;
                let mut dst: *mut u8 = ptr::null_mut();
                mem_buf
                    .Lock(&mut dst, None, None)
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                ptr::copy_nonoverlapping(self.nv12_scratch.as_ptr(), dst, self.nv12_scratch.len());
                let _ = mem_buf.Unlock();
                mem_buf
                    .SetCurrentLength(nv12_len)
                    .map_err(|e| CoreError::Provider(e.to_string()))?;

                let sample: IMFSample = MFCreateSample()
                    .map_err(|e| CoreError::Provider(format!("MFCreateSample failed: {e}")))?;
                sample
                    .AddBuffer(&mem_buf)
                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                let frame_dur_100ns = 10_000_000i64 / i64::from(self.fps.max(1));
                let _ = sample.SetSampleTime((self.frame_index as i64) * frame_dur_100ns);
                let _ = sample.SetSampleDuration(frame_dur_100ns);
                self.frame_index = self.frame_index.wrapping_add(1);

                if self.is_async {
                    let Some(eg) = self.event_gen.clone() else {
                        return Err(CoreError::Provider(
                            "Async MFT missing IMFMediaEventGenerator".into(),
                        ));
                    };
                    let mut input_sent = false;
                    let mut latest_out: Option<EncodedVideoFrame> = None;
                    let mut spin_polls: u8 = 0;
                    let poll_deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
                    let no_wait = MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(MF_EVENT_FLAG_NO_WAIT_U32);

                    for _ in 0..MAX_ASYNC_EVENT_ITERS * 4 {
                        if !input_sent && self.pending_need_input {
                            self.pending_need_input = false;
                            self.mft
                                .as_ref()
                                .ok_or_else(|| CoreError::Provider("MF MFT already dropped".into()))?
                                .ProcessInput(self.input_stream_id, &sample, 0)
                                .map_err(|e| CoreError::Provider(format!("MF ProcessInput(async) failed: {e}")))?;
                            input_sent = true;
                        }

                        match eg.GetEvent(no_wait) {
                            Ok(ev) => {
                                spin_polls = 0;
                                let ev_type = ev
                                    .GetType()
                                    .map_err(|e| CoreError::Provider(e.to_string()))?;
                                if ev_type == METransformNeedInput.0 as u32 {
                                    if !input_sent {
                                        self.mft
                                            .as_ref()
                                            .ok_or_else(|| CoreError::Provider("MF MFT already dropped".into()))?
                                            .ProcessInput(self.input_stream_id, &sample, 0)
                                            .map_err(|e| CoreError::Provider(format!("MF ProcessInput(async) failed: {e}")))?;
                                        input_sent = true;
                                    } else {
                                        self.pending_need_input = true;
                                    }
                                } else if ev_type == METransformHaveOutput.0 as u32
                                    && let Some(frame) = self.drain_output()?
                                {
                                    latest_out = Some(frame);
                                }
                            }
                            Err(_) => {
                                if input_sent && (latest_out.is_some() || self.pending_need_input) {
                                    break;
                                }
                                if std::time::Instant::now() >= poll_deadline {
                                    if !input_sent {
                                        return Err(CoreError::Provider(
                                            "Async MFT timed out waiting for METransformNeedInput".into(),
                                        ));
                                    }
                                    break;
                                }
                                if spin_polls < 4 {
                                    spin_polls += 1;
                                    std::hint::spin_loop();
                                } else {
                                    self.timer.wait_for(std::time::Duration::from_millis(1));
                                }
                            }
                        }
                    }
                    Ok(latest_out)
                } else {
                    self.mft
                        .as_ref()
                        .ok_or_else(|| CoreError::Provider("MF MFT already dropped".into()))?
                        .ProcessInput(self.input_stream_id, &sample, 0)
                        .map_err(|e| CoreError::Provider(format!("MF ProcessInput(sync) failed: {e}")))?;
                    self.drain_output()
                }
            }
        }
    }

    impl Drop for MfHwH264Encoder {
        fn drop(&mut self) {
            unsafe {
                if let Some(mft) = self.mft.as_ref() {
                    let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
                    let _ = mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
                }
                // Release all COM interfaces BEFORE MFShutdown()!
                self.event_gen.take();
                self.codec_api.take();
                self.mft.take();
                let _ = MFShutdown();
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{MfHwH264Encoder, convert_bgra_to_nv12};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::codec::OpenH264Codec;
    use kconnect_core::VideoCodec as _;
    use std::time::Instant;

    #[test]
    fn mf_hw_h264_roundtrip_and_1080p_bench() {
        let w = 1920u32;
        let h = 1080u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let o = ((y * w + x) * 4) as usize;
                bgra[o] = (x & 0xFF) as u8;
                bgra[o + 1] = (y & 0xFF) as u8;
                bgra[o + 2] = ((x + y) & 0xFF) as u8;
                bgra[o + 3] = 255;
            }
        }

        // Measure BGRA -> NV12 conversion unconditionally (even if no HW MFT)
        let mut nv12 = Vec::new();
        convert_bgra_to_nv12(&bgra, w as usize, h as usize, (w * 4) as usize, &mut nv12)
            .expect("warmup convert_bgra_to_nv12");
        let iters = 20usize;
        let t_cvt = Instant::now();
        for _ in 0..iters {
            convert_bgra_to_nv12(&bgra, w as usize, h as usize, (w * 4) as usize, &mut nv12)
                .expect("convert_bgra_to_nv12");
        }
        let cvt_avg_ms = t_cvt.elapsed().as_secs_f64() * 1000.0 / (iters as f64);
        println!("convert_bgra_to_nv12 1080p avg: {cvt_avg_ms:.3} ms");
        #[cfg(not(debug_assertions))]
        assert!(
            cvt_avg_ms < 8.0,
            "release convert_bgra_to_nv12 1080p avg {cvt_avg_ms:.3} ms exceeded 8.0 ms target"
        );

        let mut enc = match MfHwH264Encoder::new(w, h, 16_000, 60) {
            Ok(e) => e,
            Err(err) => {
                println!("MF HW H.264 unavailable on this host: {err}");
                return;
            }
        };
        println!("MF HW H.264 adapter: {}", enc.adapter_name());

        let mut dec = OpenH264Codec::new(6_000, 60).expect("init openh264 decoder");
        let mut encoded_frames = Vec::new();
        let mut encoded_count = 0usize;
        let mut decoded_count = 0usize;
        let mut keyframe_seen = false;
        let mut total_bytes = 0usize;
        let mut enc_total_ms = 0.0f64;
        let frames = 60usize;
        for i in 0..frames {
            // Animate a horizontal bar to force non-trivial P-frames
            let x0 = (i * 32) % (w as usize - 64);
            for y in 200..400 {
                let row = y * (w as usize) * 4;
                for x in x0..x0 + 64 {
                    bgra[row + x * 4] = 240;
                    bgra[row + x * 4 + 1] = 200;
                    bgra[row + x * 4 + 2] = 60;
                }
            }
            let t_enc = Instant::now();
            let frame_opt = enc
                .encode_bgra(w, h, w * 4, &bgra, i == 0 || i == 30)
                .expect("mf encode_bgra");
            enc_total_ms += t_enc.elapsed().as_secs_f64() * 1000.0;
            if let Some(f) = frame_opt {
                encoded_count += 1;
                total_bytes += f.data.len();
                if f.is_keyframe {
                    keyframe_seen = true;
                }
                if i < 3 || f.is_keyframe {
                    println!(
                        "  frame[{i}] kf={} bytes={} dims={}x{}",
                        f.is_keyframe,
                        f.data.len(),
                        f.width,
                        f.height
                    );
                }
                encoded_frames.push(f);
            }
        }
        let t_dec = Instant::now();
        for f in &encoded_frames {
            if let Ok(Some(d)) = dec.decode_h264(&f.data) {
                assert_eq!((d.width, d.height), (w, h));
                decoded_count += 1;
            }
        }
        let dec_total_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
        let enc_avg_ms = enc_total_ms / (frames as f64);
        let enc_fps = (frames as f64) * 1000.0 / enc_total_ms.max(0.001);
        println!(
            "MF HW H.264 1080p: sent={frames} encoded={encoded_count} decoded={decoded_count} kf={keyframe_seen} enc_avg={enc_avg_ms:.2}ms/f ({enc_fps:.1} FPS) dec_avg={:.2}ms/f avg_bytes={}",
            dec_total_ms / (encoded_count.max(1) as f64),
            if encoded_count > 0 { total_bytes / encoded_count } else { 0 }
        );
        assert!(encoded_count > 0, "expected at least 1 encoded frame");
        assert!(keyframe_seen, "expected at least 1 keyframe");
        assert!(decoded_count > 0, "expected OpenH264 to decode MF HW output");
        #[cfg(not(debug_assertions))]
        assert!(
            enc_avg_ms < 16.6,
            "release MF HW H.264 1080p enc_avg {enc_avg_ms:.2}ms exceeded 16.6ms (60 FPS) budget"
        );
    }
}
