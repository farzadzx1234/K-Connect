#[cfg(windows)]
mod imp {
    use std::mem;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, mpsc as std_mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use kconnect_core::{CoreError, RawBgraFrame, VideoSource};
    use kconnect_proto::MonitorInfo;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LPARAM, RECT, TRUE};
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
        DIB_RGB_COLORS, DeleteDC, DeleteObject, EnumDisplayMonitors, GetDC, GetDIBits,
        GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
    };
    use windows::Win32::Media::{timeBeginPeriod, timeEndPeriod};
    use windows::Win32::System::Threading::{
        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateWaitableTimerExW, INFINITE, SetWaitableTimer,
        TIMER_ALL_ACCESS, WaitForSingleObject,
    };
    use windows::core::BOOL;
    use windows_capture::d3d11::StagingTexture;
    use windows_capture::dxgi_duplication_api::{
        DxgiDuplicationApi, DxgiDuplicationFormat, Error as DxgiError,
    };
    use windows_capture::monitor::Monitor as WcMonitor;

    const FRAME_POOL_CAPACITY: usize = 3;

    struct TimePeriodGuard(u32);

    impl TimePeriodGuard {
        fn new(period_ms: u32) -> Option<Self> {
            unsafe {
                if timeBeginPeriod(period_ms) == 0 {
                    Some(Self(period_ms))
                } else {
                    None
                }
            }
        }
    }

    impl Drop for TimePeriodGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = timeEndPeriod(self.0);
            }
        }
    }

    pub(super) struct HighResTimer {
        handle: Option<HANDLE>,
        _period_guard: Option<TimePeriodGuard>,
    }

    impl HighResTimer {
        pub(super) fn new() -> Self {
            let period_guard = TimePeriodGuard::new(1);
            let handle = unsafe {
                CreateWaitableTimerExW(
                    None,
                    None,
                    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                    TIMER_ALL_ACCESS.0,
                )
                .ok()
                .filter(|h| !h.is_invalid() && !h.0.is_null())
            };
            Self {
                handle,
                _period_guard: period_guard,
            }
        }

        pub(super) fn wait_for(&self, dur: Duration) {
            if dur.is_zero() {
                return;
            }
            if let Some(handle) = self.handle {
                // Relative wait in 100ns units (negative value).
                let ticks_100ns = (dur.as_nanos() / 100).clamp(1, i64::MAX as u128) as i64;
                let due_time = -ticks_100ns;
                unsafe {
                    if SetWaitableTimer(handle, &due_time, 0, None, None, false).is_ok() {
                        let _ = WaitForSingleObject(handle, INFINITE);
                        return;
                    }
                }
            }
            thread::sleep(dur);
        }
    }

    impl Drop for HighResTimer {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                unsafe {
                    let _ = CloseHandle(handle);
                }
            }
        }
    }

    struct EnumMonitorEntry {
        hmonitor: isize,
        info: MonitorInfo,
    }

    unsafe extern "system" fn enum_monitors_proc(
        hmonitor: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let list = unsafe { &mut *(lparam.0 as *mut Vec<EnumMonitorEntry>) };
        let mut mi = MONITORINFOEXW::default();
        mi.monitorInfo.cbSize = mem::size_of::<MONITORINFOEXW>() as u32;
        if unsafe { GetMonitorInfoW(hmonitor, (&raw mut mi).cast()).as_bool() } {
            let rc = mi.monitorInfo.rcMonitor;
            let width = (rc.right - rc.left).max(0) as u32;
            let height = (rc.bottom - rc.top).max(0) as u32;
            let is_primary = (mi.monitorInfo.dwFlags & 1) != 0; // MONITORINFOF_PRIMARY = 1
            let wc_mon = WcMonitor::from_raw_hmonitor(hmonitor.0);
            let name = wc_mon
                .name()
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| wc_mon.device_name().ok())
                .unwrap_or_else(|| format!("Display {}", list.len() + 1));
            let id = (list.len() as u32) + 1;
            list.push(EnumMonitorEntry {
                hmonitor: hmonitor.0 as isize,
                info: MonitorInfo {
                    id,
                    name,
                    width,
                    height,
                    x: rc.left,
                    y: rc.top,
                    is_primary,
                },
            });
        }
        TRUE
    }

    pub fn enumerate_monitors_internal() -> Result<Vec<(isize, MonitorInfo)>, CoreError> {
        let mut list: Vec<EnumMonitorEntry> = Vec::new();
        unsafe {
            EnumDisplayMonitors(
                None,
                None,
                Some(enum_monitors_proc),
                LPARAM((&raw mut list) as isize),
            )
            .ok()
            .map_err(|e| CoreError::Provider(format!("EnumDisplayMonitors failed: {e}")))?;
        }
        Ok(list.into_iter().map(|e| (e.hmonitor, e.info)).collect())
    }

    fn capture_monitor_gdi_bgra(
        mon: &MonitorInfo,
        out_buf: &mut Vec<u8>,
    ) -> Result<(u32, u32), CoreError> {
        let w = mon.width as i32;
        let h = mon.height as i32;
        if w <= 0 || h <= 0 {
            return Err(CoreError::Provider("invalid monitor dimensions for GDI".into()));
        }
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                return Err(CoreError::Provider("GetDC(NULL) failed".into()));
            }
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            if mem_dc.is_invalid() {
                let _ = ReleaseDC(None, screen_dc);
                return Err(CoreError::Provider("CreateCompatibleDC failed".into()));
            }
            let bmp = CreateCompatibleBitmap(screen_dc, w, h);
            if bmp.is_invalid() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(CoreError::Provider("CreateCompatibleBitmap failed".into()));
            }
            let old = SelectObject(mem_dc, bmp.into());
            let blt_ok = BitBlt(mem_dc, 0, 0, w, h, Some(screen_dc), mon.x, mon.y, SRCCOPY);
            let mut copied = false;
            if blt_ok.is_ok() {
                let byte_len = (w as usize) * (h as usize) * 4;
                out_buf.resize(byte_len, 0);
                let mut bi = BITMAPINFO::default();
                bi.bmiHeader.biSize = mem::size_of::<BITMAPINFOHEADER>() as u32;
                bi.bmiHeader.biWidth = w;
                bi.bmiHeader.biHeight = -h; // top-down BGRA
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB.0;
                let lines = GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    h as u32,
                    Some(out_buf.as_mut_ptr().cast()),
                    &mut bi,
                    DIB_RGB_COLORS,
                );
                copied = lines == h;
            }
            SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(None, screen_dc);
            if copied {
                Ok((mon.width, mon.height))
            } else {
                Err(CoreError::Provider("GDI BitBlt/GetDIBits failed".into()))
            }
        }
    }

    /// Windows DXGI Desktop Duplication capturer implementing `VideoSource`.
    ///
    /// Uses a high-resolution waitable timer (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` + `timeBeginPeriod(1)` fallback)
    /// for accurate deadline-based 60 FPS pacing, skips initial empty `LastPresentTime == 0` frames,
    /// and supports a zero-allocation 3-buffer recycle pool between capture and encoder.
    pub struct WinScreenCapturer {
        stop_flag: Arc<AtomicBool>,
        target_monitor_id: Arc<AtomicU32>,
        worker: Option<JoinHandle<()>>,
        target_fps: u8,
    }

    impl WinScreenCapturer {
        #[must_use]
        pub fn new(target_fps: u8) -> Self {
            Self {
                stop_flag: Arc::new(AtomicBool::new(false)),
                target_monitor_id: Arc::new(AtomicU32::new(1)),
                worker: None,
                target_fps: target_fps.clamp(5, 60),
            }
        }

        /// Create a 3-buffer recycle channel (`recycle_tx`, `recycle_rx`) to return `RawBgraFrame::bgra`
        /// allocations from the encoder thread back to the capture thread.
        #[must_use]
        pub fn create_recycle_pool() -> (std_mpsc::SyncSender<Vec<u8>>, std_mpsc::Receiver<Vec<u8>>) {
            std_mpsc::sync_channel(FRAME_POOL_CAPACITY)
        }

        /// Start DXGI Desktop Duplication capture using an optional buffer recycle receiver.
        pub fn start_capture_with_pool(
            &mut self,
            monitor_id: u32,
            frame_tx: std_mpsc::SyncSender<RawBgraFrame>,
            recycle_rx: Option<std_mpsc::Receiver<Vec<u8>>>,
        ) -> Result<(), CoreError> {
            let _ = self.stop();
            self.stop_flag = Arc::new(AtomicBool::new(false));
            self.target_monitor_id = Arc::new(AtomicU32::new(monitor_id.max(1)));

            let stop_flag = self.stop_flag.clone();
            let target_monitor = self.target_monitor_id.clone();
            let frame_interval =
                Duration::from_micros(1_000_000 / u64::from(self.target_fps.clamp(5, 60)));
            let acquire_timeout_ms = (frame_interval.as_millis() as u32).clamp(4, 200);

            let handle = thread::Builder::new()
                .name("kconnect-dxgi-capture".into())
                .spawn(move || {
                    let timer = HighResTimer::new();
                    let start = Instant::now();
                    let mut active_mon_id = target_monitor.load(Ordering::Relaxed);
                    let mut dup_opt: Option<DxgiDuplicationApi> = None;
                    let mut staging_opt: Option<StagingTexture> = None;
                    let mut pool: Vec<Vec<u8>> = Vec::with_capacity(FRAME_POOL_CAPACITY);
                    let mut next_deadline = Instant::now() + frame_interval;
                    let mut dxgi_fail_count: u32 = 0;
                    let mut skipped_empty_count: u32 = 0;
                    let mut active_mon_info: Option<MonitorInfo> = None;
                    let mut sent_any_frame = false;
                    let mut use_gdi_fallback = false;
                    let mut dxgi_started_at = Instant::now();

                    while !stop_flag.load(Ordering::Relaxed) {
                        let desired_mon_id = target_monitor.load(Ordering::Relaxed);
                        if desired_mon_id != active_mon_id {
                            dup_opt = None;
                            staging_opt = None;
                            use_gdi_fallback = false;
                            dxgi_fail_count = 0;
                            skipped_empty_count = 0;
                            active_mon_id = desired_mon_id;
                            dxgi_started_at = Instant::now();
                        }

                        if !use_gdi_fallback && dup_opt.is_none() {
                            if let Ok(mons) = enumerate_monitors_internal() {
                                let chosen = mons
                                    .iter()
                                    .find(|(_, m)| m.id == active_mon_id)
                                    .or_else(|| mons.iter().find(|(_, m)| m.is_primary))
                                    .or_else(|| mons.first());
                                if let Some((hmon, minfo)) = chosen {
                                    active_mon_info = Some(minfo.clone());
                                    let wc_mon =
                                        WcMonitor::from_raw_hmonitor(*hmon as *mut core::ffi::c_void);
                                    match DxgiDuplicationApi::new_options(
                                        wc_mon,
                                        &[DxgiDuplicationFormat::Bgra8],
                                    ) {
                                        Ok(d) => {
                                            dxgi_fail_count = 0;
                                            dxgi_started_at = Instant::now();
                                            tracing::info!(monitor_id = active_mon_id, "DXGI Desktop Duplication initialized");
                                            dup_opt = Some(d);
                                        }
                                        Err(e) => {
                                            tracing::warn!(monitor_id = active_mon_id, "DxgiDuplicationApi::new_options failed: {e}; retrying with default formats");
                                            match DxgiDuplicationApi::new(
                                                WcMonitor::from_raw_hmonitor(*hmon as *mut core::ffi::c_void),
                                            ) {
                                                Ok(d) => {
                                                    dxgi_fail_count = 0;
                                                    dxgi_started_at = Instant::now();
                                                    tracing::info!(monitor_id = active_mon_id, "DXGI Desktop Duplication initialized (default formats)");
                                                    dup_opt = Some(d);
                                                }
                                                Err(e2) => {
                                                    dxgi_fail_count = dxgi_fail_count.saturating_add(1);
                                                    tracing::warn!(monitor_id = active_mon_id, fail = dxgi_fail_count, "DxgiDuplicationApi::new failed: {e2}");
                                                    if dxgi_fail_count >= 2 {
                                                        use_gdi_fallback = true;
                                                        tracing::warn!(monitor_id = active_mon_id, "Switching to GDI BitBlt screen capture fallback (dual-GPU / restricted DXGI)");
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if use_gdi_fallback || dup_opt.is_none() {
                            if active_mon_info.is_none()
                                && let Ok(mons) = enumerate_monitors_internal()
                            {
                                active_mon_info = mons
                                    .iter()
                                    .find(|(_, m)| m.id == active_mon_id)
                                    .or_else(|| mons.iter().find(|(_, m)| m.is_primary))
                                    .or_else(|| mons.first())
                                    .map(|(_, m)| m.clone());
                            }
                            if let Some(ref minfo) = active_mon_info {
                                let mut out_buf = pool.pop().unwrap_or_default();
                                match capture_monitor_gdi_bgra(minfo, &mut out_buf) {
                                    Ok((w, h)) => {
                                        sent_any_frame = true;
                                        let raw = RawBgraFrame {
                                            monitor_id: active_mon_id,
                                            width: w,
                                            height: h,
                                            stride: w * 4,
                                            timestamp_us: start.elapsed().as_micros() as u64,
                                            bgra: out_buf,
                                        };
                                        match frame_tx.try_send(raw) {
                                            Ok(()) => {}
                                            Err(std_mpsc::TrySendError::Full(mut returned)) => {
                                                returned.bgra.clear();
                                                if pool.len() < FRAME_POOL_CAPACITY {
                                                    pool.push(returned.bgra);
                                                }
                                            }
                                            Err(std_mpsc::TrySendError::Disconnected(_)) => {
                                                break;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(monitor_id = active_mon_id, "GDI BitBlt capture failed: {e}");
                                        out_buf.clear();
                                        if pool.len() < FRAME_POOL_CAPACITY {
                                            pool.push(out_buf);
                                        }
                                    }
                                }
                            }
                            let now = Instant::now();
                            if now < next_deadline {
                                timer.wait_for(next_deadline - now);
                                next_deadline += frame_interval;
                            } else {
                                timer.wait_for(Duration::from_millis(2));
                                next_deadline = Instant::now() + frame_interval;
                            }
                            continue;
                        }

                        // If DXGI opened successfully on a hybrid-GPU laptop but hasn't produced a single frame
                        // within 1.2s, switch to GDI BitBlt fallback immediately instead of staying black.
                        if !sent_any_frame && dxgi_started_at.elapsed() > Duration::from_millis(1200) {
                            tracing::warn!(monitor_id = active_mon_id, "DXGI produced 0 frames after 1.2s; switching to GDI BitBlt fallback");
                            dup_opt = None;
                            staging_opt = None;
                            use_gdi_fallback = true;
                            continue;
                        }

                        let Some(dup) = dup_opt.as_mut() else {
                            continue;
                        };

                        match dup.acquire_next_frame(acquire_timeout_ms) {
                            Ok(mut frame) => {
                                // Skip transient empty frames where LastPresentTime == 0,
                                // but cap skips before first frame so static/Optimus screens never hang black.
                                if frame.frame_info().LastPresentTime == 0 && (!sent_any_frame && skipped_empty_count < 8 || sent_any_frame) {
                                    skipped_empty_count = skipped_empty_count.saturating_add(1);
                                    drop(frame);
                                    timer.wait_for(Duration::from_millis(1));
                                    let now = Instant::now();
                                    if now > next_deadline + frame_interval * 2 {
                                        next_deadline = now + frame_interval;
                                    }
                                    continue;
                                }
                                skipped_empty_count = 0;

                                if let Some(rx) = recycle_rx.as_ref() {
                                    while let Ok(mut recycled) = rx.try_recv() {
                                        recycled.clear();
                                        if pool.len() < FRAME_POOL_CAPACITY {
                                            pool.push(recycled);
                                        }
                                    }
                                }
                                let mut out_buf = pool.pop().unwrap_or_default();

                                let width = frame.width();
                                let height = frame.height();
                                let fmt = frame.texture_desc().Format;
                                let need_staging = staging_opt.as_ref().is_none_or(|st| {
                                    let d = st.desc();
                                    d.Width != width || d.Height != height || d.Format != fmt
                                });
                                if need_staging {
                                    staging_opt =
                                        StagingTexture::new(frame.device(), width, height, fmt).ok();
                                }

                                let frame_bytes = (width as usize) * (height as usize) * 4;
                                let mut reset_staging = false;
                                let copied = {
                                    let buf_res = if let Some(staging) = staging_opt.as_mut() {
                                        frame.buffer_with(staging)
                                    } else {
                                        frame.buffer()
                                    };
                                    if let Ok(mut buf) = buf_res {
                                        if !buf.has_padding() {
                                            let raw_slice = buf.as_raw_buffer();
                                            let copy_len = frame_bytes.min(raw_slice.len());
                                            out_buf.clear();
                                            if out_buf.capacity() < copy_len {
                                                out_buf.reserve(copy_len - out_buf.capacity());
                                            }
                                            out_buf.extend_from_slice(&raw_slice[..copy_len]);
                                        } else {
                                            let _ = buf.as_nopadding_buffer(&mut out_buf);
                                            out_buf.truncate(frame_bytes);
                                        }
                                        out_buf.len() == frame_bytes
                                    } else {
                                        reset_staging = true;
                                        false
                                    }
                                };
                                if reset_staging {
                                    staging_opt = None;
                                }
                                drop(frame);

                                if copied {
                                    sent_any_frame = true;
                                    let raw = RawBgraFrame {
                                        monitor_id: active_mon_id,
                                        width,
                                        height,
                                        stride: width * 4,
                                        timestamp_us: start.elapsed().as_micros() as u64,
                                        bgra: out_buf,
                                    };
                                    match frame_tx.try_send(raw) {
                                        Ok(()) => {}
                                        Err(std_mpsc::TrySendError::Full(mut returned)) => {
                                            returned.bgra.clear();
                                            if pool.len() < FRAME_POOL_CAPACITY {
                                                pool.push(returned.bgra);
                                            }
                                        }
                                        Err(std_mpsc::TrySendError::Disconnected(_)) => {
                                            break;
                                        }
                                    }
                                } else {
                                    out_buf.clear();
                                    if pool.len() < FRAME_POOL_CAPACITY {
                                        pool.push(out_buf);
                                    }
                                }

                                let now = Instant::now();
                                if now < next_deadline {
                                    timer.wait_for(next_deadline - now);
                                    next_deadline += frame_interval;
                                } else {
                                    next_deadline += frame_interval;
                                    if now > next_deadline + frame_interval * 2 {
                                        next_deadline = now + frame_interval;
                                    }
                                }
                            }
                            Err(DxgiError::Timeout) => {
                                // Ensure a brand-new controller always gets its first frame even on a completely static desktop.
                                if !sent_any_frame
                                    && let Some(ref minfo) = active_mon_info
                                {
                                    let mut out_buf = pool.pop().unwrap_or_default();
                                    if let Ok((w, h)) = capture_monitor_gdi_bgra(minfo, &mut out_buf) {
                                        sent_any_frame = true;
                                        let raw = RawBgraFrame {
                                            monitor_id: active_mon_id,
                                            width: w,
                                            height: h,
                                            stride: w * 4,
                                            timestamp_us: start.elapsed().as_micros() as u64,
                                            bgra: out_buf,
                                        };
                                        if let Err(std_mpsc::TrySendError::Disconnected(_)) = frame_tx.try_send(raw) {
                                            break;
                                        }
                                    }
                                }
                                let now = Instant::now();
                                if now > next_deadline + frame_interval * 2 {
                                    next_deadline = now + frame_interval;
                                }
                            }
                            Err(DxgiError::AccessLost) => {
                                staging_opt = None;
                                if let Some(old) = dup_opt.take() {
                                    dup_opt =
                                        old.recreate_options(&[DxgiDuplicationFormat::Bgra8]).ok();
                                }
                                next_deadline = Instant::now() + frame_interval;
                            }
                            Err(_) => {
                                staging_opt = None;
                                dup_opt = None;
                                timer.wait_for(Duration::from_millis(25));
                                next_deadline = Instant::now() + frame_interval;
                            }
                        }
                    }
                })
                .map_err(|e| CoreError::Provider(format!("failed to spawn capture thread: {e}")))?;

            self.worker = Some(handle);
            Ok(())
        }
    }

    impl VideoSource for WinScreenCapturer {
        fn list_monitors(&self) -> Result<Vec<MonitorInfo>, CoreError> {
            Ok(enumerate_monitors_internal()?
                .into_iter()
                .map(|(_, info)| info)
                .collect())
        }

        fn start_capture(
            &mut self,
            monitor_id: u32,
            frame_tx: std_mpsc::SyncSender<RawBgraFrame>,
        ) -> Result<(), CoreError> {
            self.start_capture_with_pool(monitor_id, frame_tx, None)
        }

        fn switch_monitor(&mut self, monitor_id: u32) -> Result<(), CoreError> {
            self.target_monitor_id.store(monitor_id.max(1), Ordering::Relaxed);
            Ok(())
        }

        fn stop(&mut self) -> Result<(), CoreError> {
            self.stop_flag.store(true, Ordering::Relaxed);
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            Ok(())
        }
    }

    impl Drop for WinScreenCapturer {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn high_res_timer_avoids_15ms_quantization_and_pool_reuses_buffers() {
            let timer = HighResTimer::new();
            let t0 = Instant::now();
            for _ in 0..5 {
                timer.wait_for(Duration::from_millis(2));
            }
            let elapsed = t0.elapsed();
            // Without high-res timer / timeBeginPeriod(1), 5x 2ms sleeps take >= 78ms (5 * 15.6ms).
            assert!(
                elapsed < Duration::from_millis(45),
                "5x 2ms high-res waits took {elapsed:?}, expected < 45ms"
            );

            let (tx, rx) = WinScreenCapturer::create_recycle_pool();
            let buf = Vec::<u8>::with_capacity(1920 * 1080 * 4);
            let ptr = buf.as_ptr() as usize;
            let cap = buf.capacity();
            tx.try_send(buf).expect("send to pool");
            let popped = rx.try_recv().expect("recv from pool");
            assert_eq!(popped.as_ptr() as usize, ptr);
            assert_eq!(popped.capacity(), cap);
        }

        #[test]
        fn live_screen_capture_and_hybrid_encode_probe() {
            let Ok(mons) = enumerate_monitors_internal() else {
                return;
            };
            if let Some((_, first)) = mons.first() {
                let mut gdi_buf = Vec::new();
                let (gw, gh) = capture_monitor_gdi_bgra(first, &mut gdi_buf).expect("GDI BitBlt fallback");
                assert_eq!((gw, gh), (first.width, first.height));
                assert_eq!(gdi_buf.len(), (gw as usize) * (gh as usize) * 4);
                println!("GDI BitBlt fallback ok: {gw}x{gh} bytes={}", gdi_buf.len());
            }
            let (raw_tx, raw_rx) = std_mpsc::sync_channel::<RawBgraFrame>(3);
            let (rec_tx, rec_rx) = WinScreenCapturer::create_recycle_pool();
            let mut cap = WinScreenCapturer::new(60);
            cap.start_capture_with_pool(1, raw_tx, Some(rec_rx))
                .expect("start_capture_with_pool");

            let mut frames_captured = 0usize;
            let mut frames_encoded = 0usize;
            let mut codec = crate::codec::HybridH264Encoder::new(16_000, 60);
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && frames_encoded < 3 {
                match raw_rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(raw) => {
                        frames_captured += 1;
                        println!(
                            "captured[{frames_captured}] {}x{} stride={} bytes={}",
                            raw.width,
                            raw.height,
                            raw.stride,
                            raw.bgra.len()
                        );
                        match codec.encode_bgra(raw.width, raw.height, raw.stride, &raw.bgra, frames_captured == 1) {
                            Ok(Some(enc)) => {
                                frames_encoded += 1;
                                println!(
                                    "encoded[{frames_encoded}] backend={} kf={} {}x{} bytes={}",
                                    codec.backend_name(),
                                    enc.is_keyframe,
                                    enc.width,
                                    enc.height,
                                    enc.data.len()
                                );
                            }
                            Ok(None) => println!("encoded -> Ok(None) warmup"),
                            Err(e) => println!("encoded -> Err({e})"),
                        }
                        let _ = rec_tx.try_send(raw.bgra);
                    }
                    Err(e) => println!("raw_rx timeout/err: {e}"),
                }
            }
            let _ = cap.stop();
            println!("PROBE SUMMARY: captured={frames_captured} encoded={frames_encoded}");
            assert!(frames_captured > 0, "WinScreenCapturer produced 0 frames in 3s!");
            assert!(frames_encoded > 0, "HybridH264Encoder produced 0 frames!");
        }
    }
}

#[cfg(windows)]
pub use imp::{WinScreenCapturer, enumerate_monitors_internal};
