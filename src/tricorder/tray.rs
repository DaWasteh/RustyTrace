//! Pure-Rust native System Tray & Windows titlebar theming helper (zero extra crates).
//!
//! - On Windows: uses `Shell_NotifyIconW` on a dedicated hidden Win32 message window thread,
//!   with a programmatically rendered 16×16 Tricorder-accent icon, left/double-click restore,
//!   and right-click context menu (`Fenster anzeigen` / `In den Tray minimieren`,
//!   `System Tricorder öffnen`, `Optionen…`, `Beenden`). Also syncs native DWM dark/light
//!   titlebars via `dwmapi.dll!DwmSetWindowAttribute`.
//! - On Linux/macOS: honest non-blocking stub (`is_system_tray_available() == false`).

/// User actions emitted from the system tray icon or context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Restore,
    ToggleVisibility,
    OpenTricorder,
    OpenOptions,
    Quit,
}

/// Whether native system-tray support is available on the running platform.
pub fn is_system_tray_available() -> bool {
    cfg!(windows)
}

/// Synchronise the native Windows titlebar dark/light mode (`DwmSetWindowAttribute` 20/19).
pub fn sync_native_titlebar_theme(is_dark: bool) {
    #[cfg(windows)]
    win_impl::sync_titlebar(is_dark);
    #[cfg(not(windows))]
    let _ = is_dark;
}

/// Cross-platform handle managing tray icon lifecycle & window hide/restore.
pub struct SystemTrayController {
    #[cfg(windows)]
    inner: win_impl::WinTray,
    visible: bool,
    window_hidden: bool,
}

impl Default for SystemTrayController {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemTrayController {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            inner: win_impl::WinTray::new(),
            visible: false,
            window_hidden: false,
        }
    }

    pub fn is_available(&self) -> bool {
        is_system_tray_available()
    }

    pub fn is_window_hidden(&self) -> bool {
        self.window_hidden
    }

    /// Show or hide the tray icon depending on config (`minimize_to_tray || close_to_tray || in_tray`).
    pub fn set_icon_visible(&mut self, show: bool) -> bool {
        if self.visible == show {
            return true;
        }
        #[cfg(windows)]
        {
            let ok = self.inner.set_visible(show);
            if ok || !show {
                self.visible = show;
            }
            ok
        }
        #[cfg(not(windows))]
        {
            let _ = show;
            self.visible = false;
            false
        }
    }

    /// Update the dynamic context-menu label (`Fenster anzeigen` vs `In den Tray minimieren`).
    pub fn set_window_hidden_flag(&mut self, hidden: bool) {
        self.window_hidden = hidden;
        #[cfg(windows)]
        self.inner.set_hidden_flag(hidden);
    }

    /// Capture the current process's main GUI window handle if not already cached.
    pub fn capture_main_window(&mut self) {
        #[cfg(windows)]
        self.inner.capture_main_window();
    }

    /// Hide the main window completely into the system tray (removes taskbar button).
    pub fn hide_main_window(&mut self) -> bool {
        if !self.set_icon_visible(true) {
            return false;
        }
        #[cfg(windows)]
        {
            if self.inner.hide_main_window() {
                self.set_window_hidden_flag(true);
                return true;
            }
            false
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Restore & activate the main window from the system tray.
    pub fn restore_main_window(&mut self, maximized: bool) {
        self.set_window_hidden_flag(false);
        #[cfg(windows)]
        self.inner.restore_main_window(maximized);
        #[cfg(not(windows))]
        let _ = maximized;
    }

    /// Check whether the OS reports the main window as currently visible (and not minimized).
    pub fn is_main_window_visible(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_main_window_visible()
        }
        #[cfg(not(windows))]
        {
            !self.window_hidden
        }
    }

    /// Check whether the OS reports the main window as currently minimized (`IsIconic`).
    pub fn is_main_window_minimized(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_main_window_minimized()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Check whether the OS reports the main window as currently maximized (`IsZoomed`).
    pub fn is_main_window_maximized(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_main_window_maximized()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Drain pending tray menu/click actions (non-blocking).
    pub fn drain_actions(&self) -> Vec<TrayAction> {
        #[cfg(windows)]
        {
            self.inner.drain_actions()
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use super::TrayAction;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, OnceLock};
    use std::thread::{self, JoinHandle};
    use windows::core::{BOOL, PCSTR, PCWSTR};
    use windows::Win32::Foundation::{FreeLibrary, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
        DestroyMenu, DestroyWindow, DispatchMessageW, EnumWindows, GetCursorPos, GetMessageW,
        GetWindowLongPtrW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
        IsWindowVisible, IsZoomed, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
        SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT,
        GWL_EXSTYLE, HICON, IDI_APPLICATION, MF_SEPARATOR, MF_STRING, MSG, SW_HIDE, SW_MAXIMIZE,
        SW_RESTORE, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, WINDOW_EX_STYLE,
        WM_APP, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
        WS_EX_TOOLWINDOW, WS_OVERLAPPEDWINDOW,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 101;
    const WM_TRAY_QUIT: u32 = WM_APP + 102;
    const TRAY_ICON_ID: u32 = 1;
    const CMD_TOGGLE: usize = 1001;
    const CMD_TRICORDER: usize = 1002;
    const CMD_OPTIONS: usize = 1003;
    const CMD_QUIT: usize = 1004;

    static TRAY_TX: OnceLock<std::sync::Mutex<Option<Sender<TrayAction>>>> = OnceLock::new();
    static TRAY_HIDDEN_FLAG: AtomicBool = AtomicBool::new(false);
    static TRAY_HWND_GLOBAL: AtomicIsize = AtomicIsize::new(0);
    static MAIN_HWND_GLOBAL: AtomicIsize = AtomicIsize::new(0);

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Verify `hwnd` is the actual RustyTrace main GUI window — NEVER Windows 11's
    /// empty-title `UAC_InputIndicatorOverlayWnd`, IME helpers, or `AMD:ADLX-CapturingWindow`.
    unsafe fn is_rustytrace_main_hwnd(hwnd: HWND, tray_hwnd: isize) -> bool {
        if hwnd.0 as isize == 0 || hwnd.0 as isize == tray_hwnd {
            return false;
        }
        if !IsWindow(Some(hwnd)).as_bool() {
            return false;
        }
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
        if (ex & WS_EX_TOOLWINDOW.0) != 0 {
            return false;
        }
        let mut buf = [0u16; 128];
        let len = GetWindowTextW(hwnd, &mut buf);
        if len <= 0 {
            return false;
        }
        let title = String::from_utf16_lossy(&buf[..len as usize]);
        title.starts_with("RustyTrace OG")
    }

    fn find_process_main_hwnd() -> Option<HWND> {
        struct SearchCtx {
            pid: u32,
            tray_hwnd: isize,
            found: isize,
        }
        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &mut *(lparam.0 as *mut SearchCtx);
            let mut wpid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut wpid));
            if wpid != ctx.pid {
                return BOOL(1);
            }
            if is_rustytrace_main_hwnd(hwnd, ctx.tray_hwnd)
                && (IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool())
            {
                ctx.found = hwnd.0 as isize;
                return BOOL(0);
            }
            BOOL(1)
        }
        let mut ctx = SearchCtx {
            pid: std::process::id(),
            tray_hwnd: TRAY_HWND_GLOBAL.load(Ordering::Relaxed),
            found: 0,
        };
        unsafe {
            let _ = EnumWindows(Some(enum_cb), LPARAM(&mut ctx as *mut SearchCtx as isize));
        }
        (ctx.found != 0).then_some(HWND(ctx.found as *mut c_void))
    }

    fn cached_or_find_main_hwnd() -> Option<HWND> {
        let tray_hwnd = TRAY_HWND_GLOBAL.load(Ordering::Relaxed);
        let cur = MAIN_HWND_GLOBAL.load(Ordering::Relaxed);
        if cur != 0 {
            let h = HWND(cur as *mut c_void);
            if unsafe { is_rustytrace_main_hwnd(h, tray_hwnd) } {
                return Some(h);
            }
            MAIN_HWND_GLOBAL.store(0, Ordering::Relaxed);
        }
        let found = find_process_main_hwnd()?;
        MAIN_HWND_GLOBAL.store(found.0 as isize, Ordering::Relaxed);
        Some(found)
    }

    pub fn sync_titlebar(is_dark: bool) {
        let Some(hwnd) = cached_or_find_main_hwnd() else {
            return;
        };
        let dwm_w = to_wide_null("dwmapi.dll");
        let Ok(dll) = (unsafe { LoadLibraryW(PCWSTR(dwm_w.as_ptr())) }) else {
            return;
        };
        if let Some(proc_ptr) =
            unsafe { GetProcAddress(dll, PCSTR(b"DwmSetWindowAttribute\0".as_ptr())) }
        {
            type DwmSetFn = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
            let func: DwmSetFn = unsafe { std::mem::transmute(proc_ptr) };
            let val: i32 = if is_dark { 1 } else { 0 };
            for attr in [20u32, 19u32] {
                let hr = unsafe { func(hwnd, attr, &val as *const i32 as *const c_void, 4) };
                if hr == 0 {
                    break;
                }
            }
        }
        unsafe {
            let _ = FreeLibrary(dll);
        }
    }

    /// Build a crisp 16×16 32-bit BGRA Tricorder emblem icon (`#0a0a0f` disc + `#00ff88`/`#00d4ff` pulse).
    unsafe fn create_tricorder_icon() -> Option<HICON> {
        const W: usize = 16;
        const H: usize = 16;
        let mut xor_bits = vec![0u8; W * H * 4];
        let mut and_bits = vec![0u8; (W / 8) * H];
        let wave_y: [f32; W] = [
            8.0, 8.0, 8.0, 6.0, 10.5, 4.0, 12.0, 7.5, 8.0, 5.5, 9.5, 8.0, 8.0, 8.0, 8.0, 8.0,
        ];
        for y in 0..H {
            for x in 0..W {
                let dx = x as f32 - 7.5;
                let dy = y as f32 - 7.5;
                let dist = (dx * dx + dy * dy).sqrt();
                let off = (y * W + x) * 4;
                if dist > 7.4 {
                    xor_bits[off..off + 4].copy_from_slice(&[0, 0, 0, 0]);
                    and_bits[y * 2 + (x / 8)] |= 1 << (7 - (x % 8));
                } else if dist >= 6.1 {
                    // Neon emerald ring (#00ff88 -> BGRA 0x88, 0xff, 0x00, 0xff)
                    xor_bits[off..off + 4].copy_from_slice(&[0x88, 0xff, 0x00, 0xff]);
                } else if (y as f32 - wave_y[x]).abs() <= 1.05 && (2..=13).contains(&x) {
                    // Cyan oscilloscope pulse (#00d4ff -> BGRA 0xff, 0xd4, 0x00, 0xff)
                    xor_bits[off..off + 4].copy_from_slice(&[0xff, 0xd4, 0x00, 0xff]);
                } else {
                    // Dark disc (#0c1018 -> BGRA)
                    xor_bits[off..off + 4].copy_from_slice(&[0x18, 0x10, 0x0c, 0xff]);
                }
            }
        }
        let hinst = GetModuleHandleW(None).ok();
        CreateIcon(
            hinst.map(Into::into),
            W as i32,
            H as i32,
            1,
            32,
            and_bits.as_ptr(),
            xor_bits.as_ptr(),
        )
        .ok()
        .filter(|h| !h.is_invalid())
    }

    fn emit(action: TrayAction) {
        if let Some(lock) = TRAY_TX.get() {
            if let Ok(guard) = lock.lock() {
                if let Some(ref tx) = *guard {
                    let _ = tx.send(action);
                }
            }
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_CALLBACK => {
                let ev = (lparam.0 as u32) & 0xFFFF;
                if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                    // Restore immediately from Win32 side in case winit pauses redraws while hidden!
                    if let Some(mh) = cached_or_find_main_hwnd() {
                        let _ = ShowWindow(mh, SW_RESTORE);
                        let _ = SetForegroundWindow(mh);
                    }
                    emit(TrayAction::Restore);
                } else if ev == WM_RBUTTONUP {
                    let Ok(menu) = CreatePopupMenu() else {
                        return LRESULT(0);
                    };
                    let hidden = TRAY_HIDDEN_FLAG.load(Ordering::Relaxed);
                    let toggle_txt = to_wide_null(if hidden {
                        "Fenster anzeigen"
                    } else {
                        "In den Tray minimieren"
                    });
                    let tric_txt = to_wide_null("System Tricorder öffnen");
                    let opt_txt = to_wide_null("Optionen…");
                    let quit_txt = to_wide_null("Beenden");
                    let _ = AppendMenuW(menu, MF_STRING, CMD_TOGGLE, PCWSTR(toggle_txt.as_ptr()));
                    let _ = AppendMenuW(menu, MF_STRING, CMD_TRICORDER, PCWSTR(tric_txt.as_ptr()));
                    let _ = AppendMenuW(menu, MF_STRING, CMD_OPTIONS, PCWSTR(opt_txt.as_ptr()));
                    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                    let _ = AppendMenuW(menu, MF_STRING, CMD_QUIT, PCWSTR(quit_txt.as_ptr()));

                    let mut pt = POINT::default();
                    let _ = GetCursorPos(&mut pt);
                    let _ = SetForegroundWindow(hwnd);
                    let cmd = TrackPopupMenu(
                        menu,
                        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
                        pt.x,
                        pt.y,
                        Some(0),
                        hwnd,
                        None,
                    );
                    let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
                    let _ = DestroyMenu(menu);

                    match cmd.0 as usize {
                        CMD_TOGGLE => {
                            if hidden {
                                if let Some(mh) = cached_or_find_main_hwnd() {
                                    let _ = ShowWindow(mh, SW_RESTORE);
                                    let _ = SetForegroundWindow(mh);
                                }
                            }
                            emit(TrayAction::ToggleVisibility);
                        }
                        CMD_TRICORDER => {
                            if let Some(mh) = cached_or_find_main_hwnd() {
                                let _ = ShowWindow(mh, SW_RESTORE);
                                let _ = SetForegroundWindow(mh);
                            }
                            emit(TrayAction::OpenTricorder);
                        }
                        CMD_OPTIONS => {
                            if let Some(mh) = cached_or_find_main_hwnd() {
                                let _ = ShowWindow(mh, SW_RESTORE);
                                let _ = SetForegroundWindow(mh);
                            }
                            emit(TrayAction::OpenOptions);
                        }
                        CMD_QUIT => {
                            if let Some(mh) = cached_or_find_main_hwnd() {
                                let _ = ShowWindow(mh, SW_RESTORE);
                            }
                            emit(TrayAction::Quit);
                        }
                        _ => {}
                    }
                }
                LRESULT(0)
            }
            WM_TRAY_QUIT => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub struct WinTray {
        rx: Receiver<TrayAction>,
        tx: Sender<TrayAction>,
        hwnd: Arc<AtomicIsize>,
        thread: Option<JoinHandle<()>>,
    }

    impl WinTray {
        pub fn new() -> Self {
            let (tx, rx) = mpsc::channel();
            Self {
                rx,
                tx,
                hwnd: Arc::new(AtomicIsize::new(0)),
                thread: None,
            }
        }

        pub fn capture_main_window(&self) {
            let _ = cached_or_find_main_hwnd();
        }

        pub fn set_hidden_flag(&self, hidden: bool) {
            TRAY_HIDDEN_FLAG.store(hidden, Ordering::Relaxed);
        }

        pub fn set_visible(&mut self, show: bool) -> bool {
            if show {
                if self.thread.is_some() {
                    return true;
                }
                let slot = TRAY_TX.get_or_init(|| std::sync::Mutex::new(None));
                if let Ok(mut g) = slot.lock() {
                    *g = Some(self.tx.clone());
                }
                let hwnd_arc = Arc::clone(&self.hwnd);
                let (ready_tx, ready_rx) = mpsc::channel();
                let handle = thread::Builder::new()
                    .name("rt-tray".to_string())
                    .spawn(move || unsafe {
                        let class_name = to_wide_null("RustyTraceTrayWindowClass");
                        let hinst = GetModuleHandleW(None).unwrap_or_default();
                        let wc = WNDCLASSW {
                            lpfnWndProc: Some(tray_wnd_proc),
                            hInstance: hinst.into(),
                            lpszClassName: PCWSTR(class_name.as_ptr()),
                            ..Default::default()
                        };
                        let _ = RegisterClassW(&wc);
                        let Ok(hwnd) = CreateWindowExW(
                            WINDOW_EX_STYLE(0),
                            PCWSTR(class_name.as_ptr()),
                            PCWSTR(class_name.as_ptr()),
                            WS_OVERLAPPEDWINDOW,
                            CW_USEDEFAULT,
                            CW_USEDEFAULT,
                            CW_USEDEFAULT,
                            CW_USEDEFAULT,
                            None,
                            None,
                            Some(hinst.into()),
                            None,
                        ) else {
                            let _ = ready_tx.send(false);
                            return;
                        };
                        hwnd_arc.store(hwnd.0 as isize, Ordering::SeqCst);
                        TRAY_HWND_GLOBAL.store(hwnd.0 as isize, Ordering::SeqCst);

                        let custom_icon = create_tricorder_icon();
                        let icon = custom_icon
                            .or_else(|| LoadIconW(None, IDI_APPLICATION).ok())
                            .unwrap_or_default();

                        let mut nid = NOTIFYICONDATAW {
                            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                            hWnd: hwnd,
                            uID: TRAY_ICON_ID,
                            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                            uCallbackMessage: WM_TRAY_CALLBACK,
                            hIcon: icon,
                            ..Default::default()
                        };
                        let tip = format!(
                            "RustyTrace OG v{} — System Tricorder",
                            env!("CARGO_PKG_VERSION")
                        );
                        let tip_w: Vec<u16> = tip.encode_utf16().collect();
                        let copy_len = tip_w.len().min(nid.szTip.len().saturating_sub(1));
                        nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);

                        let added = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
                        let _ = ready_tx.send(added);
                        if added {
                            let mut msg = MSG::default();
                            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                                let _ = TranslateMessage(&msg);
                                DispatchMessageW(&msg);
                            }
                            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                        } else {
                            let _ = DestroyWindow(hwnd);
                        }
                        if let Some(ci) = custom_icon {
                            let _ = DestroyIcon(ci);
                        }
                        hwnd_arc.store(0, Ordering::SeqCst);
                        TRAY_HWND_GLOBAL.store(0, Ordering::SeqCst);
                    });
                match handle {
                    Ok(h) => {
                        let ok = ready_rx
                            .recv_timeout(std::time::Duration::from_secs(2))
                            .unwrap_or(false);
                        if ok {
                            self.thread = Some(h);
                            true
                        } else {
                            let _ = h.join();
                            false
                        }
                    }
                    Err(_) => false,
                }
            } else {
                self.stop();
                true
            }
        }

        pub fn hide_main_window(&self) -> bool {
            let Some(mh) = cached_or_find_main_hwnd() else {
                return false;
            };
            unsafe {
                let _ = ShowWindow(mh, SW_HIDE);
                !IsWindowVisible(mh).as_bool()
            }
        }

        pub fn is_main_window_visible(&self) -> bool {
            cached_or_find_main_hwnd()
                .is_some_and(|h| unsafe { IsWindowVisible(h).as_bool() && !IsIconic(h).as_bool() })
        }

        pub fn restore_main_window(&self, maximized: bool) {
            if let Some(mh) = cached_or_find_main_hwnd() {
                unsafe {
                    let _ = ShowWindow(mh, if maximized { SW_MAXIMIZE } else { SW_RESTORE });
                    let _ = SetForegroundWindow(mh);
                }
            }
        }

        pub fn is_main_window_minimized(&self) -> bool {
            cached_or_find_main_hwnd()
                .is_some_and(|h| unsafe { IsIconic(h).as_bool() })
        }

        pub fn is_main_window_maximized(&self) -> bool {
            cached_or_find_main_hwnd()
                .is_some_and(|h| unsafe { IsZoomed(h).as_bool() })
        }

        pub fn drain_actions(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            while let Ok(a) = self.rx.try_recv() {
                out.push(a);
            }
            out
        }

        fn stop(&mut self) {
            let h = self.hwnd.load(Ordering::SeqCst);
            if h != 0 {
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(h as *mut c_void)),
                        WM_TRAY_QUIT,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    impl Drop for WinTray {
        fn drop(&mut self) {
            self.stop();
        }
    }
}
