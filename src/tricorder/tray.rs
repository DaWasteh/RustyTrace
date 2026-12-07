//! Native system tray and Windows DWM titlebar theming helper.
//!
//! - On Windows: uses `Shell_NotifyIconW` on a dedicated hidden Win32 message window thread,
//!   loading the embedded multi-resolution `assets/rustytrace.ico` with left/double-click restore
//!   and right-click context menu. Also syncs native DWM dark/light titlebars via
//!   `dwmapi.dll!DwmSetWindowAttribute`.
//! - On Linux/macOS: non-blocking no-op stub (`is_system_tray_available() == false`).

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

/// Return `true` once the OS has signalled a user logoff or shutdown (`WM_QUERYENDSESSION` /
/// `WM_ENDSESSION`), so `close_to_tray` never blocks Windows shutdown or reboot.
pub fn is_session_ending() -> bool {
    #[cfg(windows)]
    {
        win_impl::is_session_ending()
    }
    #[cfg(not(windows))]
    {
        false
    }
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

    pub fn is_icon_visible(&self) -> bool {
        self.visible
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

    /// Update the dynamic context-menu label (`Show Window` vs `Minimize to Tray`).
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
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, OnceLock};
    use std::thread::{self, JoinHandle};
    use windows::core::{BOOL, PCSTR, PCWSTR};
    use windows::Win32::Foundation::{FreeLibrary, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
        DestroyMenu, DestroyWindow, DispatchMessageW, EnumWindows, GetCursorPos, GetMessageW,
        GetWindowLongPtrW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
        IsWindowVisible, IsZoomed, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SetForegroundWindow, ShowWindow, ShowWindowAsync, TrackPopupMenu,
        TranslateMessage, CW_USEDEFAULT, GWL_EXSTYLE, HICON, IDI_APPLICATION, MF_SEPARATOR,
        MF_STRING, MSG, SW_HIDE, SW_MAXIMIZE, SW_RESTORE, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_NONOTIFY, TPM_RETURNCMD, WINDOW_EX_STYLE, WM_APP, WM_CANCELMODE, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_EX_TOOLWINDOW,
        WS_OVERLAPPEDWINDOW,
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
    static TRAY_WAS_MAXIMIZED: AtomicBool = AtomicBool::new(false);
    static TRAY_HWND_GLOBAL: AtomicIsize = AtomicIsize::new(0);
    static MAIN_HWND_GLOBAL: AtomicIsize = AtomicIsize::new(0);
    static TRAY_ICON_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
    static SESSION_ENDING: AtomicBool = AtomicBool::new(false);

    const WM_QUERYENDSESSION_MSG: u32 = 0x0011;
    const WM_ENDSESSION_MSG: u32 = 0x0016;
    const MSGFLT_ALLOW: u32 = 1;

    pub fn is_session_ending() -> bool {
        SESSION_ENDING.load(Ordering::Relaxed)
    }

    /// Allow medium-integrity `explorer.exe` broadcasts (such as `TaskbarCreated`) to reach our
    /// tray window even when RustyTrace is running elevated as Administrator (UIPI bypass for
    /// this specific notification message).
    unsafe fn allow_uipi_message(hwnd: HWND, msg: u32) {
        let user32_w = to_wide_null("user32.dll");
        let Ok(dll) = GetModuleHandleW(PCWSTR(user32_w.as_ptr())) else {
            return;
        };
        if let Some(fp) = GetProcAddress(dll, PCSTR(b"ChangeWindowMessageFilterEx\0".as_ptr())) {
            type FilterExFn = unsafe extern "system" fn(HWND, u32, u32, *mut c_void) -> BOOL;
            let f: FilterExFn = std::mem::transmute(fp);
            let _ = f(hwnd, msg, MSGFLT_ALLOW, std::ptr::null_mut());
        }
    }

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
        title.starts_with("RustyTrace")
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

    /// Lock-free / non-blocking cached main HWND lookup safe to call from the tray thread
    /// without sending synchronous `WM_GETTEXT` messages to the UI thread.
    fn cached_main_hwnd_nonblocking() -> Option<HWND> {
        let cur = MAIN_HWND_GLOBAL.load(Ordering::Relaxed);
        if cur == 0 {
            return None;
        }
        let h = HWND(cur as *mut c_void);
        if unsafe { IsWindow(Some(h)).as_bool() } {
            Some(h)
        } else {
            MAIN_HWND_GLOBAL.store(0, Ordering::Relaxed);
            None
        }
    }

    unsafe fn restore_main_async() {
        if let Some(mh) = cached_main_hwnd_nonblocking() {
            let cmd = if TRAY_WAS_MAXIMIZED.load(Ordering::Relaxed) {
                SW_MAXIMIZE
            } else {
                SW_RESTORE
            };
            let _ = ShowWindowAsync(mh, cmd);
            let _ = SetForegroundWindow(mh);
        }
    }

    unsafe fn build_notify_icon_data(hwnd: HWND, icon: HICON) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: icon,
            ..Default::default()
        };
        let tip = format!("RustyTrace v{}", env!("CARGO_PKG_VERSION"));
        let tip_w: Vec<u16> = tip.encode_utf16().collect();
        let copy_len = tip_w.len().min(nid.szTip.len().saturating_sub(1));
        nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
        nid
    }

    pub fn sync_titlebar(is_dark: bool) {
        let Some(hwnd) = cached_or_find_main_hwnd() else {
            return;
        };
        unsafe {
            crate::app_icon::win32::apply_window_icons(hwnd);
        }
        let dwm_w = to_wide_null("dwmapi.dll");
        let Ok(dll) = (unsafe {
            LoadLibraryExW(PCWSTR(dwm_w.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
        }) else {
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
        let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
        if tb_msg != 0 && msg == tb_msg {
            // Explorer restarted — re-register tray icon so a hidden window is never stranded.
            let icon_raw = TRAY_ICON_HANDLE.load(Ordering::Relaxed);
            if icon_raw != 0 {
                let nid = build_notify_icon_data(hwnd, HICON(icon_raw as *mut c_void));
                let _ = Shell_NotifyIconW(NIM_ADD, &nid);
            }
            return LRESULT(0);
        }
        match msg {
            WM_QUERYENDSESSION_MSG => {
                SESSION_ENDING.store(true, Ordering::Relaxed);
                emit(TrayAction::Quit);
                return LRESULT(1);
            }
            WM_ENDSESSION_MSG => {
                if wparam.0 != 0 {
                    SESSION_ENDING.store(true, Ordering::Relaxed);
                    emit(TrayAction::Quit);
                } else {
                    // Shutdown was cancelled by user/another app.
                    SESSION_ENDING.store(false, Ordering::Relaxed);
                }
                return LRESULT(0);
            }
            WM_TRAY_CALLBACK => {
                let ev = (lparam.0 as u32) & 0xFFFF;
                if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                    // Restore asynchronously so the tray thread never deadlocks with WinTray::stop().
                    restore_main_async();
                    emit(TrayAction::Restore);
                } else if ev == WM_RBUTTONUP {
                    let Ok(menu) = CreatePopupMenu() else {
                        return LRESULT(0);
                    };
                    let hidden = TRAY_HIDDEN_FLAG.load(Ordering::Relaxed);
                    let toggle_txt = to_wide_null(if hidden {
                        "Show Window"
                    } else {
                        "Minimize to Tray"
                    });
                    let tric_txt = to_wide_null("Open System Tricorder");
                    let opt_txt = to_wide_null("Options…");
                    let quit_txt = to_wide_null("Quit");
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
                                // Emit explicit Restore so a concurrent update() observing the
                                // already-visible window cannot accidentally re-hide it.
                                restore_main_async();
                                emit(TrayAction::Restore);
                            } else {
                                emit(TrayAction::ToggleVisibility);
                            }
                        }
                        CMD_TRICORDER => {
                            restore_main_async();
                            emit(TrayAction::OpenTricorder);
                        }
                        CMD_OPTIONS => {
                            restore_main_async();
                            emit(TrayAction::OpenOptions);
                        }
                        CMD_QUIT => {
                            if let Some(mh) = cached_main_hwnd_nonblocking() {
                                let _ = ShowWindowAsync(mh, SW_RESTORE);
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
            if let Some(hwnd) = cached_or_find_main_hwnd() {
                unsafe {
                    crate::app_icon::win32::apply_window_icons(hwnd);
                }
            }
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
                        let tb_name = to_wide_null("TaskbarCreated");
                        let tb_id = RegisterWindowMessageW(PCWSTR(tb_name.as_ptr()));
                        if tb_id != 0 {
                            WM_TASKBAR_CREATED.store(tb_id, Ordering::Relaxed);
                            allow_uipi_message(hwnd, tb_id);
                        }
                        hwnd_arc.store(hwnd.0 as isize, Ordering::SeqCst);
                        TRAY_HWND_GLOBAL.store(hwnd.0 as isize, Ordering::SeqCst);

                        let custom_icon = crate::app_icon::win32::load_tray_icon();
                        let icon = custom_icon
                            .or_else(|| LoadIconW(None, IDI_APPLICATION).ok())
                            .unwrap_or_default();
                        TRAY_ICON_HANDLE.store(icon.0 as isize, Ordering::Relaxed);

                        let nid = build_notify_icon_data(hwnd, icon);

                        // Retry briefly on early Windows logon when explorer.exe's taskbar may not
                        // have initialized the notification area yet.
                        let mut added = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
                        if !added {
                            for _ in 0..5 {
                                std::thread::sleep(std::time::Duration::from_millis(250));
                                added = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
                                if added {
                                    break;
                                }
                            }
                        }
                        let _ = ready_tx.send(added);
                        if added {
                            let mut msg = MSG::default();
                            // Strictly check `> 0`: GetMessageW returns -1 on error (`as_bool()` is true!).
                            while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                                let _ = TranslateMessage(&msg);
                                DispatchMessageW(&msg);
                            }
                            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                        } else {
                            let _ = DestroyWindow(hwnd);
                        }
                        TRAY_ICON_HANDLE.store(0, Ordering::Relaxed);
                        if let Some(ci) = custom_icon {
                            let _ = DestroyIcon(ci);
                        }
                        hwnd_arc.store(0, Ordering::SeqCst);
                        TRAY_HWND_GLOBAL.store(0, Ordering::SeqCst);
                    });
                match handle {
                    Ok(h) => {
                        let ok = ready_rx
                            .recv_timeout(std::time::Duration::from_millis(2600))
                            .unwrap_or(false);
                        if ok {
                            self.thread = Some(h);
                            true
                        } else {
                            // Signal quit before joining in case NIM_ADD succeeded right after timeout.
                            let raw = self.hwnd.load(Ordering::SeqCst);
                            if raw != 0 {
                                unsafe {
                                    let _ = PostMessageW(
                                        Some(HWND(raw as *mut c_void)),
                                        WM_TRAY_QUIT,
                                        WPARAM(0),
                                        LPARAM(0),
                                    );
                                }
                            }
                            // Only wait briefly so slow Explorer startup never hangs the UI thread.
                            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
                            while !h.is_finished() && std::time::Instant::now() < deadline {
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                            if h.is_finished() {
                                let _ = h.join();
                            }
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
                TRAY_WAS_MAXIMIZED.store(IsZoomed(mh).as_bool(), Ordering::Relaxed);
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
                    let target = HWND(h as *mut c_void);
                    // Cancel any open context menu so TrackPopupMenu exits cleanly before WM_TRAY_QUIT.
                    let _ = PostMessageW(Some(target), WM_CANCELMODE, WPARAM(0), LPARAM(0));
                    let _ = PostMessageW(Some(target), WM_TRAY_QUIT, WPARAM(0), LPARAM(0));
                }
            }
            if let Some(t) = self.thread.take() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(800);
                while !t.is_finished() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                if t.is_finished() {
                    let _ = t.join();
                }
            }
        }
    }

    impl Drop for WinTray {
        fn drop(&mut self) {
            self.stop();
        }
    }
}
