//! System tray abstraction and pure-Rust Win32 `Shell_NotifyIconW` backend.
//!
//! On Windows, provides a lightweight resident taskbar tray icon with balloon notifications
//! (expiring-soon warning, approval results, first-time minimize-to-tray tip) and context menu:
//! - Show main window
//! - Copy public endpoint manifest
//! - Quick renew (+1h)
//! - Quit & gracefully disconnect tunnel
//!
//! On non-Windows hosts (e.g. macOS unit test runner), exposes clean trait stubs and recording
//! mocks so all tray notification and menu dispatch paths remain 100% testable.

use parking_lot::Mutex;

/// Actions emitted when the user interacts with the Windows system tray icon or context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowMainWindow,
    CopyPublicManifest,
    QuickRenewOneHour,
    QuitAndDisconnect,
}

/// Dynamic menu enablement and status header reflected in the tray context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuState {
    pub status_line: String,
    pub can_copy_manifest: bool,
    pub can_quick_renew: bool,
}

impl Default for TrayMenuState {
    fn default() -> Self {
        Self {
            status_line: "PortGate · 未连接".to_owned(),
            can_copy_manifest: false,
            can_quick_renew: false,
        }
    }
}

/// Platform-independent system tray interface.
pub trait TrayBackend: Send + Sync {
    /// Returns `true` when an interactive OS system tray icon is actively running and can
    /// restore a hidden main window (e.g. Win32 `Shell_NotifyIconW`).
    fn is_resident(&self) -> bool {
        false
    }
    fn update_tooltip(&self, tooltip: &str);
    fn update_menu_state(&self, state: TrayMenuState);
    fn show_notification(&self, title: &str, body: &str, is_warning: bool);
    fn shutdown(&self);
}

/// Recorded notification entry captured by [`RecordingTrayBackend`] during tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedNotification {
    pub title: String,
    pub body: String,
    pub is_warning: bool,
}

/// Deterministic test double recording every tray tooltip, menu update, notification, and shutdown.
#[derive(Debug, Default)]
pub struct RecordingTrayBackend {
    tooltip: Mutex<String>,
    menu_state: Mutex<TrayMenuState>,
    notifications: Mutex<Vec<RecordedNotification>>,
    shutdown_called: Mutex<bool>,
}

impl RecordingTrayBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_tooltip(&self) -> String {
        self.tooltip.lock().clone()
    }

    pub fn menu_state(&self) -> TrayMenuState {
        self.menu_state.lock().clone()
    }

    pub fn notifications(&self) -> Vec<RecordedNotification> {
        self.notifications.lock().clone()
    }

    pub fn was_shutdown(&self) -> bool {
        *self.shutdown_called.lock()
    }
}

impl TrayBackend for RecordingTrayBackend {
    fn update_tooltip(&self, tooltip: &str) {
        *self.tooltip.lock() = tooltip.to_owned();
    }

    fn update_menu_state(&self, state: TrayMenuState) {
        *self.menu_state.lock() = state;
    }

    fn show_notification(&self, title: &str, body: &str, is_warning: bool) {
        self.notifications.lock().push(RecordedNotification {
            title: title.to_owned(),
            body: body.to_owned(),
            is_warning,
        });
    }

    fn shutdown(&self) {
        *self.shutdown_called.lock() = true;
    }
}

/// No-op tray backend for non-Windows hosts when running GUI preview outside Windows.
#[derive(Debug, Default)]
pub struct NoopTrayBackend;

impl TrayBackend for NoopTrayBackend {
    fn update_tooltip(&self, _tooltip: &str) {}
    fn update_menu_state(&self, _state: TrayMenuState) {}
    fn show_notification(&self, _title: &str, _body: &str, _is_warning: bool) {}
    fn shutdown(&self) {}
}

/// Safely copies UTF-8 text into a fixed-length null-terminated UTF-16 buffer (used for Win32
/// `NOTIFYICONDATAW` `szTip`, `szInfoTitle`, and `szInfo` fields) without ever overflowing or
/// splitting a UTF-16 surrogate pair.
pub fn copy_utf16_truncated<const N: usize>(dst: &mut [u16; N], text: &str) {
    dst.fill(0);
    if N <= 1 {
        return;
    }
    let max_units = N - 1;
    let mut idx = 0usize;
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        let encoded = ch.encode_utf16(&mut buf);
        if idx + encoded.len() > max_units {
            break;
        }
        dst[idx..idx + encoded.len()].copy_from_slice(encoded);
        idx += encoded.len();
    }
    dst[idx] = 0;
}

/// Starts the platform-appropriate tray backend, invoking `on_action` whenever the user clicks
/// the tray icon or picks a tray context menu item.
pub fn start_system_tray<F>(on_action: F) -> std::sync::Arc<dyn TrayBackend>
where
    F: Fn(TrayAction) + Send + Sync + 'static,
{
    #[cfg(target_os = "windows")]
    {
        match win32_tray::Win32Tray::start(on_action) {
            Ok(tray) => std::sync::Arc::new(tray),
            Err(_) => std::sync::Arc::new(NoopTrayBackend),
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = on_action;
        std::sync::Arc::new(NoopTrayBackend)
    }
}

#[cfg(target_os = "windows")]
mod win32_tray {
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use parking_lot::Mutex;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING,
        NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
        GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        SetWindowLongPtrW, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, GWLP_USERDATA, HICON,
        ICONINFO, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    use super::{copy_utf16_truncated, TrayAction, TrayBackend, TrayMenuState};

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_CMD: u32 = WM_APP + 2;
    const TRAY_ICON_UID: u32 = 1;

    const MENU_ID_STATUS: usize = 1000;
    const MENU_ID_SHOW: usize = 1001;
    const MENU_ID_COPY_MANIFEST: usize = 1002;
    const MENU_ID_QUICK_RENEW: usize = 1003;
    const MENU_ID_QUIT: usize = 1004;

    enum TrayCommand {
        UpdateTooltip(String),
        UpdateMenu(TrayMenuState),
        ShowNotification {
            title: String,
            body: String,
            is_warning: bool,
        },
        Shutdown,
    }

    struct WindowState {
        menu_state: TrayMenuState,
        hicon: HICON,
        on_action: Arc<dyn Fn(TrayAction) + Send + Sync>,
        cmd_rx: mpsc::Receiver<TrayCommand>,
    }

    pub struct Win32Tray {
        hwnd: AtomicIsize,
        cmd_tx: mpsc::Sender<TrayCommand>,
        shutdown_done: AtomicBool,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl Win32Tray {
        pub fn start<F>(on_action: F) -> Result<Self, String>
        where
            F: Fn(TrayAction) + Send + Sync + 'static,
        {
            let (cmd_tx, cmd_rx) = mpsc::channel();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<isize, String>>(1);
            let on_action: Arc<dyn Fn(TrayAction) + Send + Sync> = Arc::new(on_action);

            let handle = thread::Builder::new()
                .name("portgate-win32-tray".to_owned())
                .spawn(move || {
                    run_tray_thread(on_action, cmd_rx, ready_tx);
                })
                .map_err(|e| format!("failed to spawn Win32 tray thread: {e}"))?;

            let raw_hwnd = ready_rx
                .recv()
                .map_err(|_| "Win32 tray thread exited before initialization".to_owned())??;

            Ok(Self {
                hwnd: AtomicIsize::new(raw_hwnd),
                cmd_tx,
                shutdown_done: AtomicBool::new(false),
                thread: Mutex::new(Some(handle)),
            })
        }

        fn send_cmd(&self, cmd: TrayCommand) {
            if self.shutdown_done.load(Ordering::SeqCst) {
                return;
            }
            let _ = self.cmd_tx.send(cmd);
            let raw = self.hwnd.load(Ordering::SeqCst);
            if raw != 0 {
                // SAFETY: `PostMessageW` is thread-safe for a valid HWND on another thread.
                unsafe {
                    PostMessageW(raw as HWND, WM_TRAY_CMD, 0, 0);
                }
            }
        }
    }

    impl TrayBackend for Win32Tray {
        fn is_resident(&self) -> bool {
            !self.shutdown_done.load(Ordering::SeqCst)
        }

        fn update_tooltip(&self, tooltip: &str) {
            self.send_cmd(TrayCommand::UpdateTooltip(tooltip.to_owned()));
        }

        fn update_menu_state(&self, state: TrayMenuState) {
            self.send_cmd(TrayCommand::UpdateMenu(state));
        }

        fn show_notification(&self, title: &str, body: &str, is_warning: bool) {
            self.send_cmd(TrayCommand::ShowNotification {
                title: title.to_owned(),
                body: body.to_owned(),
                is_warning,
            });
        }

        fn shutdown(&self) {
            if self.shutdown_done.swap(true, Ordering::SeqCst) {
                return;
            }
            let _ = self.cmd_tx.send(TrayCommand::Shutdown);
            let raw = self.hwnd.swap(0, Ordering::SeqCst);
            if raw != 0 {
                // SAFETY: Posting `WM_CLOSE` signals the tray window loop to clean up and exit.
                unsafe {
                    PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
                }
            }
            if let Some(handle) = self.thread.lock().take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for Win32Tray {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Creates a crisp 16x16 branded PortGate blue rounded-square badge HICON with zero external files.
    unsafe fn create_portgate_tray_icon() -> HICON {
        const SIZE: i32 = 16;
        let mut pixels = [0u32; (SIZE * SIZE) as usize];
        for y in 0..SIZE {
            for x in 0..SIZE {
                let corner = (x == 0 || x == SIZE - 1) && (y == 0 || y == SIZE - 1);
                let inner_p = (4..=11).contains(&x)
                    && (4..=11).contains(&y)
                    && (x == 4
                        || y == 4
                        || y == 8
                        || (x == 11 && (4..=8).contains(&y))
                        || (x == 5 && (4..=11).contains(&y)));
                let bgra: u32 = if corner {
                    0x00_00_00_00
                } else if inner_p {
                    0xFF_FF_FF_FF // pure white glyph
                } else {
                    0xFF_25_63_EB // ARGB -> brand blue #2563eb (little-endian BGRA: B=EB, G=63, R=25, A=FF)
                };
                pixels[(y * SIZE + x) as usize] = bgra;
            }
        }

        let color_bmp = CreateBitmap(SIZE, SIZE, 1, 32, pixels.as_ptr().cast());
        let mask_bits = [0u8; (SIZE * 2) as usize];
        let mask_bmp = CreateBitmap(SIZE, SIZE, 1, 1, mask_bits.as_ptr().cast());

        let mut icon_info: ICONINFO = std::mem::zeroed();
        icon_info.fIcon = 1;
        icon_info.hbmColor = color_bmp;
        icon_info.hbmMask = mask_bmp;

        let hicon = CreateIconIndirect(&icon_info);
        if !color_bmp.is_null() {
            DeleteObject(color_bmp);
        }
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp);
        }
        hicon
    }

    unsafe fn make_nid(hwnd: HWND, hicon: HICON) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_UID;
        nid.hIcon = hicon;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid
    }

    fn run_tray_thread(
        on_action: Arc<dyn Fn(TrayAction) + Send + Sync>,
        cmd_rx: mpsc::Receiver<TrayCommand>,
        ready_tx: mpsc::SyncSender<Result<isize, String>>,
    ) {
        unsafe {
            let hinstance = GetModuleHandleW(ptr::null());
            let class_name = to_wide_null("PortGateTrayHelperWindowClass");
            let wnd_title = to_wide_null("PortGateTrayHelper");

            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: ptr::null_mut(),
                hCursor: ptr::null_mut(),
                hbrBackground: ptr::null_mut(),
                lpszMenuName: ptr::null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wnd_title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                hinstance,
                ptr::null(),
            );
            if hwnd.is_null() {
                let _ = ready_tx.send(Err("CreateWindowExW failed for tray window".to_owned()));
                return;
            }

            let hicon = create_portgate_tray_icon();
            let state = Box::new(WindowState {
                menu_state: TrayMenuState::default(),
                hicon,
                on_action,
                cmd_rx,
            });
            let state_ptr = Box::into_raw(state);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

            let mut nid = make_nid(hwnd, hicon);
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            copy_utf16_truncated(&mut nid.szTip, "PortGate — 受控内网穿透客户端");
            Shell_NotifyIconW(NIM_ADD, &nid);

            let _ = ready_tx.send(Ok(hwnd as isize));

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    unsafe fn show_context_menu(hwnd: HWND, state: &WindowState) {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return;
        }

        let status_w = to_wide_null(&state.menu_state.status_line);
        let open_w = to_wide_null("打开主窗口");
        let copy_w = to_wide_null("复制公网清单");
        let renew_w = to_wide_null("快捷续期 +1h");
        let quit_w = to_wide_null("退出并断开隧道");

        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, MENU_ID_STATUS, status_w.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(hmenu, MF_STRING, MENU_ID_SHOW, open_w.as_ptr());

        let copy_flags = if state.menu_state.can_copy_manifest {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        AppendMenuW(hmenu, copy_flags, MENU_ID_COPY_MANIFEST, copy_w.as_ptr());

        let renew_flags = if state.menu_state.can_quick_renew {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        AppendMenuW(hmenu, renew_flags, MENU_ID_QUICK_RENEW, renew_w.as_ptr());

        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(hmenu, MF_STRING, MENU_ID_QUIT, quit_w.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let selected = TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            ptr::null(),
        ) as usize;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(hmenu);

        let action = match selected {
            MENU_ID_SHOW => Some(TrayAction::ShowMainWindow),
            MENU_ID_COPY_MANIFEST => Some(TrayAction::CopyPublicManifest),
            MENU_ID_QUICK_RENEW => Some(TrayAction::QuickRenewOneHour),
            MENU_ID_QUIT => Some(TrayAction::QuitAndDisconnect),
            _ => None,
        };
        if let Some(action) = action {
            (state.on_action)(action);
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState;

        match msg {
            WM_TRAY_CALLBACK => {
                if let Some(state) = state_ptr.as_ref() {
                    let event = (lparam as u32) & 0xFFFF;
                    if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                        (state.on_action)(TrayAction::ShowMainWindow);
                    } else if event == WM_RBUTTONUP {
                        show_context_menu(hwnd, state);
                    }
                }
                0
            }
            WM_TRAY_CMD => {
                if let Some(state) = state_ptr.as_mut() {
                    while let Ok(cmd) = state.cmd_rx.try_recv() {
                        match cmd {
                            TrayCommand::UpdateTooltip(tip) => {
                                let mut nid = make_nid(hwnd, state.hicon);
                                nid.uFlags = NIF_TIP;
                                copy_utf16_truncated(&mut nid.szTip, &tip);
                                Shell_NotifyIconW(NIM_MODIFY, &nid);
                            }
                            TrayCommand::UpdateMenu(menu) => {
                                state.menu_state = menu;
                            }
                            TrayCommand::ShowNotification {
                                title,
                                body,
                                is_warning,
                            } => {
                                let mut nid = make_nid(hwnd, state.hicon);
                                nid.uFlags = NIF_INFO;
                                nid.dwInfoFlags = if is_warning { NIIF_WARNING } else { NIIF_INFO };
                                copy_utf16_truncated(&mut nid.szInfoTitle, &title);
                                copy_utf16_truncated(&mut nid.szInfo, &body);
                                Shell_NotifyIconW(NIM_MODIFY, &nid);
                            }
                            TrayCommand::Shutdown => {
                                PostMessageW(hwnd, WM_CLOSE, 0, 0);
                            }
                        }
                    }
                }
                0
            }
            WM_CLOSE => {
                let hicon = state_ptr
                    .as_ref()
                    .map(|s| s.hicon)
                    .unwrap_or(ptr::null_mut());
                let nid = make_nid(hwnd, hicon);
                Shell_NotifyIconW(NIM_DELETE, &nid);
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                if !state_ptr.is_null() {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let boxed = Box::from_raw(state_ptr);
                    if !boxed.hicon.is_null() {
                        DestroyIcon(boxed.hicon);
                    }
                }
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}
