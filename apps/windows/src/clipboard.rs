//! Cross-platform clipboard abstraction with pure Win32 Unicode implementation on Windows
//! and in-memory mock backend for deterministic unit tests.

use parking_lot::Mutex;

/// Clipboard backend trait used by the controller for copying public addresses and manifests.
pub trait ClipboardBackend: Send + Sync {
    fn set_text(&self, text: &str) -> Result<(), String>;
}

/// In-memory clipboard implementation for unit and integration tests.
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    content: Mutex<Option<String>>,
}

impl MemoryClipboard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_text(&self) -> Option<String> {
        self.content.lock().clone()
    }
}

impl ClipboardBackend for MemoryClipboard {
    fn set_text(&self, text: &str) -> Result<(), String> {
        *self.content.lock() = Some(text.to_owned());
        Ok(())
    }
}

/// System clipboard implementation (native Win32 on Windows; `pbcopy`/noop fallback elsewhere).
#[derive(Debug, Default)]
pub struct SystemClipboard;

impl SystemClipboard {
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "windows")]
impl ClipboardBackend for SystemClipboard {
    fn set_text(&self, text: &str) -> Result<(), String> {
        use std::ptr;
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
        };
        use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

        let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = utf16.len() * std::mem::size_of::<u16>();

        // SAFETY: All Win32 clipboard & global memory calls follow the documented ownership contract:
        // once `SetClipboardData` succeeds, ownership of `hmem` transfers to the OS.
        unsafe {
            if OpenClipboard(ptr::null_mut()) == 0 {
                return Err("无法打开 Windows 系统剪贴板".to_owned());
            }

            if EmptyClipboard() == 0 {
                CloseClipboard();
                return Err("无法清空系统剪贴板".to_owned());
            }

            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                CloseClipboard();
                return Err("分配剪贴板全局内存失败".to_owned());
            }

            let locked = GlobalLock(hmem) as *mut u16;
            if locked.is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return Err("锁定剪贴板全局内存失败".to_owned());
            }

            ptr::copy_nonoverlapping(utf16.as_ptr(), locked, utf16.len());
            GlobalUnlock(hmem);

            if SetClipboardData(CF_UNICODETEXT as u32, hmem).is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return Err("写入系统剪贴板失败".to_owned());
            }

            CloseClipboard();
            Ok(())
        }
    }
}

#[cfg(not(target_os = "windows"))]
impl ClipboardBackend for SystemClipboard {
    fn set_text(&self, text: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};

            if let Ok(mut child) = Command::new("pbcopy").stdin(Stdio::piped()).spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = child.wait();
                return Ok(());
            }
        }
        let _ = text;
        Ok(())
    }
}
