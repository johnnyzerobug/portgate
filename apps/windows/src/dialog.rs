//! Native Win32 open/save file dialogs (`COMDLG32.dll`) for importing `portgate-bootstrap.json`
//! and exporting diagnostic `.zip` archives without pulling heavy dialog dependencies.

use std::path::PathBuf;

/// Opens a file chooser for selecting a `portgate-bootstrap.json` file.
pub fn pick_bootstrap_json_file() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        win32_dialogs::open_file_dialog(
            "选择 PortGate 引导配置文件",
            &[("PortGate 引导配置 (*.json)", "*.json"), ("所有文件 (*.*)", "*.*")],
        )
    }

    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Opens a save file dialog for exporting the sanitized diagnostic ZIP archive.
pub fn pick_export_logs_zip_path(default_filename: &str) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        win32_dialogs::save_file_dialog(
            "导出 PortGate 诊断日志",
            default_filename,
            "zip",
            &[("ZIP 诊断包 (*.zip)", "*.zip"), ("所有文件 (*.*)", "*.*")],
        )
    }

    #[cfg(not(target_os = "windows"))]
    {
        let base = dirs::desktop_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        Some(base.join(default_filename))
    }
}

/// Builds a timestamped default filename for exported diagnostic logs.
pub fn default_diagnostic_zip_filename() -> String {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    format!("portgate-diagnostics-{stamp}.zip")
}

#[cfg(target_os = "windows")]
mod win32_dialogs {
    use std::path::PathBuf;
    use std::ptr;

    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn build_filter_buf(filters: &[(&str, &str)]) -> Vec<u16> {
        let mut buf = Vec::new();
        for (label, pattern) in filters {
            buf.extend(label.encode_utf16());
            buf.push(0);
            buf.extend(pattern.encode_utf16());
            buf.push(0);
        }
        buf.push(0);
        buf
    }

    fn wide_buf_to_path(buf: &[u16]) -> Option<PathBuf> {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if end == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..end]);
        Some(PathBuf::from(s))
    }

    pub fn open_file_dialog(title: &str, filters: &[(&str, &str)]) -> Option<PathBuf> {
        let title_w = to_wide_null(title);
        let filter_w = build_filter_buf(filters);
        let mut file_buf = vec![0u16; 4096];

        // SAFETY: `OPENFILENAMEW` is zero-initialized and all pointers live through `GetOpenFileNameW`.
        unsafe {
            let mut ofn: OPENFILENAMEW = std::mem::zeroed();
            ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
            ofn.hwndOwner = ptr::null_mut();
            ofn.lpstrFilter = filter_w.as_ptr();
            ofn.nFilterIndex = 1;
            ofn.lpstrFile = file_buf.as_mut_ptr();
            ofn.nMaxFile = file_buf.len() as u32;
            ofn.lpstrTitle = title_w.as_ptr();
            ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

            if GetOpenFileNameW(&mut ofn) != 0 {
                wide_buf_to_path(&file_buf)
            } else {
                None
            }
        }
    }

    pub fn save_file_dialog(
        title: &str,
        default_name: &str,
        default_ext: &str,
        filters: &[(&str, &str)],
    ) -> Option<PathBuf> {
        let title_w = to_wide_null(title);
        let ext_w = to_wide_null(default_ext);
        let filter_w = build_filter_buf(filters);
        let mut file_buf = vec![0u16; 4096];
        let default_w: Vec<u16> = default_name.encode_utf16().collect();
        let copy_len = default_w.len().min(file_buf.len().saturating_sub(1));
        file_buf[..copy_len].copy_from_slice(&default_w[..copy_len]);

        // SAFETY: `OPENFILENAMEW` is zero-initialized and all pointers live through `GetSaveFileNameW`.
        unsafe {
            let mut ofn: OPENFILENAMEW = std::mem::zeroed();
            ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
            ofn.hwndOwner = ptr::null_mut();
            ofn.lpstrFilter = filter_w.as_ptr();
            ofn.nFilterIndex = 1;
            ofn.lpstrFile = file_buf.as_mut_ptr();
            ofn.nMaxFile = file_buf.len() as u32;
            ofn.lpstrTitle = title_w.as_ptr();
            ofn.lpstrDefExt = ext_w.as_ptr();
            ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;

            if GetSaveFileNameW(&mut ofn) != 0 {
                wide_buf_to_path(&file_buf)
            } else {
                None
            }
        }
    }
}
