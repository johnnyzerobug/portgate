//! Slint UI application wiring connecting `ui/main_window.slint` with [`LiveController`],
//! Tokio runtime, Win32 file dialogs, clipboard, and system tray.

use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use portgate_protocol::{MappingProtocol, MappingRuleInput};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::clipboard::SystemClipboard;
use crate::controller::{LiveController, WindowCloseDecision};
use crate::dialog::{
    default_diagnostic_zip_filename, pick_bootstrap_json_file, pick_export_logs_zip_path,
};
use crate::state::{BannerKind, DurationPreset, LogFilter, MappingDraftRow, WindowViewModel};
use crate::tray::{start_system_tray, TrayAction};

slint::include_modules!();

/// Non-interactive self-check executed via `portgate-desktop --smoke-verify [report.json]`.
///
/// Exercises the real runtime stack (Tokio, `ClientCore` bootstrap auto-import into user config
/// dir, local TCP/UDP socket probing, redacted diagnostic ZIP export, and system tray lifecycle)
/// without blocking on a GUI window so CI and remote Windows verification hosts can assert zero
/// missing DLLs and healthy ordinary-user execution.
pub fn run_smoke_verify(report_path: Option<&Path>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("portgate-smoke-worker")
        .build()
        .map_err(|e| format!("failed to create Tokio runtime: {e}"))?;

    let tray = start_system_tray(|_| {});
    let tray_resident = tray.is_resident();
    let clipboard = Arc::new(SystemClipboard::new());

    let controller = LiveController::new(runtime.handle().clone(), None, None, tray, clipboard)?;
    let vm = controller.view_model();

    let (tcp_probe_ok, udp_probe_ok, export_zip_bytes) = runtime.block_on(async {
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("failed to bind loopback TCP listener: {e}"))?;
        let tcp_port = tcp_listener
            .local_addr()
            .map_err(|e| format!("tcp local_addr failed: {e}"))?
            .port();
        let tcp_task = tokio::spawn(async move {
            let _ = tcp_listener.accept().await;
        });

        let udp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("failed to bind loopback UDP socket: {e}"))?;
        let udp_port = udp_socket
            .local_addr()
            .map_err(|e| format!("udp local_addr failed: {e}"))?
            .port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((_, peer)) = udp_socket.recv_from(&mut buf).await {
                let _ = udp_socket.send_to(b"OK", peer).await;
            }
        });

        controller.with_state(|sm| {
            sm.add_mapping_row_with(MappingDraftRow::from_rule_input(&MappingRuleInput {
                local_rule_id: "smoke-tcp".to_owned(),
                protocol: MappingProtocol::Tcp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: tcp_port,
                remark: Some("Smoke TCP".to_owned()),
            }));
            sm.add_mapping_row_with(MappingDraftRow::from_rule_input(&MappingRuleInput {
                local_rule_id: "smoke-udp".to_owned(),
                protocol: MappingProtocol::Udp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: udp_port,
                remark: Some("Smoke UDP".to_owned()),
            }));
        });

        let results = controller.probe_all_async().await?;
        tcp_task.abort();
        udp_task.abort();

        let tcp_ok = results
            .iter()
            .find(|r| r.local_rule_id == "smoke-tcp")
            .is_some_and(|r| r.reachable);
        let udp_ok = results
            .iter()
            .find(|r| r.local_rule_id == "smoke-udp")
            .is_some_and(|r| r.reachable);
        if !tcp_ok || !udp_ok {
            return Err(format!(
                "local probe check failed (tcp_ok={tcp_ok}, udp_ok={udp_ok})"
            ));
        }

        let zip_path = controller
            .core()
            .config_dir()
            .join("smoke-diagnostics-check.zip");
        let export = controller.export_logs(&zip_path)?;
        let _ = std::fs::remove_file(&zip_path);

        controller.graceful_quit_async().await;
        Ok::<(bool, bool, u64), String>((tcp_ok, udp_ok, export.file_size))
    })?;

    let report = serde_json::json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "identity_loaded": vm.identity_loaded,
        "identity_name": vm.identity_name,
        "server_addr": vm.server_addr,
        "config_dir": controller.core().config_dir().display().to_string(),
        "tray_resident": tray_resident,
        "tcp_probe_ok": tcp_probe_ok,
        "udp_probe_ok": udp_probe_ok,
        "export_zip_bytes": export_zip_bytes,
    });
    let serialized = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize smoke report: {e}"))?;

    if let Some(path) = report_path {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, serialized.as_bytes())
            .map_err(|e| format!("failed to write smoke report '{}': {e}", path.display()))?;
    }
    println!("{serialized}");
    Ok(())
}

/// Launches the PortGate native desktop GUI event loop.
pub fn run_desktop_app() -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("portgate-core-worker")
        .build()
        .map_err(|e| format!("无法启动异步运行时：{e}"))?;

    let main_window =
        MainWindow::new().map_err(|e| format!("初始化 PortGate 窗口失败：{e}"))?;

    let mapping_model = Rc::new(VecModel::<MappingRowItem>::default());
    let log_model = Rc::new(VecModel::<LogRowItem>::default());
    main_window.set_mappings(ModelRc::from(mapping_model.clone()));
    main_window.set_logs(ModelRc::from(log_model.clone()));

    let weak_for_tray = main_window.as_weak();
    let controller_slot: Arc<parking_lot::RwLock<Option<LiveController>>> =
        Arc::new(parking_lot::RwLock::new(None));
    let controller_slot_tray = Arc::clone(&controller_slot);

    let tray = start_system_tray(move |action| {
        let weak = weak_for_tray.clone();
        let slot = Arc::clone(&controller_slot_tray);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ctrl) = slot.read().clone() else {
                return;
            };
            match action {
                TrayAction::ShowMainWindow => {
                    ctrl.with_state(|sm| sm.mark_window_shown());
                    if let Some(win) = weak.upgrade() {
                        let _ = win.show();
                    }
                }
                TrayAction::CopyPublicManifest | TrayAction::QuickRenewOneHour => {
                    ctrl.handle_tray_non_window_action(action);
                }
                TrayAction::QuitAndDisconnect => {
                    let ctrl_quit = ctrl.clone();
                    ctrl.runtime_handle().spawn(async move {
                        ctrl_quit.graceful_quit_async().await;
                        let _ = slint::invoke_from_event_loop(|| {
                            let _ = slint::quit_event_loop();
                        });
                    });
                }
            }
        });
    });

    let clipboard = Arc::new(SystemClipboard::new());
    let controller = LiveController::new(
        runtime.handle().clone(),
        None,
        None,
        tray,
        clipboard,
    )?;
    *controller_slot.write() = Some(controller.clone());

    // Helper closure pushing a full WindowViewModel onto the Slint UI thread.
    let render_into_window = {
        let weak = main_window.as_weak();
        let map_model = mapping_model.clone();
        let log_model_ref = log_model.clone();
        move |vm: WindowViewModel| {
            if let Some(win) = weak.upgrade() {
                apply_view_model(&win, &map_model, &log_model_ref, &vm, false);
            }
        }
    };

    // Initial render
    render_into_window(controller.view_model());

    // Register cross-thread UI refresh callback invoked whenever ClientCore updates snapshot/logs.
    {
        let weak = main_window.as_weak();
        let ctrl_for_refresh = controller.clone();
        controller.set_ui_changed_callback(Arc::new(move || {
            let weak_inner = weak.clone();
            let ctrl_inner = ctrl_for_refresh.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = weak_inner.upgrade() {
                    let vm = ctrl_inner.view_model();
                    let mappings_rc = win.get_mappings();
                    let logs_rc = win.get_logs();
                    if let (Some(map_vec), Some(log_vec)) = (
                        mappings_rc.as_any().downcast_ref::<VecModel<MappingRowItem>>(),
                        logs_rc.as_any().downcast_ref::<VecModel<LogRowItem>>(),
                    ) {
                        apply_view_model(&win, map_vec, log_vec, &vm, false);
                    }
                }
            });
        }));
    }

    // Intercept window close button (X): minimize to tray by default on Windows to prevent
    // accidental tunnel drops; keep the Slint event loop alive until explicit tray Quit.
    {
        let ctrl = controller.clone();
        main_window.window().on_close_requested(move || {
            if !ctrl.is_tray_resident() {
                return CloseRequestResponse::HideWindow;
            }
            match ctrl.handle_window_close_requested() {
                WindowCloseDecision::HideToTray { .. } => CloseRequestResponse::HideWindow,
                WindowCloseDecision::ExitApplication => CloseRequestResponse::HideWindow,
            }
        });
    }

    // Wire all UI callbacks cleanly.
    bind_window_callbacks(&main_window, &mapping_model, &log_model, &controller);

    if controller.is_tray_resident() {
        main_window
            .show()
            .map_err(|e| format!("显示 PortGate 主窗口失败：{e}"))?;
        slint::run_event_loop_until_quit()
            .map_err(|e| format!("窗口事件循环异常退出：{e}"))?;
        let _ = main_window.hide();
    } else {
        main_window
            .run()
            .map_err(|e| format!("窗口事件循环异常退出：{e}"))?;
    }

    // Guarantee graceful disconnect & tray removal even if event loop ended externally.
    runtime.block_on(controller.graceful_quit_async());
    Ok(())
}

fn bind_window_callbacks(
    win: &MainWindow,
    mapping_model: &Rc<VecModel<MappingRowItem>>,
    log_model: &Rc<VecModel<LogRowItem>>,
    controller: &LiveController,
) {
    // 1. Import bootstrap config
    {
        let ctrl = controller.clone();
        win.on_import_bootstrap_clicked(move || {
            let Some(path) = pick_bootstrap_json_file() else {
                return;
            };
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                let _ = ctrl_inner.import_bootstrap_async(&path).await;
            });
        });
    }

    // 2. Primary Connect / Disconnect toggle
    {
        let ctrl = controller.clone();
        win.on_primary_connect_clicked(move || {
            let is_active = ctrl.view_model().is_connected_or_active;
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                if is_active {
                    let _ = ctrl_inner.disconnect_async().await;
                } else {
                    let _ = ctrl_inner.connect_async().await;
                }
            });
        });
    }

    // 3. One-click reactivate after expiry/termination
    {
        let ctrl = controller.clone();
        win.on_reactivate_clicked(move || {
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                let _ = ctrl_inner.connect_async().await;
            });
        });
    }

    // 4. Session remark edit
    {
        let ctrl = controller.clone();
        win.on_session_remark_changed(move |val| {
            ctrl.with_state(|sm| sm.set_session_remark(val.to_string()));
        });
    }

    // 5. Duration preset & custom minutes
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_preset_selected(move |idx| {
            ctrl.with_state(|sm| sm.select_preset(DurationPreset::from_index(idx)));
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }
    {
        let ctrl = controller.clone();
        win.on_custom_minutes_changed(move |val| {
            ctrl.with_state(|sm| sm.set_custom_minutes(val.to_string()));
        });
    }

    // 6. Session renew (+30m / +1h / +2h)
    {
        let ctrl = controller.clone();
        win.on_renew_clicked(move |minutes| {
            if minutes <= 0 {
                return;
            }
            let extend_sec = (minutes as u64) * 60;
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                let _ = ctrl_inner.renew_async(extend_sec, None).await;
            });
        });
    }

    // 7. Add mapping row
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_add_mapping_clicked(move || {
            ctrl.with_state(|sm| {
                sm.add_mapping_row();
            });
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }

    // 8. Probe all mappings
    {
        let ctrl = controller.clone();
        win.on_probe_all_clicked(move || {
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                let _ = ctrl_inner.probe_all_async().await;
            });
        });
    }

    // 9. Copy full public manifest
    {
        let ctrl = controller.clone();
        win.on_copy_manifest_clicked(move || {
            if let Err(err) = ctrl.copy_public_manifest() {
                ctrl.with_state(|sm| sm.set_banner(BannerKind::Warning, err));
                ctrl.notify_ui();
            }
        });
    }

    // 10. Apply hot-reload changes
    {
        let ctrl = controller.clone();
        win.on_apply_changes_clicked(move || {
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                let _ = ctrl_inner.sync_mappings_async().await;
            });
        });
    }

    // 11. Per-row callbacks (protocol toggle, IP/Port/Remark edit, probe, copy, remove)
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_mapping_protocol_toggled(move |idx| {
            if idx < 0 {
                return;
            }
            ctrl.with_state(|sm| {
                sm.toggle_row_protocol(idx as usize);
            });
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_mapping_ip_changed(move |idx, val| {
            if idx < 0 {
                return;
            }
            ctrl.with_state(|sm| {
                sm.update_row_ip(idx as usize, val.to_string());
            });
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, true);
            }
        });
    }
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_mapping_port_changed(move |idx, val| {
            if idx < 0 {
                return;
            }
            ctrl.with_state(|sm| {
                sm.update_row_port(idx as usize, val.to_string());
            });
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, true);
            }
        });
    }
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_mapping_remark_changed(move |idx, val| {
            if idx < 0 {
                return;
            }
            ctrl.with_state(|sm| {
                sm.update_row_remark(idx as usize, val.to_string());
            });
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, true);
            }
        });
    }
    {
        let ctrl = controller.clone();
        win.on_mapping_probe_clicked(move |idx| {
            if idx < 0 {
                return;
            }
            let ctrl_inner = ctrl.clone();
            ctrl.runtime_handle().spawn(async move {
                let _ = ctrl_inner.probe_row_async(idx as usize).await;
            });
        });
    }
    {
        let ctrl = controller.clone();
        win.on_mapping_copy_public_clicked(move |idx| {
            if idx < 0 {
                return;
            }
            if let Err(err) = ctrl.copy_row_public_addr(idx as usize) {
                ctrl.with_state(|sm| sm.set_banner(BannerKind::Warning, err));
                ctrl.notify_ui();
            }
        });
    }
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_mapping_remove_clicked(move |idx| {
            if idx < 0 {
                return;
            }
            ctrl.with_state(|sm| {
                sm.remove_mapping_row(idx as usize);
            });
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }

    // 12. Collapsible logs, filter & export ZIP
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_toggle_logs_clicked(move || {
            ctrl.with_state(|sm| sm.toggle_logs_expanded());
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_log_filter_selected(move |idx| {
            ctrl.with_state(|sm| sm.set_log_filter(LogFilter::from_index(idx)));
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }
    {
        let ctrl = controller.clone();
        win.on_export_logs_clicked(move || {
            let default_name = default_diagnostic_zip_filename();
            let Some(path) = pick_export_logs_zip_path(&default_name) else {
                return;
            };
            let _ = ctrl.export_logs(&path);
        });
    }

    // 13. Dismiss banner
    {
        let ctrl = controller.clone();
        let weak = win.as_weak();
        let map_m = mapping_model.clone();
        let log_m = log_model.clone();
        win.on_dismiss_banner_clicked(move || {
            ctrl.with_state(|sm| sm.dismiss_banner());
            if let Some(w) = weak.upgrade() {
                let vm = ctrl.view_model();
                apply_view_model(&w, &map_m, &log_m, &vm, false);
            }
        });
    }
}

/// Applies [`WindowViewModel`] onto the Slint window and updates models in-place so active
/// `LineEdit` widgets retain focus and cursor position cleanly.
fn apply_view_model(
    win: &MainWindow,
    mapping_model: &VecModel<MappingRowItem>,
    log_model: &VecModel<LogRowItem>,
    vm: &WindowViewModel,
    preserve_active_text: bool,
) {
    win.set_app_version(SharedString::from(&vm.app_version));
    win.set_banner_text(SharedString::from(&vm.banner_text));
    win.set_banner_tone(vm.banner_kind as i32);

    // Section 1
    win.set_identity_loaded(vm.identity_loaded);
    win.set_identity_name(SharedString::from(&vm.identity_name));
    win.set_server_addr(SharedString::from(&vm.server_addr));
    win.set_approval_mode_label(SharedString::from(&vm.approval_mode_label));
    win.set_approval_mode_tone(vm.approval_mode_tone as i32);
    win.set_connection_label(SharedString::from(&vm.connection_label));
    win.set_connection_tone(vm.connection_tone);
    win.set_transport_label(SharedString::from(&vm.transport_label));
    win.set_rtt_label(SharedString::from(&vm.rtt_label));
    if !preserve_active_text && win.get_session_remark().as_str() != vm.session_remark {
        win.set_session_remark(SharedString::from(&vm.session_remark));
    }
    win.set_is_connected_or_active(vm.is_connected_or_active);
    win.set_primary_action_label(SharedString::from(&vm.primary_action_label));
    win.set_can_primary_action(vm.can_primary_action);
    win.set_last_error_text(SharedString::from(&vm.last_error_text));

    // Section 2
    win.set_session_running(vm.session_running);
    win.set_session_terminated(vm.session_terminated);
    win.set_selected_preset(vm.selected_preset.as_index());
    if !preserve_active_text && win.get_custom_minutes().as_str() != vm.custom_minutes {
        win.set_custom_minutes(SharedString::from(&vm.custom_minutes));
    }
    win.set_duration_hint(SharedString::from(&vm.duration_hint));
    win.set_remaining_label(SharedString::from(&vm.remaining_label));
    win.set_ttl_progress(vm.ttl_progress);
    win.set_expiring_soon(vm.expiring_soon);
    win.set_session_status_label(SharedString::from(&vm.session_status_label));
    win.set_session_status_tone(vm.session_status_tone as i32);
    win.set_pending_approval_label(SharedString::from(&vm.pending_approval_label));
    win.set_can_renew(vm.can_renew);
    win.set_terminate_title(SharedString::from(&vm.terminate_title));
    win.set_terminate_detail(SharedString::from(&vm.terminate_detail));
    win.set_can_reactivate(vm.can_reactivate);

    // Section 3
    win.set_quota_label(SharedString::from(&vm.quota_label));
    win.set_has_unsaved_changes(vm.has_unsaved_changes);
    win.set_has_public_addrs(vm.has_public_addrs);
    win.set_can_apply_changes(vm.can_apply_changes);
    win.set_is_probing_all(vm.is_probing_all);

    let desired_rows: Vec<MappingRowItem> = vm
        .mappings
        .iter()
        .map(|row| MappingRowItem {
            local_rule_id: SharedString::from(&row.local_rule_id),
            protocol: SharedString::from(&row.protocol_label),
            is_udp: row.protocol == portgate_protocol::MappingProtocol::Udp,
            target_ip: SharedString::from(&row.target_ip),
            target_port: SharedString::from(&row.target_port),
            remark: SharedString::from(&row.remark),
            public_addr: SharedString::from(&row.public_addr_display),
            has_public_addr: row.public_addr.is_some(),
            status_label: SharedString::from(&row.status_label),
            status_tone: row.status_tone as i32,
            probe_label: SharedString::from(&row.probe_label),
            probe_tone: row.probe_tone,
            traffic_label: SharedString::from(&row.traffic_label),
            note_text: SharedString::from(&row.note_text),
            note_is_error: row.note_is_error,
            is_dirty: row.is_dirty,
        })
        .collect();

    if !preserve_active_text {
        sync_vec_model_in_place(mapping_model, desired_rows);
    } else if mapping_model.row_count() == desired_rows.len() {
        // While typing inside a row's LineEdit, only update non-text metadata when changed
        // (and skip re-setting text if unchanged) to avoid moving cursor position.
        for (idx, next) in desired_rows.into_iter().enumerate() {
            if let Some(prev) = mapping_model.row_data(idx) {
                if prev.note_text != next.note_text
                    || prev.note_is_error != next.note_is_error
                    || prev.is_dirty != next.is_dirty
                    || prev.probe_label != next.probe_label
                    || prev.probe_tone != next.probe_tone
                {
                    mapping_model.set_row_data(idx, next);
                }
            }
        }
    }

    // Section 4
    win.set_logs_expanded(vm.logs_expanded);
    win.set_log_filter(vm.log_filter.as_index());
    win.set_logs_count_label(SharedString::from(&vm.logs_count_label));
    win.set_log_warn_count(vm.log_warn_count as i32);
    win.set_log_error_count(vm.log_error_count as i32);

    if vm.logs_expanded {
        let desired_logs: Vec<LogRowItem> = vm
            .logs
            .iter()
            .map(|l| LogRowItem {
                timestamp: SharedString::from(&l.timestamp),
                level: SharedString::from(&l.level_label),
                level_tone: l.level_tone,
                module: SharedString::from(&l.module),
                message: SharedString::from(&l.message),
            })
            .collect();
        sync_vec_model_in_place(log_model, desired_logs);
    } else if log_model.row_count() > 0 {
        log_model.set_vec(Vec::new());
    }
}

fn sync_vec_model_in_place<T: Clone + PartialEq + 'static>(model: &VecModel<T>, next: Vec<T>) {
    if model.row_count() == next.len() {
        for (idx, item) in next.into_iter().enumerate() {
            if model.row_data(idx).as_ref() != Some(&item) {
                model.set_row_data(idx, item);
            }
        }
    } else {
        model.set_vec(next);
    }
}
