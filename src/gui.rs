#![cfg(windows)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, GetDC, GetDeviceCaps, InvalidateRect, ReleaseDC,
    SetBkColor, SetBkMode, SetTextColor, UpdateWindow, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS,
    DEFAULT_CHARSET, DEFAULT_PITCH, FF_DONTCARE, FW_BOLD, FW_NORMAL, HBRUSH, HDC, HFONT,
    LOGPIXELSY, OUT_DEFAULT_PRECIS, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, EM_REPLACESEL, EM_SETSEL, ICC_PROGRESS_CLASS, ICC_STANDARD_CLASSES,
    INITCOMMONCONTROLSEX, PBM_SETMARQUEE, PBS_MARQUEE,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, LoadCursorW, MessageBoxW, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetWindowLongPtrW, SetWindowTextW,
    ShowWindow, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON,
    BS_GROUPBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY,
    GWLP_USERDATA, HMENU, IDC_ARROW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION,
    MB_ICONWARNING, MB_OK, MB_YESNO, MINMAXINFO, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WM_APP,
    WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_GETMINMAXINFO, WM_SETFONT,
    WM_SIZE, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_GROUP, WS_OVERLAPPEDWINDOW,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::config::{load_ui_config, save_text_file, validate_backup_filename, UiConfig};
use crate::engine::{Engine, PrivacyReport};
use crate::policies::{Action, Level, APP_NAME};
use crate::sys::{run_self_elevated, to_wide, SystemBackend, WinSystem};

const BST_UNCHECKED: usize = 0;
const BST_CHECKED: usize = 1;
const SS_LEFT: u32 = 0x0000_0000;
const SS_RIGHT: u32 = 0x0000_0002;

const WM_APP_SCAN_DONE: u32 = WM_APP + 1;
const WM_APP_ACTION_DONE: u32 = WM_APP + 2;
const WM_APP_REPORT_DONE: u32 = WM_APP + 3;

const ID_BTN_SELECT_ALL: u16 = 101;
const ID_BTN_CLEAR_ALL: u16 = 102;
const ID_BTN_RECOMMENDED: u16 = 103;
const ID_BTN_APPLY: u16 = 104;
const ID_BTN_SCAN: u16 = 105;
const ID_CHK_DRY_RUN: u16 = 106;
const ID_BTN_REPORT: u16 = 107;
const ID_BTN_BACKUP_UI: u16 = 108;
const ID_BTN_RESTORE_UI: u16 = 109;
const ID_BTN_RESTORE_DEFAULTS: u16 = 110;
const ID_BTN_ROLLBACK_BACKUP: u16 = 111;
const ID_RADIO_CONSERVATIVE: u16 = 120;
const ID_RADIO_AGGRESSIVE: u16 = 121;
const ID_RADIO_CUSTOM: u16 = 122;
const ID_CHK_OPTION_BASE: u16 = 200;

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

const COLOR_BG: COLORREF = rgb(243, 243, 243);
const COLOR_EDIT_BG: COLORREF = rgb(255, 255, 255);
const COLOR_TEXT: COLORREF = rgb(26, 26, 26);
const COLOR_MUTED: COLORREF = rgb(95, 95, 95);
const COLOR_SUCCESS: COLORREF = rgb(16, 124, 16);
const COLOR_WARNING: COLORREF = rgb(198, 96, 0);
const COLOR_ERROR: COLORREF = rgb(196, 43, 28);

struct ScanPayload {
    report: PrivacyReport,
    formatted: String,
    sync_checkboxes: bool,
}

struct ActionPayload {
    title: String,
    success: bool,
    output: String,
    rescan: bool,
}

struct ReportPayload {
    result: Result<PathBuf, String>,
}

struct GuiState {
    hwnd: HWND,
    dpi: i32,
    bg_brush: HBRUSH,
    edit_brush: HBRUSH,
    font_title: HFONT,
    font_ui: HFONT,
    font_bold: HFONT,
    font_small: HFONT,
    font_mono: HFONT,

    lbl_title: HWND,
    lbl_status: HWND,
    lbl_score: HWND,
    status_color: COLORREF,
    score_color: COLORREF,

    grp_left: HWND,
    btn_select_all: HWND,
    btn_clear_all: HWND,
    btn_recommended: HWND,
    lbl_left_hint: HWND,
    chk_options: [HWND; Action::COUNT],
    lbl_descriptions: [HWND; Action::COUNT],

    grp_right: HWND,
    grp_level: HWND,
    radio_conservative: HWND,
    radio_aggressive: HWND,
    radio_custom: HWND,
    lbl_level_desc: [HWND; 3],

    btn_apply: HWND,
    btn_scan: HWND,
    chk_dry_run: HWND,
    btn_report: HWND,
    btn_backup_ui: HWND,
    btn_restore_ui: HWND,
    btn_restore_defaults: HWND,
    btn_rollback_backup: HWND,

    grp_status: HWND,
    txt_status: HWND,
    progress: HWND,

    grp_log: HWND,
    txt_log: HWND,

    privacy_score: u8,
    busy: bool,
}

impl GuiState {
    fn s(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn config_path(&self) -> PathBuf {
        WinSystem.home_dir().join(".privacy-guard").join("config.json")
    }

    fn backup_dir(&self) -> PathBuf {
        WinSystem.home_dir().join(".privacy-guard").join("backups")
    }

    fn log_message(&self, msg: &str) {
        let line = format!("[{}] {msg}\r\n", WinSystem.now_parts().hms());
        append_edit_text(self.txt_log, &line);
    }

    fn set_status_text(&self, text: &str) {
        let w = to_wide(text);
        unsafe { SetWindowTextW(self.txt_status, w.as_ptr()) };
    }

    fn append_status_text(&self, text: &str) {
        let mut normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
        if !normalized.ends_with("\r\n") {
            normalized.push_str("\r\n");
        }
        append_edit_text(self.txt_status, &normalized);
    }

    fn set_busy(&mut self, busy: bool) {
        self.busy = busy;
        let en = if busy { 0 } else { 1 };
        unsafe {
            EnableWindow(self.btn_apply, en);
            EnableWindow(self.btn_scan, en);
            EnableWindow(self.btn_restore_defaults, en);
            EnableWindow(self.btn_rollback_backup, en);
            SendMessageW(
                self.progress,
                PBM_SETMARQUEE,
                if busy { 1 } else { 0 },
                35,
            );
        }
    }

    fn read_ui_config(&self) -> UiConfig {
        let mut cfg = UiConfig::default();
        for (i, &chk) in self.chk_options.iter().enumerate() {
            cfg.selected[i] = is_checked(chk);
        }
        cfg.level = if is_checked(self.radio_conservative) {
            Level::Conservative
        } else if is_checked(self.radio_aggressive) {
            Level::Aggressive
        } else {
            Level::Custom
        };
        cfg.dry_run = is_checked(self.chk_dry_run);
        cfg
    }

    fn apply_ui_config(&self, cfg: &UiConfig) {
        for (i, &chk) in self.chk_options.iter().enumerate() {
            set_checked(chk, cfg.selected[i]);
        }
        set_checked(self.radio_conservative, cfg.level == Level::Conservative);
        set_checked(self.radio_aggressive, cfg.level == Level::Aggressive);
        set_checked(
            self.radio_custom,
            cfg.level != Level::Conservative && cfg.level != Level::Aggressive,
        );
        set_checked(self.chk_dry_run, cfg.dry_run);
    }

    fn save_config(&self) {
        let cfg = self.read_ui_config();
        match save_text_file(&self.config_path(), &cfg.to_json()) {
            Ok(()) => self.log_message("Configuration saved"),
            Err(e) => self.log_message(&format!("Error saving configuration: {e}")),
        }
    }

    fn load_config(&self) {
        let path = self.config_path();
        if !path.exists() {
            self.log_message("No saved UI config yet");
            return;
        }
        match load_ui_config(&path) {
            Ok(cfg) => {
                self.apply_ui_config(&cfg);
                self.log_message("Configuration loaded");
            }
            Err(e) => self.log_message(&format!("Error loading configuration: {e}")),
        }
    }

    fn start_scan(&mut self, sync_checkboxes: bool) {
        if self.busy {
            return;
        }
        self.set_busy(true);
        self.log_message(if sync_checkboxes {
            "Running startup privacy scan..."
        } else {
            "Scanning privacy status..."
        });
        let hwnd_raw = self.hwnd as usize;
        std::thread::spawn(move || {
            let engine = Engine::new(&WinSystem, true, true, false);
            let report = engine.scan_status();
            let formatted = engine.format_status_gui(&report);
            let payload = Box::new(ScanPayload {
                report,
                formatted,
                sync_checkboxes,
            });
            let raw = Box::into_raw(payload);
            unsafe {
                if PostMessageW(hwnd_raw as HWND, WM_APP_SCAN_DONE, 0, raw as LPARAM) == 0 {
                    drop(Box::from_raw(raw));
                }
            }
        });
    }

    fn start_apply(&mut self) {
        if self.busy {
            return;
        }
        let cfg = self.read_ui_config();
        let selected = cfg.selected_actions();
        if selected.is_empty() {
            show_msg(
                self.hwnd,
                "Nothing selected",
                "Select at least one protection checkbox before applying.",
                MB_OK | MB_ICONWARNING,
            );
            return;
        }

        self.save_config();
        self.set_busy(true);
        self.set_status_text("Applying privacy & security protection...\r\n");

        let aggressive_services = cfg.level == Level::Aggressive;
        let mut cli_args: Vec<String> = if aggressive_services {
            vec!["--aggressive".to_string()]
        } else {
            selected
                .iter()
                .map(|a| a.cli_flag().to_string())
                .collect()
        };
        if cfg.dry_run {
            cli_args.push("--dry-run".to_string());
        }
        self.log_message(&format!("Applying: {}", cli_args.join(" ")));

        let dry_run = cfg.dry_run;
        let hwnd_raw = self.hwnd as usize;
        std::thread::spawn(move || {
            let (success, output) = if !dry_run && !WinSystem.is_admin() {
                match run_self_elevated(&cli_args) {
                    Ok((0, out)) => (true, out),
                    Ok((code, out)) => (
                        false,
                        if out.trim().is_empty() {
                            format!("Exited with code {code}")
                        } else {
                            out
                        },
                    ),
                    Err(err) => (false, err),
                }
            } else {
                let mut buf = String::new();
                let ok = {
                    let mut engine = Engine::new(&WinSystem, dry_run, false, dry_run)
                        .with_sink(|_, line| {
                            buf.push_str(line);
                            buf.push('\n');
                        });
                    engine.init_dirs();
                    engine.apply_actions(&selected, aggressive_services);
                    engine.save_registry_backup();
                    !engine.had_errors
                };
                (ok, buf)
            };

            let payload = Box::new(ActionPayload {
                title: "Apply Privacy Protection".to_string(),
                success,
                output,
                rescan: success,
            });
            let raw = Box::into_raw(payload);
            unsafe {
                if PostMessageW(hwnd_raw as HWND, WM_APP_ACTION_DONE, 0, raw as LPARAM) == 0 {
                    drop(Box::from_raw(raw));
                }
            }
        });
    }

    fn start_restore_defaults(&mut self) {
        if self.busy {
            return;
        }
        let ans = show_msg(
            self.hwnd,
            "Confirm Restore",
            "Restore common Windows privacy & security defaults?\n\
             This re-enables telemetry/ads/AI/location policies, services, and scheduled tasks.\n\
             Removed AppX apps are not reinstalled.",
            MB_YESNO | MB_ICONQUESTION,
        );
        if ans != IDYES {
            return;
        }

        let dry_run = is_checked(self.chk_dry_run);
        self.set_busy(true);
        self.set_status_text("Restoring Windows defaults...\r\n");
        self.log_message("Restoring Windows defaults...");

        let hwnd_raw = self.hwnd as usize;
        std::thread::spawn(move || {
            let mut cli_args = vec!["--restore".to_string(), "--status".to_string()];
            if dry_run {
                cli_args.insert(0, "--dry-run".to_string());
            }

            let (success, output) = if !dry_run && !WinSystem.is_admin() {
                match run_self_elevated(&cli_args) {
                    Ok((0, out)) => (true, out),
                    Ok((code, out)) => (
                        false,
                        if out.trim().is_empty() {
                            format!("Exited with code {code}")
                        } else {
                            out
                        },
                    ),
                    Err(err) => (false, err),
                }
            } else {
                let mut buf = String::new();
                let ok = {
                    let mut engine = Engine::new(&WinSystem, dry_run, false, dry_run)
                        .with_sink(|_, line| {
                            buf.push_str(line);
                            buf.push('\n');
                        });
                    engine.init_dirs();
                    engine.restore_defaults();
                    engine.save_registry_backup();
                    !engine.had_errors
                };
                (ok, buf)
            };

            let payload = Box::new(ActionPayload {
                title: "Restore Windows Defaults".to_string(),
                success,
                output,
                rescan: success,
            });
            let raw = Box::into_raw(payload);
            unsafe {
                if PostMessageW(hwnd_raw as HWND, WM_APP_ACTION_DONE, 0, raw as LPARAM) == 0 {
                    drop(Box::from_raw(raw));
                }
            }
        });
    }

    fn start_rollback_backup(&mut self) {
        if self.busy {
            return;
        }
        let dir = self.backup_dir();
        let _ = std::fs::create_dir_all(&dir);
        let Some(path) = open_json_dialog(self.hwnd, &dir, "Select Registry Backup to Roll Back")
        else {
            return;
        };

        let ans = show_msg(
            self.hwnd,
            "Confirm Registry Rollback",
            &format!(
                "Roll back managed registry values from:\n{}\n\nOnly keys managed by Windows Privacy Guard will be touched.",
                path.display()
            ),
            MB_YESNO | MB_ICONQUESTION,
        );
        if ans != IDYES {
            return;
        }

        let dry_run = is_checked(self.chk_dry_run);
        let same_dir = path.parent().map(|p| p == dir.as_path()).unwrap_or(false);
        let safe_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| same_dir && validate_backup_filename(n))
            .map(|n| n.to_string());

        if !dry_run && !WinSystem.is_admin() && safe_name.is_none() {
            show_msg(
                self.hwnd,
                "Backup Location Restricted",
                "For elevated rollback, choose a backup JSON stored inside %USERPROFILE%\\.privacy-guard\\backups, or run this tool as Administrator.",
                MB_OK | MB_ICONWARNING,
            );
            return;
        }

        self.set_busy(true);
        self.set_status_text("Rolling back registry backup...\r\n");
        self.log_message(&format!("Rolling back backup: {}", path.display()));

        let hwnd_raw = self.hwnd as usize;
        std::thread::spawn(move || {
            let (success, output) = if !dry_run && !WinSystem.is_admin() {
                let args = vec![
                    "--restore-backup-name".to_string(),
                    safe_name.unwrap_or_default(),
                ];
                match run_self_elevated(&args) {
                    Ok((0, out)) => (true, out),
                    Ok((code, out)) => (
                        false,
                        if out.trim().is_empty() {
                            format!("Exited with code {code}")
                        } else {
                            out
                        },
                    ),
                    Err(err) => (false, err),
                }
            } else {
                let mut buf = String::new();
                let res = {
                    let mut engine = Engine::new(&WinSystem, dry_run, true, dry_run)
                        .with_sink(|_, line| {
                            buf.push_str(line);
                            buf.push('\n');
                        });
                    engine.init_dirs();
                    engine.restore_from_backup(&path).map(|_| !engine.had_errors)
                };
                match res {
                    Ok(ok) => (ok, buf),
                    Err(err) => (false, err),
                }
            };

            let payload = Box::new(ActionPayload {
                title: "Registry Backup Rollback".to_string(),
                success,
                output,
                rescan: success,
            });
            let raw = Box::into_raw(payload);
            unsafe {
                if PostMessageW(hwnd_raw as HWND, WM_APP_ACTION_DONE, 0, raw as LPARAM) == 0 {
                    drop(Box::from_raw(raw));
                }
            }
        });
    }

    fn start_generate_report(&mut self) {
        if self.busy {
            return;
        }
        self.set_busy(true);
        self.log_message("Generating HTML privacy report...");
        let hwnd_raw = self.hwnd as usize;
        std::thread::spawn(move || {
            let engine = Engine::new(&WinSystem, true, true, false);
            let report = engine.scan_status();
            let result = engine.generate_html_report(&report);
            let payload = Box::new(ReportPayload { result });
            let raw = Box::into_raw(payload);
            unsafe {
                if PostMessageW(hwnd_raw as HWND, WM_APP_REPORT_DONE, 0, raw as LPARAM) == 0 {
                    drop(Box::from_raw(raw));
                }
            }
        });
    }

    fn backup_ui_settings(&self) {
        let cfg = self.read_ui_config();
        let now = WinSystem.now_parts();
        let path = self
            .backup_dir()
            .join(format!("ui_backup_{}.json", now.file_stamp()));
        let content = cfg.to_backup_json(&now.iso_timestamp(), self.privacy_score);
        match save_text_file(&path, &content) {
            Ok(()) => {
                let msg = format!("Saved to:\n{}", path.display());
                self.log_message(&format!("UI backup saved: {}", path.display()));
                show_msg(self.hwnd, "Backup Created", &msg, MB_OK | MB_ICONINFORMATION);
            }
            Err(e) => {
                self.log_message(&format!("UI backup failed: {e}"));
                show_msg(self.hwnd, "Error", &e, MB_OK | MB_ICONERROR);
            }
        }
    }

    fn restore_ui_settings(&self) {
        let dir = self.backup_dir();
        let _ = std::fs::create_dir_all(&dir);
        let Some(path) = open_json_dialog(self.hwnd, &dir, "Select UI Backup") else {
            return;
        };
        match load_ui_config(&path) {
            Ok(cfg) => {
                self.apply_ui_config(&cfg);
                self.save_config();
                self.log_message(&format!("UI settings restored from {}", path.display()));
                show_msg(
                    self.hwnd,
                    "Restored",
                    "UI settings restored from backup.",
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            Err(e) => {
                self.log_message(&format!("Restore UI failed: {e}"));
                show_msg(self.hwnd, "Error", &e, MB_OK | MB_ICONERROR);
            }
        }
    }

    fn layout(&self) {
        let mut rc: RECT = unsafe { zeroed() };
        unsafe { GetClientRect(self.hwnd, &mut rc) };
        let w = (rc.right - rc.left).max(self.s(940));
        let h = (rc.bottom - rc.top).max(self.s(720));

        let pad = self.s(14);
        let gap = self.s(12);
        let header_h = self.s(32);
        let log_h = self.s(124);

        let score_w = self.s(90);
        let status_w = self.s(160);
        let title_w = (w - pad * 2 - score_w - status_w - self.s(12)).max(self.s(220));
        move_w(self.lbl_title, pad, pad, title_w, header_h);
        move_w(
            self.lbl_status,
            w - pad - score_w - status_w - self.s(8),
            pad + self.s(6),
            status_w,
            self.s(24),
        );
        move_w(
            self.lbl_score,
            w - pad - score_w,
            pad + self.s(6),
            score_w,
            self.s(24),
        );

        let body_y = pad + header_h + self.s(6);
        let body_h = (h - body_y - log_h - pad * 2).max(self.s(460));
        let left_w = ((w - pad * 2 - gap) * 56 / 100).max(self.s(500));
        let right_x = pad + left_w + gap;
        let right_w = (w - right_x - pad).max(self.s(360));

        // Left group: Privacy & Security Options
        move_w(self.grp_left, pad, body_y, left_w, body_h);
        let lx = pad + self.s(12);
        let mut ly = body_y + self.s(22);
        let qbtn_w = self.s(104);
        let qbtn_h = self.s(26);
        move_w(self.btn_select_all, lx, ly, qbtn_w, qbtn_h);
        move_w(self.btn_clear_all, lx + qbtn_w + self.s(8), ly, qbtn_w, qbtn_h);
        move_w(
            self.btn_recommended,
            lx + (qbtn_w + self.s(8)) * 2,
            ly,
            self.s(118),
            qbtn_h,
        );
        ly += qbtn_h + self.s(6);

        move_w(self.lbl_left_hint, lx, ly, left_w - self.s(24), self.s(17));
        ly += self.s(21);

        let avail_rows_h = (body_y + body_h - ly - self.s(10)).max(self.s(300));
        let row_h = (avail_rows_h / (Action::COUNT as i32)).clamp(self.s(21), self.s(30));
        let chk_w = self.s(205);
        let desc_x = lx + chk_w + self.s(6);
        let desc_w = (left_w - chk_w - self.s(30)).max(self.s(150));
        for i in 0..Action::COUNT {
            move_w(self.chk_options[i], lx, ly, chk_w, row_h);
            move_w(
                self.lbl_descriptions[i],
                desc_x,
                ly + self.s(2),
                desc_w,
                row_h,
            );
            ly += row_h;
        }

        // Right group: Controls & Status
        move_w(self.grp_right, right_x, body_y, right_w, body_h);
        let rx = right_x + self.s(12);
        let rw = right_w - self.s(24);
        let mut ry = body_y + self.s(22);

        let lvl_h = self.s(86);
        move_w(self.grp_level, rx, ry, rw, lvl_h);
        let radio_w = self.s(104);
        let rdesc_x = rx + self.s(10) + radio_w + self.s(6);
        let rdesc_w = (rw - radio_w - self.s(26)).max(self.s(100));
        let radios = [
            self.radio_conservative,
            self.radio_aggressive,
            self.radio_custom,
        ];
        for i in 0..3 {
            let y = ry + self.s(19) + (i as i32) * self.s(21);
            move_w(radios[i], rx + self.s(10), y, radio_w, self.s(20));
            move_w(self.lbl_level_desc[i], rdesc_x, y + self.s(2), rdesc_w, self.s(18));
        }
        ry += lvl_h + self.s(7);

        let btn_h = self.s(28);
        move_w(self.btn_apply, rx, ry, rw, btn_h);
        ry += btn_h + self.s(5);
        move_w(self.btn_scan, rx, ry, rw, btn_h);
        ry += btn_h + self.s(4);
        move_w(self.chk_dry_run, rx, ry, rw, self.s(21));
        ry += self.s(24);

        let third_w = (rw - self.s(12)) / 3;
        move_w(self.btn_report, rx, ry, third_w, self.s(25));
        move_w(self.btn_backup_ui, rx + third_w + self.s(6), ry, third_w, self.s(25));
        move_w(
            self.btn_restore_ui,
            rx + (third_w + self.s(6)) * 2,
            ry,
            rw - (third_w + self.s(6)) * 2,
            self.s(25),
        );
        ry += self.s(30);

        let half_w = (rw - self.s(6)) / 2;
        move_w(self.btn_rollback_backup, rx, ry, half_w, btn_h);
        move_w(
            self.btn_restore_defaults,
            rx + half_w + self.s(6),
            ry,
            rw - half_w - self.s(6),
            btn_h,
        );
        ry += btn_h + self.s(8);

        let prog_h = self.s(13);
        let status_h = (body_y + body_h - ry - prog_h - self.s(16)).max(self.s(90));
        move_w(self.grp_status, rx, ry, rw, status_h);
        move_w(
            self.txt_status,
            rx + self.s(8),
            ry + self.s(19),
            rw - self.s(16),
            status_h - self.s(27),
        );
        move_w(self.progress, rx, ry + status_h + self.s(5), rw, prog_h);

        let log_y = body_y + body_h + self.s(8);
        move_w(self.grp_log, pad, log_y, w - pad * 2, log_h);
        move_w(
            self.txt_log,
            pad + self.s(10),
            log_y + self.s(19),
            w - pad * 2 - self.s(20),
            log_h - self.s(27),
        );
    }
}

fn move_w(hwnd: HWND, x: i32, y: i32, w: i32, h: i32) {
    unsafe { MoveWindow(hwnd, x, y, w.max(1), h.max(1), 1) };
}

fn is_checked(hwnd: HWND) -> bool {
    unsafe { SendMessageW(hwnd, BM_GETCHECK, 0, 0) as usize == BST_CHECKED }
}

fn set_checked(hwnd: HWND, checked: bool) {
    let val = if checked { BST_CHECKED } else { BST_UNCHECKED };
    unsafe { SendMessageW(hwnd, BM_SETCHECK, val, 0) };
}

fn append_edit_text(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    unsafe {
        SendMessageW(hwnd, EM_SETSEL, usize::MAX, -1);
        SendMessageW(hwnd, EM_REPLACESEL, 0, wide.as_ptr() as LPARAM);
    }
}

fn show_msg(parent: HWND, title: &str, text: &str, flags: u32) -> i32 {
    let title_w = to_wide(title);
    let text_w = to_wide(text);
    unsafe { MessageBoxW(parent, text_w.as_ptr(), title_w.as_ptr(), flags) }
}

fn open_json_dialog(owner: HWND, initial_dir: &PathBuf, title_txt: &str) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 1024];
    let filter: Vec<u16> = "JSON files (*.json)\0*.json\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide(title_txt);
    let dir_str = initial_dir.to_string_lossy();
    let dir_w = to_wide(&dir_str);

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrInitialDir = dir_w.as_ptr();
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let nul = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..nul])))
}

unsafe fn make_font(name: &str, point_size: i32, dpi: i32, bold: bool) -> HFONT {
    let height = -((point_size * dpi + 36) / 72);
    let face = to_wide(name);
    CreateFontW(
        height,
        0,
        0,
        0,
        if bold { FW_BOLD as i32 } else { FW_NORMAL as i32 },
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        (DEFAULT_PITCH | FF_DONTCARE) as u32,
        face.as_ptr(),
    )
}

unsafe fn create_ctrl(
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    parent: HWND,
    id: u16,
    hinst: *mut c_void,
    font: HFONT,
) -> HWND {
    let cls_w = to_wide(class);
    let txt_w = to_wide(text);
    let hwnd = CreateWindowExW(
        ex_style,
        cls_w.as_ptr(),
        txt_w.as_ptr(),
        style | WS_CHILD | WS_VISIBLE,
        0,
        0,
        10,
        10,
        parent,
        id as usize as HMENU,
        hinst,
        null(),
    );
    if !hwnd.is_null() && !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
    hwnd
}

pub fn run_gui() -> i32 {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(null());
        let class_name = to_wide("WindowsPrivacyGuardMainWindow");
        let bg_brush = CreateSolidBrush(COLOR_BG);

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: null_mut(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: bg_brush,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: null_mut(),
        };
        if RegisterClassExW(&wc) == 0 {
            DeleteObject(bg_brush as *mut c_void);
            return 1;
        }

        let hdc = GetDC(null_mut());
        let dpi = if !hdc.is_null() {
            let d = GetDeviceCaps(hdc, LOGPIXELSY as i32);
            ReleaseDC(null_mut(), hdc);
            if d > 0 { d } else { 96 }
        } else {
            96
        };
        let win_w = (1120 * dpi + 48) / 96;
        let win_h = (820 * dpi + 48) / 96;
        let sx = GetSystemMetrics(SM_CXSCREEN);
        let sy = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((sx - win_w) / 2).max(20);
        let pos_y = ((sy - win_h) / 2).max(20);

        let title_w = to_wide(APP_NAME);
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            DeleteObject(bg_brush as *mut c_void);
            return 1;
        }

        let edit_brush = CreateSolidBrush(COLOR_EDIT_BG);
        let font_title = make_font("Segoe UI", 16, dpi, true);
        let font_ui = make_font("Segoe UI", 9, dpi, false);
        let font_bold = make_font("Segoe UI", 10, dpi, true);
        let font_small = make_font("Segoe UI", 8, dpi, false);
        let font_mono = make_font("Consolas", 9, dpi, false);

        let lbl_title = create_ctrl("STATIC", APP_NAME, SS_LEFT, 0, hwnd, 0, hinst, font_title);
        let lbl_status =
            create_ctrl("STATIC", "Scanning...", SS_RIGHT, 0, hwnd, 0, hinst, font_bold);
        let lbl_score = create_ctrl("STATIC", "", SS_RIGHT, 0, hwnd, 0, hinst, font_bold);

        let grp_left = create_ctrl(
            "BUTTON",
            "Privacy & Security Hardening Options",
            BS_GROUPBOX as u32,
            0,
            hwnd,
            0,
            hinst,
            font_bold,
        );
        let btn_select_all = create_ctrl(
            "BUTTON",
            "Select All",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_SELECT_ALL,
            hinst,
            font_ui,
        );
        let btn_clear_all = create_ctrl(
            "BUTTON",
            "Clear All",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_CLEAR_ALL,
            hinst,
            font_ui,
        );
        let btn_recommended = create_ctrl(
            "BUTTON",
            "Recommended",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_RECOMMENDED,
            hinst,
            font_bold,
        );
        let lbl_left_hint = create_ctrl(
            "STATIC",
            "Checked = will be applied. Status report on the right is live system state.",
            SS_LEFT,
            0,
            hwnd,
            0,
            hinst,
            font_small,
        );

        let mut chk_options = [null_mut(); Action::COUNT];
        let mut lbl_descriptions = [null_mut(); Action::COUNT];
        for (i, action) in Action::ALL.iter().enumerate() {
            chk_options[i] = create_ctrl(
                "BUTTON",
                action.label(),
                BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
                0,
                hwnd,
                ID_CHK_OPTION_BASE + i as u16,
                hinst,
                font_ui,
            );
            lbl_descriptions[i] = create_ctrl(
                "STATIC",
                action.description(),
                SS_LEFT,
                0,
                hwnd,
                0,
                hinst,
                font_small,
            );
        }

        let grp_right = create_ctrl(
            "BUTTON",
            "Controls & Status",
            BS_GROUPBOX as u32,
            0,
            hwnd,
            0,
            hinst,
            font_bold,
        );
        let grp_level = create_ctrl(
            "BUTTON",
            "Privacy Level",
            BS_GROUPBOX as u32,
            0,
            hwnd,
            0,
            hinst,
            font_ui,
        );
        let radio_conservative = create_ctrl(
            "BUTTON",
            "Conservative",
            BS_AUTORADIOBUTTON as u32 | WS_GROUP | WS_TABSTOP,
            0,
            hwnd,
            ID_RADIO_CONSERVATIVE,
            hinst,
            font_ui,
        );
        let radio_aggressive = create_ctrl(
            "BUTTON",
            "Aggressive",
            BS_AUTORADIOBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_RADIO_AGGRESSIVE,
            hinst,
            font_ui,
        );
        let radio_custom = create_ctrl(
            "BUTTON",
            "Custom",
            BS_AUTORADIOBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_RADIO_CUSTOM,
            hinst,
            font_ui,
        );
        set_checked(radio_custom, true);

        let lbl_level_desc = [
            create_ctrl(
                "STATIC",
                "Telemetry, ads, AI/Recall, location, feedback",
                SS_LEFT,
                0,
                hwnd,
                0,
                hinst,
                font_small,
            ),
            create_ctrl(
                "STATIC",
                "Full hardening including Hello, OneDrive + bloatware",
                SS_LEFT,
                0,
                hwnd,
                0,
                hinst,
                font_small,
            ),
            create_ctrl(
                "STATIC",
                "Apply exactly what is checked on the left",
                SS_LEFT,
                0,
                hwnd,
                0,
                hinst,
                font_small,
            ),
        ];

        let btn_apply = create_ctrl(
            "BUTTON",
            "Apply Privacy Protection",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_APPLY,
            hinst,
            font_bold,
        );
        let btn_scan = create_ctrl(
            "BUTTON",
            "Scan Current Status",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_SCAN,
            hinst,
            font_ui,
        );
        let chk_dry_run = create_ctrl(
            "BUTTON",
            "Dry run (preview only, no changes)",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_CHK_DRY_RUN,
            hinst,
            font_ui,
        );
        let btn_report = create_ctrl(
            "BUTTON",
            "Report",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_REPORT,
            hinst,
            font_ui,
        );
        let btn_backup_ui = create_ctrl(
            "BUTTON",
            "Backup UI",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_BACKUP_UI,
            hinst,
            font_ui,
        );
        let btn_restore_ui = create_ctrl(
            "BUTTON",
            "Restore UI",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_RESTORE_UI,
            hinst,
            font_ui,
        );
        let btn_rollback_backup = create_ctrl(
            "BUTTON",
            "Rollback Backup...",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_ROLLBACK_BACKUP,
            hinst,
            font_ui,
        );
        let btn_restore_defaults = create_ctrl(
            "BUTTON",
            "Restore Defaults",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            0,
            hwnd,
            ID_BTN_RESTORE_DEFAULTS,
            hinst,
            font_ui,
        );

        let grp_status = create_ctrl(
            "BUTTON",
            "Status Report",
            BS_GROUPBOX as u32,
            0,
            hwnd,
            0,
            hinst,
            font_ui,
        );
        let txt_status = create_ctrl(
            "EDIT",
            "",
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_BORDER,
            0,
            hwnd,
            0,
            hinst,
            font_mono,
        );
        let progress = create_ctrl(
            "msctls_progress32",
            "",
            PBS_MARQUEE,
            0,
            hwnd,
            0,
            hinst,
            null_mut(),
        );

        let grp_log = create_ctrl(
            "BUTTON",
            "Activity Log",
            BS_GROUPBOX as u32,
            0,
            hwnd,
            0,
            hinst,
            font_bold,
        );
        let txt_log = create_ctrl(
            "EDIT",
            "",
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_BORDER,
            0,
            hwnd,
            0,
            hinst,
            font_mono,
        );

        let mut state = Box::new(GuiState {
            hwnd,
            dpi,
            bg_brush,
            edit_brush,
            font_title,
            font_ui,
            font_bold,
            font_small,
            font_mono,
            lbl_title,
            lbl_status,
            lbl_score,
            status_color: COLOR_MUTED,
            score_color: COLOR_MUTED,
            grp_left,
            btn_select_all,
            btn_clear_all,
            btn_recommended,
            lbl_left_hint,
            chk_options,
            lbl_descriptions,
            grp_right,
            grp_level,
            radio_conservative,
            radio_aggressive,
            radio_custom,
            lbl_level_desc,
            btn_apply,
            btn_scan,
            chk_dry_run,
            btn_report,
            btn_backup_ui,
            btn_restore_ui,
            btn_restore_defaults,
            btn_rollback_backup,
            grp_status,
            txt_status,
            progress,
            grp_log,
            txt_log,
            privacy_score: 0,
            busy: false,
        });

        state.layout();
        state.load_config();
        if !WinSystem.is_admin() {
            state.log_message("Not running as Administrator — Apply will request elevation.");
        }
        state.start_scan(true);

        let state_ptr = Box::into_raw(state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        0
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut GuiState;

    match msg {
        WM_GETMINMAXINFO => {
            if !state_ptr.is_null() {
                let state = &*state_ptr;
                let mmi = &mut *(lparam as *mut MINMAXINFO);
                mmi.ptMinTrackSize.x = state.s(940);
                mmi.ptMinTrackSize.y = state.s(720);
            }
            0
        }
        WM_SIZE => {
            if !state_ptr.is_null() {
                (*state_ptr).layout();
            }
            0
        }
        WM_CTLCOLORSTATIC => {
            if !state_ptr.is_null() {
                let state = &*state_ptr;
                let hdc = wparam as HDC;
                let ctrl = lparam as HWND;
                if ctrl == state.txt_status || ctrl == state.txt_log {
                    SetTextColor(hdc, COLOR_TEXT);
                    SetBkColor(hdc, COLOR_EDIT_BG);
                    return state.edit_brush as LRESULT;
                }
                let color = if ctrl == state.lbl_status {
                    state.status_color
                } else if ctrl == state.lbl_score {
                    state.score_color
                } else if ctrl == state.lbl_left_hint
                    || state.lbl_descriptions.contains(&ctrl)
                    || state.lbl_level_desc.contains(&ctrl)
                {
                    COLOR_MUTED
                } else {
                    COLOR_TEXT
                };
                SetTextColor(hdc, color);
                SetBkMode(hdc, TRANSPARENT as i32);
                return state.bg_brush as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLOREDIT => {
            if !state_ptr.is_null() {
                let state = &*state_ptr;
                let hdc = wparam as HDC;
                SetTextColor(hdc, COLOR_TEXT);
                SetBkColor(hdc, COLOR_EDIT_BG);
                return state.edit_brush as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            if !state_ptr.is_null() {
                let state = &mut *state_ptr;
                let id = (wparam & 0xffff) as u16;
                match id {
                    ID_BTN_SELECT_ALL => {
                        for &chk in &state.chk_options {
                            set_checked(chk, true);
                        }
                        set_checked(state.radio_conservative, false);
                        set_checked(state.radio_aggressive, false);
                        set_checked(state.radio_custom, true);
                        state.log_message("All protections selected");
                    }
                    ID_BTN_CLEAR_ALL => {
                        for &chk in &state.chk_options {
                            set_checked(chk, false);
                        }
                        set_checked(state.radio_conservative, false);
                        set_checked(state.radio_aggressive, false);
                        set_checked(state.radio_custom, true);
                        state.log_message("All protections cleared");
                    }
                    ID_BTN_RECOMMENDED => {
                        let mut cfg = state.read_ui_config();
                        cfg.apply_preset(Level::Recommended);
                        cfg.level = Level::Custom;
                        state.apply_ui_config(&cfg);
                        state.log_message("Recommended protections set");
                    }
                    ID_RADIO_CONSERVATIVE => {
                        let mut cfg = state.read_ui_config();
                        cfg.apply_preset(Level::Conservative);
                        state.apply_ui_config(&cfg);
                        state.log_message("Level preset applied: conservative");
                    }
                    ID_RADIO_AGGRESSIVE => {
                        let mut cfg = state.read_ui_config();
                        cfg.apply_preset(Level::Aggressive);
                        state.apply_ui_config(&cfg);
                        state.log_message("Level preset applied: aggressive");
                    }
                    ID_RADIO_CUSTOM => {}
                    ID_BTN_APPLY => state.start_apply(),
                    ID_BTN_SCAN => state.start_scan(false),
                    ID_BTN_REPORT => state.start_generate_report(),
                    ID_BTN_BACKUP_UI => state.backup_ui_settings(),
                    ID_BTN_RESTORE_UI => state.restore_ui_settings(),
                    ID_BTN_ROLLBACK_BACKUP => state.start_rollback_backup(),
                    ID_BTN_RESTORE_DEFAULTS => state.start_restore_defaults(),
                    x if x >= ID_CHK_OPTION_BASE
                        && x < ID_CHK_OPTION_BASE + Action::COUNT as u16 =>
                    {
                        set_checked(state.radio_conservative, false);
                        set_checked(state.radio_aggressive, false);
                        set_checked(state.radio_custom, true);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_APP_SCAN_DONE => {
            let payload = Box::from_raw(lparam as *mut ScanPayload);
            if !state_ptr.is_null() {
                let state = &mut *state_ptr;
                state.set_busy(false);
                state.privacy_score = payload.report.score;
                state.set_status_text(&payload.formatted);

                let (status_txt, status_col) =
                    if payload.report.protected_count > payload.report.open_count {
                        ("Well Protected", COLOR_SUCCESS)
                    } else if payload.report.open_count > payload.report.protected_count {
                        ("Needs Attention", COLOR_WARNING)
                    } else {
                        ("Mixed Status", COLOR_WARNING)
                    };
                state.status_color = status_col;
                state.score_color = if payload.report.score >= 80 {
                    COLOR_SUCCESS
                } else if payload.report.score >= 60 {
                    COLOR_WARNING
                } else {
                    COLOR_ERROR
                };

                let st_w = to_wide(status_txt);
                let sc_w = to_wide(&format!("{}/100", payload.report.score));
                SetWindowTextW(state.lbl_status, st_w.as_ptr());
                SetWindowTextW(state.lbl_score, sc_w.as_ptr());
                InvalidateRect(state.lbl_status, null(), 1);
                InvalidateRect(state.lbl_score, null(), 1);

                if payload.sync_checkboxes {
                    for item in &payload.report.items {
                        set_checked(state.chk_options[item.action.index()], item.protected);
                    }
                    set_checked(state.radio_conservative, false);
                    set_checked(state.radio_aggressive, false);
                    set_checked(state.radio_custom, true);
                    state.log_message("Startup scan completed");
                } else {
                    state.log_message("Status scan completed");
                }
            }
            0
        }
        WM_APP_ACTION_DONE => {
            let payload = Box::from_raw(lparam as *mut ActionPayload);
            if !state_ptr.is_null() {
                let state = &mut *state_ptr;
                state.set_busy(false);
                if !payload.output.trim().is_empty() {
                    let snippet: String = payload.output.trim().chars().take(4000).collect();
                    state.append_status_text(&snippet);
                }
                if payload.success {
                    state.log_message(&format!("{} completed", payload.title));
                    show_msg(
                        state.hwnd,
                        "Success",
                        &format!("{} finished. Re-scanning status now.", payload.title),
                        MB_OK | MB_ICONINFORMATION,
                    );
                    if payload.rescan {
                        state.start_scan(false);
                    }
                } else {
                    let snippet: String = payload.output.trim().chars().take(1500).collect();
                    state.log_message(&format!("{} failed: {snippet}", payload.title));
                    show_msg(
                        state.hwnd,
                        "Error",
                        &format!("{} failed:\n{snippet}", payload.title),
                        MB_OK | MB_ICONERROR,
                    );
                }
            }
            0
        }
        WM_APP_REPORT_DONE => {
            let payload = Box::from_raw(lparam as *mut ReportPayload);
            if !state_ptr.is_null() {
                let state = &mut *state_ptr;
                state.set_busy(false);
                match payload.result {
                    Ok(path) => {
                        state.log_message(&format!("Report saved: {}", path.display()));
                        show_msg(
                            state.hwnd,
                            "Report Generated",
                            &format!("Saved to:\n{}", path.display()),
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    Err(e) => {
                        state.log_message(&format!("Report error: {e}"));
                        show_msg(state.hwnd, "Error", &e, MB_OK | MB_ICONERROR);
                    }
                }
            }
            0
        }
        WM_DESTROY => {
            if !state_ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let state = Box::from_raw(state_ptr);
                DeleteObject(state.bg_brush as *mut c_void);
                DeleteObject(state.edit_brush as *mut c_void);
                DeleteObject(state.font_title as *mut c_void);
                DeleteObject(state.font_ui as *mut c_void);
                DeleteObject(state.font_bold as *mut c_void);
                DeleteObject(state.font_small as *mut c_void);
                DeleteObject(state.font_mono as *mut c_void);
                drop(state);
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
