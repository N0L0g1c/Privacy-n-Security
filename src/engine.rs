use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::{html_escape, json_escape, load_registry_backup, validate_log_token};
use crate::policies::{
    is_managed_reg_entry, Action, Hive, RegRule, ServiceStart, AGGRESSIVE_EXTRA_SERVICES, APP_NAME,
    APP_VERSION, PRIMARY_TELEMETRY_TASK, RESTORE_RULES, RESTORE_SERVICES, SAFE_SERVICES,
    TELEMETRY_TASKS,
};
use crate::sys::{LogLevel, SystemBackend};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegChange {
    pub hive: Hive,
    pub path: String,
    pub name: String,
    pub previous: Option<u32>,
    pub new_value: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StatusItem {
    pub action: Action,
    pub protected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyReport {
    pub items: [StatusItem; Action::COUNT],
    pub protected_count: usize,
    pub open_count: usize,
    pub score: u8,
    pub diagtrack_state: Option<ServiceStart>,
}

pub struct Engine<'a, B: SystemBackend> {
    pub backend: &'a B,
    pub dry_run: bool,
    pub no_backup: bool,
    pub debug: bool,
    pub had_errors: bool,
    pub changes: Vec<RegChange>,
    log_file: PathBuf,
    output_log: Option<fs::File>,
    sink: Option<Box<dyn FnMut(LogLevel, &str) + 'a>>,
}

impl<'a, B: SystemBackend> Engine<'a, B> {
    pub fn new(backend: &'a B, dry_run: bool, no_backup: bool, debug: bool) -> Self {
        let log_file = backend
            .home_dir()
            .join(".privacy-guard")
            .join("privacy-guard.log");
        Self {
            backend,
            dry_run,
            no_backup,
            debug,
            had_errors: false,
            changes: Vec::new(),
            log_file,
            output_log: None,
            sink: None,
        }
    }

    pub fn with_sink<F>(mut self, sink: F) -> Self
    where
        F: FnMut(LogLevel, &str) + 'a,
    {
        self.sink = Some(Box::new(sink));
        self
    }

    pub fn attach_token_output(&mut self, token: &str) -> Result<(), String> {
        if !validate_log_token(token) {
            return Err("Invalid log token".to_string());
        }
        let run_dir = self.config_dir().join("run");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        let path = run_dir.join(format!("run_{token}.log"));
        // create_new refuses to overwrite an existing file or pre-placed symlink target.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("Could not create isolated output file: {e}"))?;
        self.output_log = Some(file);
        Ok(())
    }

    pub fn config_dir(&self) -> PathBuf {
        self.backend.home_dir().join(".privacy-guard")
    }

    pub fn backup_dir(&self) -> PathBuf {
        self.config_dir().join("backups")
    }

    pub fn log_file_path(&self) -> &PathBuf {
        &self.log_file
    }

    pub fn write_output_block(&mut self, text: &str) {
        if let Some(out) = self.output_log.as_mut() {
            let _ = write!(out, "{text}");
        }
    }

    pub fn init_dirs(&self) {
        let _ = fs::create_dir_all(self.config_dir());
        let _ = fs::create_dir_all(self.backup_dir());
    }

    pub fn log(&mut self, level: LogLevel, msg: &str) {
        if level == LogLevel::Error {
            self.had_errors = true;
        }
        let entry = format!(
            "[{}] [{}] {msg}\n",
            self.backend.now_parts().log_timestamp(),
            level.as_str()
        );
        let safe_to_log = match fs::symlink_metadata(&self.log_file) {
            Ok(meta) => meta.file_type().is_file(),
            Err(_) => true,
        };
        if safe_to_log {
            if let Some(parent) = self.log_file.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log_file)
            {
                let _ = f.write_all(entry.as_bytes());
            }
        }
        if level == LogLevel::Debug && !self.debug {
            return;
        }
        if let Some(out) = self.output_log.as_mut() {
            let _ = writeln!(out, "{msg}");
        }
        if let Some(sink) = self.sink.as_mut() {
            sink(level, msg);
        }
    }

    fn apply_reg_rule(&mut self, rule: RegRule) {
        let previous = self.backend.read_dword(rule.hive, rule.path, rule.name);
        self.changes.push(RegChange {
            hive: rule.hive,
            path: rule.path.to_string(),
            name: rule.name.to_string(),
            previous,
            new_value: rule.value,
        });

        let full = format!("{}{}\\{}", rule.hive.prefix(), rule.path, rule.name);
        if self.dry_run {
            let prev_str = previous
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_string());
            self.log(
                LogLevel::Debug,
                &format!("DRY-RUN: {full} = {} (was: {prev_str})", rule.value),
            );
            return;
        }

        match self
            .backend
            .write_dword(rule.hive, rule.path, rule.name, rule.value)
        {
            Ok(()) => self.log(LogLevel::Debug, &format!("Set {full} = {}", rule.value)),
            Err(err) => self.log(LogLevel::Error, &format!("Failed to set {full}: {err}")),
        }
    }

    fn apply_reg_rules(&mut self, rules: &[RegRule]) {
        for &rule in rules {
            self.apply_reg_rule(rule);
        }
    }

    fn set_service(&mut self, name: &str, start: ServiceStart, stop: bool) {
        if self.dry_run {
            if self.backend.query_service_start(name).is_none() {
                self.log(
                    LogLevel::Debug,
                    &format!("Service not found (skipped): {name}"),
                );
                return;
            }
            self.log(
                LogLevel::Debug,
                &format!(
                    "DRY-RUN: set service {name} startup={} stop={stop}",
                    start.as_str()
                ),
            );
            return;
        }

        match self.backend.set_service_state(name, start, stop) {
            Ok(false) => self.log(
                LogLevel::Debug,
                &format!("Service not found (skipped): {name}"),
            ),
            Ok(true) => self.log(
                LogLevel::Debug,
                &format!("Service {name} -> {}", start.as_str()),
            ),
            Err(err) => self.log(
                LogLevel::Warning,
                &format!("Could not change service {name}: {err}"),
            ),
        }
    }

    fn set_tasks(&mut self, enabled: bool) {
        let verb = if enabled { "enable" } else { "disable" };
        let mut changed = 0usize;
        for &task in TELEMETRY_TASKS {
            if self.dry_run {
                self.log(LogLevel::Debug, &format!("DRY-RUN: {verb} task {task}"));
                continue;
            }
            match self.backend.set_task_enabled(task, enabled) {
                Ok(true) => {
                    changed += 1;
                    self.log(LogLevel::Debug, &format!("Task {verb}d: {task}"));
                }
                Ok(false) => {
                    self.log(
                        LogLevel::Debug,
                        &format!("Task not found (skipped): {task}"),
                    );
                }
                Err(err) => {
                    self.log(
                        LogLevel::Warning,
                        &format!("Could not {verb} task {task}: {err}"),
                    );
                }
            }
        }
        if !self.dry_run {
            self.log(
                LogLevel::Success,
                &format!("Telemetry scheduled tasks updated ({changed} {verb}d)"),
            );
        }
    }

    pub fn apply_actions(&mut self, actions: &[Action], aggressive_services: bool) {
        for &action in actions {
            match action {
                Action::Telemetry => {
                    self.log(
                        LogLevel::Info,
                        "Disabling Windows telemetry, dumps, handwriting & WER sharing...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Telemetry policies applied");
                }
                Action::Tracking => {
                    self.log(
                        LogLevel::Info,
                        "Disabling activity history, clipboard sync, typing & search tracking...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Tracking policies applied");
                }
                Action::Advertising => {
                    self.log(
                        LogLevel::Info,
                        "Disabling advertising ID, Spotlight, suggested apps & Explorer ads...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Advertising policies applied");
                }
                Action::AiCopilot => {
                    self.log(
                        LogLevel::Info,
                        "Disabling Windows Recall, Copilot, Click to Do & Bing highlights...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Copilot & Windows AI policies applied");
                }
                Action::Edge => {
                    self.log(
                        LogLevel::Info,
                        "Hardening Microsoft Edge telemetry & tracking prevention...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Edge privacy policies applied");
                }
                Action::Cortana => {
                    self.log(
                        LogLevel::Info,
                        "Disabling Cortana / web search assistant policies...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Cortana policies applied");
                }
                Action::Location => {
                    self.log(LogLevel::Info, "Disabling location services policies...");
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Location policies applied");
                }
                Action::ScheduledTasks => {
                    self.log(
                        LogLevel::Info,
                        "Disabling Windows telemetry & diagnostic scheduled tasks...",
                    );
                    self.set_tasks(false);
                }
                Action::NetworkSecurity => {
                    self.log(
                        LogLevel::Info,
                        "Applying network & security hardening (LLMNR, mDNS, WPAD, AutoRun, P2P, Defender PUA)...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(
                        LogLevel::Success,
                        "Network & security hardening policies applied",
                    );
                }
                Action::Bloatware => {
                    self.log(
                        LogLevel::Info,
                        "Removing common Microsoft consumer AppX packages...",
                    );
                    let mut buffered: Vec<(LogLevel, String)> = Vec::new();
                    let res = self.backend.remove_bloatware(self.dry_run, &mut |lvl, msg| {
                        buffered.push((lvl, msg.to_string()));
                    });
                    for (lvl, msg) in buffered {
                        self.log(lvl, &msg);
                    }
                    match res {
                        Ok(removed) => {
                            if !self.dry_run {
                                self.log(
                                    LogLevel::Success,
                                    &format!(
                                        "Bloatware removal finished ({removed} packages removed for current users)"
                                    ),
                                );
                            }
                        }
                        Err(err) => self.log(LogLevel::Warning, &err),
                    }
                }
                Action::Services => {
                    self.log(
                        LogLevel::Info,
                        "Disabling Microsoft telemetry-related services...",
                    );
                    for &svc in SAFE_SERVICES {
                        self.set_service(svc, ServiceStart::Disabled, true);
                    }
                    if aggressive_services {
                        for &svc in AGGRESSIVE_EXTRA_SERVICES {
                            self.set_service(svc, ServiceStart::Disabled, true);
                        }
                    }
                    self.log(
                        LogLevel::Success,
                        "Telemetry-related services updated (Windows Search left enabled)",
                    );
                }
                Action::WindowsUpdate => {
                    self.log(
                        LogLevel::Info,
                        "Limiting Windows Update driver/metadata network pulls...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(
                        LogLevel::Success,
                        "Windows Update telemetry-related policies applied",
                    );
                }
                Action::OneDrive => {
                    self.log(LogLevel::Info, "Disabling OneDrive file sync policy...");
                    self.apply_reg_rules(action.reg_rules());
                    if self.dry_run {
                        self.log(LogLevel::Debug, "DRY-RUN: would stop OneDrive.exe processes");
                    } else if let Err(err) = self.backend.stop_process_by_name("OneDrive.exe") {
                        self.log(
                            LogLevel::Warning,
                            &format!("Could not stop OneDrive.exe: {err}"),
                        );
                    }
                    self.log(LogLevel::Success, "OneDrive sync policy applied");
                }
                Action::WindowsHello => {
                    self.log(
                        LogLevel::Info,
                        "Disabling Windows Hello / biometrics policy...",
                    );
                    self.log(
                        LogLevel::Warning,
                        "Warning: this disables biometric sign-in (face/fingerprint).",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Windows Hello policy applied");
                }
                Action::Feedback => {
                    self.log(
                        LogLevel::Info,
                        "Disabling feedback notifications and SIUF...",
                    );
                    self.apply_reg_rules(action.reg_rules());
                    self.log(LogLevel::Success, "Feedback policies applied");
                }
            }
        }
    }

    pub fn restore_defaults(&mut self) {
        self.log(
            LogLevel::Info,
            "Restoring common privacy & security defaults...",
        );
        self.apply_reg_rules(RESTORE_RULES);
        for &svc in RESTORE_SERVICES {
            self.set_service(svc, ServiceStart::Manual, false);
        }
        self.set_tasks(true);
        self.log(
            LogLevel::Success,
            "Default settings restored (removed AppX apps are not reinstalled)",
        );
    }

    pub fn restore_from_backup(&mut self, path: &Path) -> Result<usize, String> {
        let entries = load_registry_backup(path)?;
        if entries.is_empty() {
            return Err("Backup file contains no registry changes".to_string());
        }

        self.log(
            LogLevel::Info,
            &format!(
                "Rolling back {} entries from {}...",
                entries.len(),
                path.display()
            ),
        );

        let mut restored = 0usize;
        let mut rejected = 0usize;

        // Replay in reverse order so earliest recorded Previous state wins for duplicate keys.
        for entry in entries.iter().rev() {
            let full = format!("{}{}\\{}", entry.hive.prefix(), entry.path, entry.name);
            if !is_managed_reg_entry(entry.hive, &entry.path, &entry.name) {
                rejected += 1;
                self.log(
                    LogLevel::Warning,
                    &format!("Blocked unmanaged registry entry in backup: {full}"),
                );
                continue;
            }

            if self.dry_run {
                match entry.previous {
                    Some(v) => self.log(LogLevel::Debug, &format!("DRY-RUN: restore {full} = {v}")),
                    None => self.log(LogLevel::Debug, &format!("DRY-RUN: delete {full}")),
                }
                restored += 1;
                continue;
            }

            let res = match entry.previous {
                Some(v) => self.backend.write_dword(entry.hive, &entry.path, &entry.name, v),
                None => self.backend.delete_reg_value(entry.hive, &entry.path, &entry.name),
            };
            match res {
                Ok(()) => {
                    restored += 1;
                    self.log(LogLevel::Debug, &format!("Restored {full}"));
                }
                Err(err) => {
                    self.log(LogLevel::Error, &format!("Failed to restore {full}: {err}"));
                }
            }
        }

        if rejected > 0 {
            self.log(
                LogLevel::Warning,
                &format!("Skipped {rejected} unmanaged entries for safety"),
            );
        }
        self.log(
            LogLevel::Success,
            &format!("Backup rollback finished ({restored} registry values restored)"),
        );
        Ok(restored)
    }

    pub fn save_registry_backup(&mut self) -> Option<PathBuf> {
        if self.no_backup || self.dry_run || self.changes.is_empty() {
            return None;
        }
        let backup_dir = self.backup_dir();
        if let Err(err) = fs::create_dir_all(&backup_dir) {
            self.log(
                LogLevel::Warning,
                &format!("Could not create backup directory: {err}"),
            );
            return None;
        }
        let now = self.backend.now_parts();
        let path = backup_dir.join(format!("registry_backup_{}.json", now.file_stamp()));

        let mut json = String::from("{\n");
        json.push_str(&format!("  \"version\": \"{APP_VERSION}\",\n"));
        json.push_str(&format!("  \"timestamp\": \"{}\",\n", now.iso_timestamp()));
        json.push_str(&format!(
            "  \"computer\": \"{}\",\n",
            json_escape(&self.backend.computer_name())
        ));
        json.push_str("  \"changes\": [\n");
        for (idx, c) in self.changes.iter().enumerate() {
            let prev = c
                .previous
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            let full_path = format!("{}{}", c.hive.prefix(), c.path);
            let comma = if idx + 1 < self.changes.len() { "," } else { "" };
            json.push_str(&format!(
                "    {{\"Path\": \"{}\", \"Name\": \"{}\", \"Previous\": {}, \"New\": {}, \"Type\": \"DWord\"}}{}\n",
                json_escape(&full_path),
                json_escape(&c.name),
                prev,
                c.new_value,
                comma
            ));
        }
        json.push_str("  ]\n}\n");

        match fs::write(&path, json) {
            Ok(()) => {
                self.log(
                    LogLevel::Success,
                    &format!("Registry backup saved: {}", path.display()),
                );
                Some(path)
            }
            Err(err) => {
                self.log(
                    LogLevel::Warning,
                    &format!("Could not save registry backup: {err}"),
                );
                None
            }
        }
    }

    pub fn scan_status(&self) -> PrivacyReport {
        let telemetry = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
        ) == Some(0);
        let tracking = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\System",
            "EnableActivityFeed",
        ) == Some(0);
        let advertising = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
            "DisabledByGroupPolicy",
        ) == Some(1);
        let ai_copilot = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
            "AllowRecallEnablement",
        ) == Some(0)
            && self.backend.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot",
                "TurnOffWindowsCopilot",
            ) == Some(1);
        let edge = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Edge",
            "DiagnosticData",
        ) == Some(0)
            && self.backend.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Policies\Microsoft\Edge",
                "HubsSidebarEnabled",
            ) == Some(0);
        let cortana = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
            "AllowCortana",
        ) == Some(0);
        let location = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
            "DisableLocation",
        ) == Some(1);
        let scheduled_tasks = self
            .backend
            .query_task_disabled(PRIMARY_TELEMETRY_TASK)
            .unwrap_or(false);
        let network_security = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast",
        ) == Some(0)
            && self.backend.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Policies\Microsoft\Windows Defender",
                "PUAProtection",
            ) == Some(1)
            && self.backend.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
                "DODownloadMode",
            ) == Some(0);
        let bloatware = self
            .backend
            .count_installed_bloat()
            .map(|c| c == 0)
            .unwrap_or(false);
        let diagtrack_state = self.backend.query_service_start("DiagTrack");
        let services = diagtrack_state == Some(ServiceStart::Disabled);
        let windows_update = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "ExcludeWUDriversInQualityUpdate",
        ) == Some(1);
        let onedrive = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\OneDrive",
            "DisableFileSyncNGSC",
        ) == Some(1);
        let hello = self
            .backend
            .read_dword(Hive::Hklm, r"SOFTWARE\Policies\Microsoft\Biometrics", "Enabled")
            .or_else(|| {
                self.backend.read_dword(
                    Hive::Hklm,
                    r"SOFTWARE\Policies\Microsoft\Windows\Biometrics",
                    "Enabled",
                )
            });
        let windows_hello = hello == Some(0);
        let feedback = self.backend.read_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "DoNotShowFeedbackNotifications",
        ) == Some(1);

        let items = [
            StatusItem { action: Action::Telemetry, protected: telemetry },
            StatusItem { action: Action::Tracking, protected: tracking },
            StatusItem { action: Action::Advertising, protected: advertising },
            StatusItem { action: Action::AiCopilot, protected: ai_copilot },
            StatusItem { action: Action::Edge, protected: edge },
            StatusItem { action: Action::Cortana, protected: cortana },
            StatusItem { action: Action::Location, protected: location },
            StatusItem { action: Action::ScheduledTasks, protected: scheduled_tasks },
            StatusItem { action: Action::NetworkSecurity, protected: network_security },
            StatusItem { action: Action::Bloatware, protected: bloatware },
            StatusItem { action: Action::Services, protected: services },
            StatusItem { action: Action::WindowsUpdate, protected: windows_update },
            StatusItem { action: Action::OneDrive, protected: onedrive },
            StatusItem { action: Action::WindowsHello, protected: windows_hello },
            StatusItem { action: Action::Feedback, protected: feedback },
        ];

        let protected_count = items.iter().filter(|i| i.protected).count();
        let open_count = items.len() - protected_count;
        let score = ((protected_count * 100) / items.len()) as u8;

        PrivacyReport {
            items,
            protected_count,
            open_count,
            score,
            diagtrack_state,
        }
    }

    pub fn format_status_cli(&self, report: &PrivacyReport) -> String {
        let mut out = String::new();
        out.push_str(&format!("\n{APP_NAME} v{APP_VERSION} - Privacy & Security Status\n"));
        out.push_str("================================================\n");
        for item in &report.items {
            let tag = if item.protected { "PROTECTED" } else { "OPEN     " };
            out.push_str(&format!("  {tag}  {}\n", item.action.label()));
        }
        if let Some(st) = report.diagtrack_state {
            let tag = if st == ServiceStart::Disabled {
                "PROTECTED"
            } else {
                "OPEN     "
            };
            out.push_str(&format!("  {tag}  DiagTrack service ({})\n", st.as_str()));
        }
        out.push_str("================================================\n");
        out.push_str(&format!(
            "Summary: {} protected, {} open | Score: {}/100\n",
            report.protected_count, report.open_count, report.score
        ));
        out.push_str(
            "Note: Home/Pro editions may keep a minimum telemetry level despite AllowTelemetry=0.\n",
        );
        out
    }

    pub fn format_status_json(&self, report: &PrivacyReport) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"version\": \"{APP_VERSION}\",\n"));
        out.push_str(&format!("  \"score\": {},\n", report.score));
        out.push_str(&format!("  \"protected\": {},\n", report.protected_count));
        out.push_str(&format!("  \"open\": {},\n", report.open_count));
        let diag = report
            .diagtrack_state
            .map(|s| format!("\"{}\"", s.as_str()))
            .unwrap_or_else(|| "null".to_string());
        out.push_str(&format!("  \"diagtrack\": {diag},\n"));
        out.push_str("  \"items\": {\n");
        for (idx, item) in report.items.iter().enumerate() {
            let comma = if idx + 1 < report.items.len() { "," } else { "" };
            out.push_str(&format!(
                "    \"{}\": {}{}\n",
                item.action.config_key(),
                item.protected,
                comma
            ));
        }
        out.push_str("  }\n}\n");
        out
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn format_status_gui(&self, report: &PrivacyReport) -> String {
        let mut lines = vec![
            "PRIVACY & SECURITY STATUS (live system state)".to_string(),
            "==============================================".to_string(),
            "Checkboxes on the left are what Apply will change.".to_string(),
            String::new(),
        ];
        for item in &report.items {
            let tag = if item.protected { "PROTECTED " } else { "OPEN      " };
            lines.push(format!("{tag} {}", item.action.label()));
        }
        lines.push(String::new());
        lines.push("==============================================".to_string());
        lines.push(format!(
            "SUMMARY: {} protected, {} open",
            report.protected_count, report.open_count
        ));
        lines.push(format!("SCORE: {}/100", report.score));
        lines.join("\r\n")
    }

    pub fn generate_html_report(&self, report: &PrivacyReport) -> Result<PathBuf, String> {
        let backup_dir = self.backup_dir();
        fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
        let now = self.backend.now_parts();
        let report_path = backup_dir.join(format!("privacy_report_{}.html", now.file_stamp()));

        let mut rows = String::new();
        for item in &report.items {
            let (color, text) = if item.protected {
                ("#107c10", "PROTECTED")
            } else {
                ("#d13438", "OPEN")
            };
            rows.push_str(&format!(
                "<p><span style=\"color:{color};font-weight:bold\">{text}</span> {}</p>\n",
                html_escape(item.action.label())
            ));
        }

        let html = format!(
            r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Windows Privacy Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#1e1e1e;color:#fff}}
.box{{background:#2d2d2d;padding:16px;margin:12px 0;border-radius:6px}}</style></head>
<body><div class="box"><h1>Windows Privacy &amp; Security Report</h1>
<p>Version: {APP_VERSION}</p>
<p>Generated: {}</p>
<p>Score: {}/100</p></div>
<div class="box"><h2>Status</h2>{}</div>
<div class="box"><h2>Notes</h2>
<ul><li>Home/Pro may keep a minimum telemetry level.</li>
<li>Registry backups from Apply are stored under %USERPROFILE%\.privacy-guard\backups and can be rolled back with --restore-backup or the GUI Rollback button.</li>
<li>Aggressive mode removes consumer AppX apps and disables Windows Hello biometrics.</li></ul></div></body></html>
"#,
            html_escape(&now.log_timestamp()),
            report.score,
            rows
        );

        fs::write(&report_path, html).map_err(|e| e.to_string())?;
        Ok(report_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policies::Level;
    use crate::sys::TimeParts;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct MockSystem {
        admin: bool,
        reg: RefCell<HashMap<(u8, String, String), u32>>,
        services: RefCell<HashMap<String, ServiceStart>>,
        tasks_disabled: RefCell<HashMap<String, bool>>,
        stopped_procs: RefCell<Vec<String>>,
        bloat_count: RefCell<usize>,
        root: PathBuf,
    }

    impl MockSystem {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("wpg_test_{name}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let _ = fs::create_dir_all(&root);
            let mut services = HashMap::new();
            for &s in RESTORE_SERVICES {
                services.insert(s.to_string(), ServiceStart::Automatic);
            }
            let mut tasks_disabled = HashMap::new();
            for &t in TELEMETRY_TASKS {
                tasks_disabled.insert(t.to_string(), false);
            }
            Self {
                admin: true,
                reg: RefCell::new(HashMap::new()),
                services: RefCell::new(services),
                tasks_disabled: RefCell::new(tasks_disabled),
                stopped_procs: RefCell::new(Vec::new()),
                bloat_count: RefCell::new(5),
                root,
            }
        }

        fn hive_id(hive: Hive) -> u8 {
            match hive {
                Hive::Hklm => 0,
                Hive::Hkcu => 1,
            }
        }
    }

    impl Drop for MockSystem {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl SystemBackend for MockSystem {
        fn is_admin(&self) -> bool {
            self.admin
        }

        fn read_dword(&self, hive: Hive, path: &str, name: &str) -> Option<u32> {
            self.reg
                .borrow()
                .get(&(Self::hive_id(hive), path.to_string(), name.to_string()))
                .copied()
        }

        fn write_dword(&self, hive: Hive, path: &str, name: &str, value: u32) -> Result<(), String> {
            self.reg
                .borrow_mut()
                .insert((Self::hive_id(hive), path.to_string(), name.to_string()), value);
            Ok(())
        }

        fn delete_reg_value(&self, hive: Hive, path: &str, name: &str) -> Result<(), String> {
            self.reg
                .borrow_mut()
                .remove(&(Self::hive_id(hive), path.to_string(), name.to_string()));
            Ok(())
        }

        fn query_service_start(&self, name: &str) -> Option<ServiceStart> {
            self.services.borrow().get(name).copied()
        }

        fn set_service_state(
            &self,
            name: &str,
            start: ServiceStart,
            _stop: bool,
        ) -> Result<bool, String> {
            let mut map = self.services.borrow_mut();
            if let Some(slot) = map.get_mut(name) {
                *slot = start;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        fn query_task_disabled(&self, task_path: &str) -> Option<bool> {
            self.tasks_disabled.borrow().get(task_path).copied()
        }

        fn set_task_enabled(&self, task_path: &str, enabled: bool) -> Result<bool, String> {
            let mut map = self.tasks_disabled.borrow_mut();
            if let Some(slot) = map.get_mut(task_path) {
                *slot = !enabled;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        fn stop_process_by_name(&self, exe_name: &str) -> Result<usize, String> {
            self.stopped_procs.borrow_mut().push(exe_name.to_string());
            Ok(1)
        }

        fn count_installed_bloat(&self) -> Result<usize, String> {
            Ok(*self.bloat_count.borrow())
        }

        fn remove_bloatware(
            &self,
            dry_run: bool,
            _log: &mut dyn FnMut(LogLevel, &str),
        ) -> Result<usize, String> {
            if dry_run {
                return Ok(0);
            }
            let prev = *self.bloat_count.borrow();
            *self.bloat_count.borrow_mut() = 0;
            Ok(prev)
        }

        fn computer_name(&self) -> String {
            "TEST-WIN11".to_string()
        }

        fn home_dir(&self) -> PathBuf {
            self.root.clone()
        }

        fn now_parts(&self) -> TimeParts {
            TimeParts {
                year: 2026,
                month: 12,
                day: 4,
                hour: 18,
                minute: 30,
                second: 0,
            }
        }
    }

    #[test]
    fn aggressive_apply_achieves_full_score_across_all_15_areas() {
        let sys = MockSystem::new("aggressive");
        let mut engine = Engine::new(&sys, false, false, false);
        assert_eq!(engine.scan_status().score, 0);

        engine.apply_actions(Level::Aggressive.preset_actions(), true);
        assert!(!engine.had_errors);
        let report = engine.scan_status();
        assert_eq!(report.protected_count, Action::COUNT);
        assert_eq!(report.score, 100);
        assert_eq!(sys.query_service_start("WerSvc"), Some(ServiceStart::Disabled));
        assert_eq!(sys.query_task_disabled(PRIMARY_TELEMETRY_TASK), Some(true));
        assert_eq!(*sys.stopped_procs.borrow(), vec!["OneDrive.exe"]);

        let json_status = engine.format_status_json(&report);
        assert!(json_status.contains("\"score\": 100"));
        assert!(json_status.contains("\"copilot_windows_ai\": true"));
        assert!(json_status.contains("\"network_security_hardening\": true"));
    }

    #[test]
    fn backup_rollback_restores_previous_values_and_blocks_unmanaged_keys() {
        let sys = MockSystem::new("rollback");
        // Seed one pre-existing value (AllowTelemetry = 3); leave AllowRecallEnablement absent.
        sys.write_dword(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
            3,
        )
        .unwrap();

        let mut engine = Engine::new(&sys, false, false, false);
        engine.apply_actions(&[Action::Telemetry, Action::AiCopilot], false);
        let backup_path = engine.save_registry_backup().expect("backup written");

        // Inject a malicious unmanaged Run key into the backup JSON to test allowlist defense.
        let mut tampered = fs::read_to_string(&backup_path).unwrap();
        tampered = tampered.replace(
            "  ]\n}",
            ",    {\"Path\": \"HKLM:\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\", \"Name\": \"Evil\", \"Previous\": 1, \"New\": 0, \"Type\": \"DWord\"}\n  ]\n}",
        );
        fs::write(&backup_path, tampered).unwrap();

        let restored = engine
            .restore_from_backup(&backup_path)
            .expect("rollback succeeds");
        assert!(restored >= 2);
        // Pre-existing value restored to 3:
        assert_eq!(
            sys.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry"
            ),
            Some(3)
        );
        // Previously absent value deleted cleanly:
        assert_eq!(
            sys.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
                "AllowRecallEnablement"
            ),
            None
        );
        // Unmanaged Run key MUST NEVER be written:
        assert_eq!(
            sys.read_dword(
                Hive::Hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "Evil"
            ),
            None
        );
    }

    #[test]
    fn dry_run_does_not_modify_registry_services_or_tasks() {
        let sys = MockSystem::new("dryrun");
        let mut engine = Engine::new(&sys, true, false, true);
        engine.apply_actions(Level::Aggressive.preset_actions(), true);
        assert_eq!(engine.scan_status().score, 0);
        assert!(sys.reg.borrow().is_empty());
        assert_eq!(sys.query_task_disabled(PRIMARY_TELEMETRY_TASK), Some(false));
        assert!(engine.save_registry_backup().is_none());
    }

    #[test]
    fn restore_defaults_reverts_policies_services_and_tasks() {
        let sys = MockSystem::new("restore");
        let mut engine = Engine::new(&sys, false, true, false);
        engine.apply_actions(Level::Aggressive.preset_actions(), true);
        assert_eq!(engine.scan_status().score, 100);

        engine.restore_defaults();
        let report = engine.scan_status();
        // Only bloatware remains protected (removed AppX apps are not reinstalled).
        assert_eq!(report.protected_count, 1);
        assert_eq!(sys.query_service_start("DiagTrack"), Some(ServiceStart::Manual));
        assert_eq!(sys.query_task_disabled(PRIMARY_TELEMETRY_TASK), Some(false));
    }

    #[test]
    fn generates_escaped_html_report() {
        let sys = MockSystem::new("report");
        let engine = Engine::new(&sys, false, false, false);
        let report = engine.scan_status();
        let path = engine.generate_html_report(&report).expect("report saved");
        let html = fs::read_to_string(path).expect("read html");
        assert!(html.contains("Windows Privacy &amp; Security Report"));
        assert!(html.contains("Copilot &amp; Windows AI"));
    }
}
